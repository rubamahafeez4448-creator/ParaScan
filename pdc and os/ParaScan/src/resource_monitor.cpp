#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <psapi.h>

#include "resource_monitor.h"
#include "high_res_timer.h"

#include <algorithm>
#include <chrono>
#include <ctime>
#include <iomanip>
#include <sstream>

namespace parascan {

namespace {

uint64_t fileTimeToUInt64(const FILETIME& ft) {
    ULARGE_INTEGER uli;
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    return uli.QuadPart;
}

} // namespace

ResourceMonitor::ResourceMonitor() {
    uint64_t idle = 0, kernel = 0, user = 0;
    if (readCpuTimes(idle, kernel, user)) {
        hasPrevCpuTimes_ = true;
        prevIdle_ = idle;
        prevKernel_ = kernel;
        prevUser_ = user;
    }
}

ResourceMonitor::~ResourceMonitor() {
    stopMonitoring();
}

bool ResourceMonitor::readCpuTimes(uint64_t& idle, uint64_t& kernel, uint64_t& user) const {
    FILETIME ftIdle{}, ftKernel{}, ftUser{};
    if (!GetSystemTimes(&ftIdle, &ftKernel, &ftUser)) {
        return false;
    }
    idle = fileTimeToUInt64(ftIdle);
    kernel = fileTimeToUInt64(ftKernel);
    user = fileTimeToUInt64(ftUser);
    return true;
}

std::string ResourceMonitor::currentIsoTimestamp() {
    return currentTimestamp();
}

ResourceSample ResourceMonitor::sampleNow(uint32_t activeThreads) {
    ResourceSample sample;
    sample.timestamp = currentIsoTimestamp();
    sample.activeThreadCount = activeThreads;

    bool cpuOk = false;
    {
        std::lock_guard<std::mutex> lock(cpuMutex_);
        uint64_t idle = 0, kernel = 0, user = 0;
        if (readCpuTimes(idle, kernel, user)) {
            if (hasPrevCpuTimes_) {
                uint64_t dIdle = idle >= prevIdle_ ? idle - prevIdle_ : 0;
                uint64_t dKernel = kernel >= prevKernel_ ? kernel - prevKernel_ : 0;
                uint64_t dUser = user >= prevUser_ ? user - prevUser_ : 0;
                uint64_t total = dKernel + dUser;
                if (total > 0) {
                    uint64_t busy = total >= dIdle ? total - dIdle : 0;
                    double pct = (static_cast<double>(busy) * 100.0) / static_cast<double>(total);
                    sample.cpuUsagePercent = std::clamp(pct, 0.0, 100.0);
                    cpuOk = true;
                }
            }
            prevIdle_ = idle;
            prevKernel_ = kernel;
            prevUser_ = user;
            hasPrevCpuTimes_ = true;
        }
    }

    MEMORYSTATUSEX memStatus{};
    memStatus.dwLength = sizeof(memStatus);
    bool memOk = false;
    if (GlobalMemoryStatusEx(&memStatus)) {
        constexpr double MB = 1024.0 * 1024.0;
        sample.memoryTotalMB = static_cast<double>(memStatus.ullTotalPhys) / MB;
        double availMB = static_cast<double>(memStatus.ullAvailPhys) / MB;
        sample.memoryUsedMB = std::max(0.0, sample.memoryTotalMB - availMB);
        sample.memoryUsagePercent = static_cast<double>(memStatus.dwMemoryLoad);
        memOk = true;
    }

    PROCESS_MEMORY_COUNTERS pmc{};
    if (GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof(pmc))) {
        sample.processMemoryMB = static_cast<double>(pmc.WorkingSetSize) / (1024.0 * 1024.0);
    }

    sample.metricsAvailable = cpuOk || memOk;
    return sample;
}

void ResourceMonitor::startMonitoring(uint32_t intervalMs) {
    stopMonitoring();
    clearSamples();

    uint32_t interval = std::max<uint32_t>(50, intervalMs);
    monitoring_.store(true, std::memory_order_release);

    // Prime baseline CPU times and take an initial sample after a short slice
    sampleNow(0);

    monitorThread_ = std::thread([this, interval]() {
        while (monitoring_.load(std::memory_order_acquire)) {
            std::this_thread::sleep_for(std::chrono::milliseconds(interval));
            if (!monitoring_.load(std::memory_order_acquire)) break;

            ResourceSample s = sampleNow(0);
            std::lock_guard<std::mutex> lock(samplesMutex_);
            latestSample_ = s;
            samples_.push_back(std::move(s));
        }
    });
}

void ResourceMonitor::stopMonitoring() {
    bool wasRunning = monitoring_.exchange(false, std::memory_order_acq_rel);
    if (monitorThread_.joinable()) {
        monitorThread_.join();
    }
    if (wasRunning) {
        std::lock_guard<std::mutex> lock(samplesMutex_);
        if (samples_.empty()) {
            ResourceSample s = sampleNow(0);
            latestSample_ = s;
            samples_.push_back(std::move(s));
        }
    }
}

ResourceSample ResourceMonitor::getLatestSample() const {
    std::lock_guard<std::mutex> lock(samplesMutex_);
    return latestSample_;
}

std::vector<ResourceSample> ResourceMonitor::getSamples() const {
    std::lock_guard<std::mutex> lock(samplesMutex_);
    return samples_;
}

ResourceSummary ResourceMonitor::getSummary() const {
    std::lock_guard<std::mutex> lock(samplesMutex_);
    ResourceSummary summary;
    summary.sampleCount = samples_.size();
    if (samples_.empty()) {
        return summary;
    }

    double sumCpu = 0.0;
    double sumMem = 0.0;
    size_t validCount = 0;

    for (const auto& s : samples_) {
        if (!s.metricsAvailable) continue;
        sumCpu += s.cpuUsagePercent;
        sumMem += s.memoryUsagePercent;
        summary.maxCpuPercent = std::max(summary.maxCpuPercent, s.cpuUsagePercent);
        summary.peakProcessMemoryMB = std::max(summary.peakProcessMemoryMB, s.processMemoryMB);
        ++validCount;
    }

    if (validCount > 0) {
        summary.metricsAvailable = true;
        summary.avgCpuPercent = sumCpu / static_cast<double>(validCount);
        summary.avgMemoryPercent = sumMem / static_cast<double>(validCount);
    }
    return summary;
}

void ResourceMonitor::clearSamples() {
    std::lock_guard<std::mutex> lock(samplesMutex_);
    samples_.clear();
    latestSample_ = ResourceSample{};
}

uint32_t ResourceMonitor::getHardwareConcurrency() {
    SYSTEM_INFO sysInfo{};
    GetSystemInfo(&sysInfo);
    if (sysInfo.dwNumberOfProcessors > 0) {
        return static_cast<uint32_t>(sysInfo.dwNumberOfProcessors);
    }
    unsigned int hw = std::thread::hardware_concurrency();
    return hw > 0 ? static_cast<uint32_t>(hw) : 1;
}

std::string ResourceMonitor::getSystemInfoSummary() {
    ResourceMonitor temp;
    // Brief 120ms delta so an immediate CPU reading is valid
    temp.sampleNow(0);
    std::this_thread::sleep_for(std::chrono::milliseconds(120));
    ResourceSample s = temp.sampleNow(0);

    std::ostringstream oss;
    oss << std::fixed << std::setprecision(2);
    oss << "  Logical CPU Cores    : " << getHardwareConcurrency() << "\n";
    if (s.metricsAvailable) {
        oss << "  System CPU Usage     : " << s.cpuUsagePercent << " %\n"
            << "  Physical Memory Used : " << s.memoryUsedMB << " MB / "
            << s.memoryTotalMB << " MB (" << s.memoryUsagePercent << " %)\n"
            << "  Process Working Set  : " << s.processMemoryMB << " MB\n";
    } else {
        oss << "  System Metrics       : Unavailable\n";
    }
    return oss.str();
}

} // namespace parascan
