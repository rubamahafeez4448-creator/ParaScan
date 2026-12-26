#pragma once

#include "models.h"
#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace parascan {

// Monitors system CPU, physical memory, and process working set using Windows APIs.
class ResourceMonitor {
public:
    ResourceMonitor();
    ~ResourceMonitor();

    ResourceMonitor(const ResourceMonitor&) = delete;
    ResourceMonitor& operator=(const ResourceMonitor&) = delete;

    // Captures a single immediate resource snapshot safely.
    ResourceSample sampleNow(uint32_t activeThreads = 0);

    // Starts/stops periodic background sampling during a scan.
    void startMonitoring(uint32_t intervalMs = 200);
    void stopMonitoring();

    ResourceSample getLatestSample() const;
    std::vector<ResourceSample> getSamples() const;
    ResourceSummary getSummary() const;
    void clearSamples();

    static uint32_t getHardwareConcurrency();
    static std::string getSystemInfoSummary();

private:
    bool readCpuTimes(uint64_t& idle, uint64_t& kernel, uint64_t& user) const;
    static std::string currentIsoTimestamp();

    mutable std::mutex samplesMutex_;
    std::vector<ResourceSample> samples_;
    ResourceSample latestSample_;

    mutable std::mutex cpuMutex_;
    bool hasPrevCpuTimes_ = false;
    uint64_t prevIdle_ = 0;
    uint64_t prevKernel_ = 0;
    uint64_t prevUser_ = 0;

    std::atomic<bool> monitoring_{false};
    std::thread monitorThread_;
};

} // namespace parascan
