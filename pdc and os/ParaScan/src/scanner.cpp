#include "scanner.h"
#include "high_res_timer.h"
#include "performance_analyzer.h"

#include <chrono>
#include <ctime>
#include <filesystem>
#include <iomanip>
#include <sstream>

namespace parascan {

Scanner::Scanner(const ScanConfig& config, DatabaseManager& db)
    : config_(config), db_(db), detector_(config) {}

void Scanner::updateConfig(const ScanConfig& config) {
    config_ = config;
    detector_.updateConfig(config);
}

const ScanConfig& Scanner::getConfig() const {
    return config_;
}

std::string Scanner::nowTimestamp() {
    return currentTimestamp();
}

std::vector<std::pair<std::string, uint64_t>> Scanner::collectFiles(
    const std::string& targetPath,
    bool recursive,
    std::vector<std::string>& outDiscoveryErrors) {

    std::vector<std::pair<std::string, uint64_t>> files;
    std::error_code ec;
    std::filesystem::path root(targetPath);

    if (!std::filesystem::exists(root, ec) || ec) {
        outDiscoveryErrors.push_back("Target path does not exist or is inaccessible: " + targetPath);
        return files;
    }

    if (std::filesystem::is_regular_file(root, ec) && !ec) {
        uint64_t sz = std::filesystem::file_size(root, ec);
        files.emplace_back(root.string(), ec ? 0ULL : sz);
        return files;
    }

    if (!std::filesystem::is_directory(root, ec) || ec) {
        outDiscoveryErrors.push_back("Target path is neither a file nor directory: " + targetPath);
        return files;
    }

    auto opts = std::filesystem::directory_options::skip_permission_denied;
    if (recursive) {
        std::filesystem::recursive_directory_iterator it(root, opts, ec);
        std::filesystem::recursive_directory_iterator end;
        for (; it != end; it.increment(ec)) {
            if (ec) {
                outDiscoveryErrors.push_back(ec.message());
                ec.clear();
                continue;
            }
            std::error_code fileEc;
            if (it->is_regular_file(fileEc) && !fileEc) {
                uint64_t sz = it->file_size(fileEc);
                files.emplace_back(it->path().string(), fileEc ? 0ULL : sz);
            }
        }
    } else {
        std::filesystem::directory_iterator it(root, opts, ec);
        std::filesystem::directory_iterator end;
        for (; it != end; it.increment(ec)) {
            if (ec) {
                outDiscoveryErrors.push_back(ec.message());
                ec.clear();
                continue;
            }
            std::error_code fileEc;
            if (it->is_regular_file(fileEc) && !fileEc) {
                uint64_t sz = it->file_size(fileEc);
                files.emplace_back(it->path().string(), fileEc ? 0ULL : sz);
            }
        }
    }

    return files;
}

void Scanner::requestCancellation() {
    cancelFlag_.store(true, std::memory_order_release);
    syncManager_.requestCancellation();
}

ScanSummary Scanner::scanSingleFile(const std::string& filePath, bool persist) {
    cancelFlag_.store(false, std::memory_order_release);

    ScanRecord record;
    record.targetPath = filePath;
    record.mode = ScanMode::SEQUENTIAL;
    record.schedulingPolicy = config_.schedulingPolicy;
    record.status = ScanStatus::RUNNING;
    record.threadCount = 1;
    record.workerCount = 1;
    record.startedAt = nowTimestamp();

    if (persist && db_.isOpen()) {
        record.scanId = db_.createScan(record);
    }

    HighResTimer timer;
    FileScanResult res = detector_.inspectFile(filePath, "local-seq");

    record.durationMs = timer.elapsedMs();
    record.completedAt = nowTimestamp();
    record.status = res.accessError ? ScanStatus::FAILED : ScanStatus::COMPLETED;

    ResourceSample sample = resourceMonitor_.sampleNow(1);
    ResourceSummary resSummary;
    resSummary.sampleCount = 1;
    resSummary.metricsAvailable = sample.metricsAvailable;
    resSummary.avgCpuPercent = sample.cpuUsagePercent;
    resSummary.maxCpuPercent = sample.cpuUsagePercent;
    resSummary.avgMemoryPercent = sample.memoryUsagePercent;
    resSummary.peakProcessMemoryMB = sample.processMemoryMB;

    WorkerInfo w;
    w.workerId = "local-seq";
    w.mode = "sequential";
    w.state = WorkerState::IDLE;
    w.tasksAssigned = 1;
    w.tasksCompleted = res.accessError ? 0 : 1;
    w.tasksFailed = res.accessError ? 1 : 0;
    w.totalProcessingMs = res.scanDurationMs;
    w.lastHeartbeat = record.completedAt;

    return finalizeAndPersist(record, {res}, resSummary, {w}, 0, persist);
}

ScanSummary Scanner::scanSequential(const std::string& targetPath, bool persist) {
    cancelFlag_.store(false, std::memory_order_release);

    ScanRecord record;
    record.targetPath = targetPath;
    record.mode = ScanMode::SEQUENTIAL;
    record.schedulingPolicy = SchedulingPolicy::FIFO;
    record.status = ScanStatus::RUNNING;
    record.threadCount = 1;
    record.workerCount = 1;
    record.startedAt = nowTimestamp();

    if (persist && db_.isOpen()) {
        record.scanId = db_.createScan(record);
    }

    std::vector<std::string> discoveryErrors;
    auto files = collectFiles(targetPath, config_.recursive, discoveryErrors);

    resourceMonitor_.startMonitoring(config_.resourceSampleIntervalMs);
    HighResTimer timer;

    std::vector<FileScanResult> results;
    results.reserve(files.size());
    double processingMs = 0.0;
    uint64_t failedCount = 0;

    for (const auto& entry : files) {
        if (cancelFlag_.load(std::memory_order_acquire)) {
            record.status = ScanStatus::CANCELLED;
            break;
        }
        FileScanResult res = detector_.inspectFile(entry.first, "local-seq");
        processingMs += res.scanDurationMs;
        if (res.accessError) ++failedCount;
        results.push_back(std::move(res));
    }

    record.durationMs = timer.elapsedMs();
    resourceMonitor_.stopMonitoring();
    record.completedAt = nowTimestamp();
    if (files.empty() && !discoveryErrors.empty()) {
        record.status = ScanStatus::FAILED;
    } else if (record.status == ScanStatus::RUNNING) {
        record.status = ScanStatus::COMPLETED;
    }

    ResourceSummary resSummary = resourceMonitor_.getSummary();
    WorkerInfo w;
    w.workerId = "local-seq";
    w.mode = "sequential";
    w.state = WorkerState::IDLE;
    w.tasksAssigned = files.size();
    w.tasksCompleted = results.size() - failedCount;
    w.tasksFailed = failedCount;
    w.totalProcessingMs = processingMs;
    w.lastHeartbeat = record.completedAt;

    return finalizeAndPersist(record, std::move(results), resSummary, {w},
                              discoveryErrors.size(), persist);
}

ScanSummary Scanner::scanParallel(const std::string& targetPath, bool persist) {
    cancelFlag_.store(false, std::memory_order_release);

    uint32_t numThreads = std::max<uint32_t>(1, config_.threadCount);

    ScanRecord record;
    record.targetPath = targetPath;
    record.mode = ScanMode::PARALLEL;
    record.schedulingPolicy = config_.schedulingPolicy;
    record.status = ScanStatus::RUNNING;
    record.threadCount = numThreads;
    record.workerCount = numThreads;
    record.startedAt = nowTimestamp();

    if (persist && db_.isOpen()) {
        record.scanId = db_.createScan(record);
    }

    std::vector<std::string> discoveryErrors;
    auto files = collectFiles(targetPath, config_.recursive, discoveryErrors);

    TaskScheduler scheduler(config_.schedulingPolicy);
    scheduler.enqueueBatch(files, config_);
    scheduler.markNoMoreTasks();

    syncManager_.reset(files.size());
    ThreadManager threadManager;

    resourceMonitor_.startMonitoring(config_.resourceSampleIntervalMs);
    HighResTimer timer;

    if (!files.empty()) {
        threadManager.startWorkers(numThreads, [this, &scheduler, &threadManager](
                                                   uint32_t workerIdx,
                                                   const std::string& workerId) {
            ScanTask task;
            while (scheduler.dequeueBlocking(task, cancelFlag_)) {
                if (cancelFlag_.load(std::memory_order_acquire)) break;
                FileScanResult res = detector_.inspectFile(task.filePath, workerId);
                threadManager.recordThreadTask(workerIdx, res.scanDurationMs, res.accessError);
                syncManager_.addResult(std::move(res));
            }
        });
        threadManager.waitForAll();
    }

    record.durationMs = timer.elapsedMs();
    resourceMonitor_.stopMonitoring();
    record.completedAt = nowTimestamp();
    if (cancelFlag_.load(std::memory_order_acquire)) {
        record.status = ScanStatus::CANCELLED;
    } else if (files.empty() && !discoveryErrors.empty()) {
        record.status = ScanStatus::FAILED;
    } else {
        record.status = ScanStatus::COMPLETED;
    }

    std::vector<FileScanResult> results = syncManager_.takeResults();
    ResourceSummary resSummary = resourceMonitor_.getSummary();

    std::vector<WorkerInfo> workerInfos;
    auto threadStats = threadManager.getStats();
    for (const auto& ts : threadStats) {
        WorkerInfo w;
        w.workerId = ts.workerId;
        w.host = "127.0.0.1";
        w.mode = "thread";
        w.state = WorkerState::IDLE;
        w.tasksAssigned = ts.tasksProcessed;
        w.tasksCompleted = ts.tasksProcessed - ts.tasksFailed;
        w.tasksFailed = ts.tasksFailed;
        w.totalProcessingMs = ts.activeTimeMs;
        w.lastHeartbeat = record.completedAt;
        workerInfos.push_back(std::move(w));
    }

    return finalizeAndPersist(record, std::move(results), resSummary, workerInfos,
                              discoveryErrors.size(), persist);
}

ScanSummary Scanner::finalizeAndPersist(ScanRecord& record,
                                        std::vector<FileScanResult> results,
                                        const ResourceSummary& resources,
                                        const std::vector<WorkerInfo>& workers,
                                        uint64_t discoveryErrorCount,
                                        bool persist) {
    uint64_t totalBytes = 0;
    uint64_t suspiciousCount = 0;
    uint64_t errorCount = discoveryErrorCount;

    for (const auto& r : results) {
        totalBytes += r.fileSizeBytes;
        if (r.isSuspicious) ++suspiciousCount;
        if (r.accessError) ++errorCount;
    }

    record.totalFiles = results.size();
    record.suspiciousFiles = suspiciousCount;
    record.totalBytes = totalBytes;
    if (record.status == ScanStatus::RUNNING) {
        record.status = ScanStatus::COMPLETED;
    }

    double baselineSeqMs = 0.0;
    if (record.mode != ScanMode::SEQUENTIAL && db_.isOpen()) {
        db_.getLatestSequentialDuration(record.targetPath, baselineSeqMs);
    }

    PerformanceMetrics perf =
        PerformanceAnalyzer::computeMetrics(record, resources, workers, baselineSeqMs);

    if (persist && db_.isOpen() && record.scanId > 0) {
        db_.updateScanStatus(record.scanId, record.status, record.totalFiles,
                             record.suspiciousFiles, record.totalBytes,
                             record.durationMs, record.completedAt);

        std::ostringstream sumOss;
        sumOss << toString(record.mode) << " scan of '" << record.targetPath
               << "' completed with " << record.totalFiles << " files, "
               << record.suspiciousFiles << " suspicious, "
               << errorCount << " errors in " << std::fixed << std::setprecision(2)
               << record.durationMs << " ms.";
        db_.saveScanResults(record.scanId, results, sumOss.str());
        db_.savePerformance(perf);

        for (const auto& w : workers) {
            db_.upsertWorker(w);
        }
    }

    ScanSummary summary;
    summary.record = record;
    summary.results = std::move(results);
    summary.performance = perf;
    summary.resources = resources;
    summary.workers = workers;
    summary.errorFiles = errorCount;
    return summary;
}

} // namespace parascan
