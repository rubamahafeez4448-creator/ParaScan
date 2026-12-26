#pragma once

#include "config.h"
#include "database_manager.h"
#include "models.h"
#include "resource_monitor.h"
#include "synchronization_manager.h"
#include "task_scheduler.h"
#include "threat_detector.h"
#include "thread_manager.h"
#include <atomic>
#include <string>
#include <utility>
#include <vector>

namespace parascan {

// Coordinates file discovery, sequential scanning, and multithreaded parallel scanning.
class Scanner {
public:
    Scanner(const ScanConfig& config, DatabaseManager& db);

    void updateConfig(const ScanConfig& config);
    const ScanConfig& getConfig() const;

    // Collects regular files under targetPath along with file sizes.
    static std::vector<std::pair<std::string, uint64_t>> collectFiles(
        const std::string& targetPath,
        bool recursive,
        std::vector<std::string>& outDiscoveryErrors);

    ScanSummary scanSingleFile(const std::string& filePath, bool persist = true);
    ScanSummary scanSequential(const std::string& targetPath, bool persist = true);
    ScanSummary scanParallel(const std::string& targetPath, bool persist = true);

    void requestCancellation();

private:
    ScanSummary finalizeAndPersist(ScanRecord& record,
                                     std::vector<FileScanResult> results,
                                     const ResourceSummary& resources,
                                     const std::vector<WorkerInfo>& workers,
                                     uint64_t discoveryErrorCount,
                                     bool persist);

    static std::string nowTimestamp();

    ScanConfig config_;
    DatabaseManager& db_;
    ThreatDetector detector_;
    SynchronizationManager syncManager_;
    ResourceMonitor resourceMonitor_;
    std::atomic<bool> cancelFlag_{false};
};

} // namespace parascan
