#pragma once

#include "models.h"
#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

struct sqlite3;

namespace parascan {

// Persistent SQLite storage manager implementing prepared-statement CRUD,
// foreign keys, transactions, and duplicate prevention across all 6 tables.
class DatabaseManager {
public:
    explicit DatabaseManager(const std::string& dbPath = "database/parascan.db");
    ~DatabaseManager();

    DatabaseManager(const DatabaseManager&) = delete;
    DatabaseManager& operator=(const DatabaseManager&) = delete;

    bool initialize();
    bool isOpen() const;
    std::string getLastError() const;
    std::string getDatabasePath() const;

    // CRUD: scans
    int64_t createScan(const ScanRecord& record);
    bool updateScanStatus(int64_t scanId,
                          ScanStatus status,
                          uint64_t totalFiles,
                          uint64_t suspiciousFiles,
                          uint64_t totalBytes,
                          double durationMs,
                          const std::string& completedAt);
    bool deleteScan(int64_t scanId);
    std::vector<ScanRecord> getAllScans() const;
    bool getScanById(int64_t scanId, ScanRecord& outRecord) const;

    // CRUD: scanned_files, threats, and scan_results (transactional)
    bool saveScanResults(int64_t scanId,
                         const std::vector<FileScanResult>& results,
                         const std::string& summaryText);
    std::vector<FileScanResult> getScannedFilesByScan(int64_t scanId) const;
    std::vector<FileScanResult> getSuspiciousFiles(int64_t scanId = -1) const;
    std::vector<ThreatFinding> getThreatsByScan(int64_t scanId) const;
    bool getScanResultSummary(int64_t scanId, std::string& outSummary) const;

    // CRUD: workers
    bool upsertWorker(const WorkerInfo& worker);
    std::vector<WorkerInfo> getWorkers() const;
    bool deleteWorker(const std::string& workerId);

    // CRUD: performance
    bool savePerformance(const PerformanceMetrics& metrics);
    std::vector<PerformanceMetrics> getPerformanceHistory() const;
    bool getLatestSequentialDuration(const std::string& targetPath, double& outDurationMs) const;

private:
    bool executeSql(const std::string& sql);
    bool createTables();
    void setError(const std::string& msg) const;

    std::string dbPath_;
    sqlite3* db_ = nullptr;
    mutable std::mutex dbMutex_;
    mutable std::string lastError_;
};

} // namespace parascan
