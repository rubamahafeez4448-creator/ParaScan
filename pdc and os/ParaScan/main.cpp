#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#endif

#include "config.h"
#include "database_manager.h"
#include "distributed_manager.h"
#include "performance_analyzer.h"
#include "resource_monitor.h"
#include "scanner.h"
#include "task_scheduler.h"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <limits>
#include <sstream>
#include <string>
#include <vector>

namespace {

const char* kConfigFilePath = "database/parascan.cfg";
const char* kBenchmarkCsvPath = "database/benchmark_results.csv";

std::atomic<bool> gCtrlCRequested{false};
std::atomic<bool> gScanInProgress{false};
std::atomic<parascan::Scanner*> gActiveScanner{nullptr};
std::atomic<parascan::DistributedManager*> gActiveDistManager{nullptr};

struct ActiveScanGuard {
    ActiveScanGuard() {
        gCtrlCRequested.store(false, std::memory_order_release);
        gScanInProgress.store(true, std::memory_order_release);
    }
    ~ActiveScanGuard() {
        gScanInProgress.store(false, std::memory_order_release);
    }
};

#ifdef _WIN32
BOOL WINAPI consoleCtrlHandler(DWORD ctrlType) {
    if (ctrlType == CTRL_C_EVENT || ctrlType == CTRL_BREAK_EVENT) {
        if (!gScanInProgress.load(std::memory_order_acquire)) {
            return FALSE; // Idle at menu prompt: allow normal termination
        }
        gCtrlCRequested.store(true, std::memory_order_release);
        if (auto* s = gActiveScanner.load(std::memory_order_acquire)) {
            s->requestCancellation();
        }
        if (auto* d = gActiveDistManager.load(std::memory_order_acquire)) {
            d->requestCancellation();
        }
        const char msg[] = "\n[Signal] Ctrl+C received - cancelling active scan cleanly...\n";
        DWORD written = 0;
        WriteFile(GetStdHandle(STD_ERROR_HANDLE), msg,
                  static_cast<DWORD>(std::strlen(msg)), &written, nullptr);
        return TRUE;
    }
    return FALSE;
}
#endif

std::string readLineTrimmed(const std::string& prompt) {
    std::cout << prompt;
    std::string line;
    if (!std::getline(std::cin, line)) {
        return "";
    }
    size_t start = 0;
    while (start < line.size() && (line[start] == ' ' || line[start] == '\t' || line[start] == '"')) {
        ++start;
    }
    size_t end = line.size();
    while (end > start &&
           (line[end - 1] == ' ' || line[end - 1] == '\t' || line[end - 1] == '"' ||
            line[end - 1] == '\r')) {
        --end;
    }
    return line.substr(start, end - start);
}

int readIntChoice(const std::string& prompt, int minVal, int maxVal) {
    while (true) {
        std::string raw = readLineTrimmed(prompt);
        if (!std::cin) return minVal - 1;
        if (raw.empty()) return minVal - 1;
        try {
            int val = std::stoi(raw);
            if (val >= minVal && val <= maxVal) {
                return val;
            }
        } catch (...) {
        }
        std::cout << "  Please enter a valid number between " << minVal << " and " << maxVal << ".\n";
    }
}

void printScanSummary(const parascan::ScanSummary& summary) {
    std::cout << "\n==================== SCAN SUMMARY ====================\n"
              << "  Scan ID          : " << summary.record.scanId << "\n"
              << "  Target Path      : " << summary.record.targetPath << "\n"
              << "  Mode             : " << parascan::toString(summary.record.mode) << "\n"
              << "  Scheduling       : " << parascan::toString(summary.record.schedulingPolicy) << "\n"
              << "  Status           : " << parascan::toString(summary.record.status) << "\n"
              << "  Files Scanned    : " << summary.record.totalFiles << "\n"
              << "  Suspicious Files : " << summary.record.suspiciousFiles << "\n"
              << "  Access Errors    : " << summary.errorFiles << "\n"
              << std::fixed << std::setprecision(2)
              << "  Duration         : " << summary.record.durationMs << " ms\n"
              << "  Throughput       : " << summary.performance.throughputFilesPerSec << " files/s ("
              << summary.performance.throughputMBPerSec << " MB/s)\n"
              << "  Workers/Threads  : " << summary.record.workerCount << "\n"
              << "  Worker Util.     : " << summary.performance.workerUtilizationPercent << " %\n";

    if (summary.resources.metricsAvailable) {
        std::cout << "  Avg System CPU   : " << summary.resources.avgCpuPercent << " %\n"
                  << "  Peak Process Mem : " << summary.resources.peakProcessMemoryMB << " MB\n";
    }

    if (!summary.workers.empty()) {
        std::cout << "\n  Worker Breakdown:\n";
        for (const auto& w : summary.workers) {
            std::cout << "    - " << w.workerId << " [" << w.mode << ", "
                      << parascan::toString(w.state) << "] completed=" << w.tasksCompleted
                      << ", failed=" << w.tasksFailed
                      << ", activeTime=" << w.totalProcessingMs << " ms\n";
        }
    }

    if (summary.record.status == parascan::ScanStatus::FAILED) {
        std::cout << "  [WARNING] Scan failed (check target path, permissions, or worker connectivity).\n";
    }
    if (summary.errorFiles > 0) {
        for (const auto& f : summary.results) {
            if (f.accessError) {
                std::cout << "  [ERROR] " << f.filePath << " -> " << f.errorMessage << "\n";
            }
        }
    }

    if (summary.record.suspiciousFiles > 0) {
        std::cout << "\n  Suspicious Detections:\n";
        for (const auto& f : summary.results) {
            if (!f.isSuspicious) continue;
            std::cout << "    [" << parascan::toString(f.maxSeverity) << "] " << f.filePath
                      << " (worker: " << f.workerId << ")\n";
            if (!f.sha256Hash.empty()) {
                std::cout << "      SHA-256: " << f.sha256Hash << "\n";
            }
            for (const auto& t : f.threats) {
                std::cout << "      * " << t.ruleName << " (" << t.category << "): "
                          << t.description << " [" << t.matchedToken << "]\n";
            }
        }
    }
    std::cout << "======================================================\n";
}

void handleManageConfig(parascan::ScanConfig& config, parascan::Scanner& scanner,
                        parascan::DistributedManager& distManager) {
    while (true) {
        std::cout << "\n--- Scanning Configuration ---\n"
                  << config.summaryString() << "\n"
                  << "  1. Set worker thread count\n"
                  << "  2. Set CPU scheduling policy (FIFO / PRIORITY)\n"
                  << "  3. Toggle SHA-256 hashing\n"
                  << "  4. Toggle recursive directory traversal\n"
                  << "  5. Add suspicious extension\n"
                  << "  6. Remove suspicious extension\n"
                  << "  7. Add suspicious filename pattern\n"
                  << "  8. Add suspicious content rule\n"
                  << "  9. Set distributed master port & default worker count\n"
                  << " 10. Save configuration to disk\n"
                  << " 11. Reset to defaults\n"
                  << "  0. Back to main menu\n";

        int c = readIntChoice("Select option: ", 0, 11);
        if (!std::cin || c <= 0) break;

        switch (c) {
            case 1: {
                int threads = readIntChoice("Enter thread count (1-64): ", 1, 64);
                if (threads >= 1) config.threadCount = static_cast<uint32_t>(threads);
                break;
            }
            case 2: {
                std::cout << "  1. FIFO (First-Come, First-Served)\n"
                          << "  2. PRIORITY (Risk + SJF weighted with FIFO tie-break)\n";
                int p = readIntChoice("Select policy: ", 1, 2);
                if (p == 1) config.schedulingPolicy = parascan::SchedulingPolicy::FIFO;
                if (p == 2) config.schedulingPolicy = parascan::SchedulingPolicy::PRIORITY;
                std::cout << "  " << parascan::TaskScheduler::describePolicy(config.schedulingPolicy)
                          << "\n";
                break;
            }
            case 3:
                config.computeSha256 = !config.computeSha256;
                std::cout << "  SHA-256 hashing is now "
                          << (config.computeSha256 ? "ENABLED" : "DISABLED") << ".\n";
                break;
            case 4:
                config.recursive = !config.recursive;
                std::cout << "  Recursive traversal is now "
                          << (config.recursive ? "ENABLED" : "DISABLED") << ".\n";
                break;
            case 5: {
                std::string ext = readLineTrimmed("Enter extension (e.g. .vbs): ");
                std::cout << (config.addSuspiciousExtension(ext) ? "  Added.\n" : "  Already present or invalid.\n");
                break;
            }
            case 6: {
                std::string ext = readLineTrimmed("Enter extension to remove: ");
                std::cout << (config.removeSuspiciousExtension(ext) ? "  Removed.\n" : "  Not found.\n");
                break;
            }
            case 7: {
                std::string pat = readLineTrimmed("Enter filename keyword: ");
                std::cout << (config.addFilenamePattern(pat) ? "  Added.\n" : "  Already present or invalid.\n");
                break;
            }
            case 8: {
                std::string pat = readLineTrimmed("Enter content signature string: ");
                std::cout << (config.addContentPattern(pat) ? "  Added.\n" : "  Already present or invalid.\n");
                break;
            }
            case 9: {
                int port = readIntChoice("Enter master TCP port (1024-65535): ", 1024, 65535);
                if (port >= 1024) config.masterPort = static_cast<uint16_t>(port);
                int wc = readIntChoice("Enter default local distributed workers (1-16): ", 1, 16);
                if (wc >= 1) config.defaultDistributedWorkers = static_cast<uint32_t>(wc);
                break;
            }
            case 10:
                std::cout << (config.saveToFile(kConfigFilePath)
                                  ? "  Saved configuration to database/parascan.cfg.\n"
                                  : "  Failed to save configuration.\n");
                break;
            case 11:
                config.resetDefaults();
                std::cout << "  Configuration reset to defaults.\n";
                break;
            default:
                break;
        }
        scanner.updateConfig(config);
        distManager.updateConfig(config);
    }
}

void handleViewScanHistory(parascan::DatabaseManager& db) {
    auto scans = db.getAllScans();
    if (scans.empty()) {
        std::cout << "\n  No scan records found in SQLite database.\n";
        return;
    }

    std::cout << "\n=== SCAN HISTORY (SQLite) ===\n"
              << "  ID  | Mode        | Policy   | Status    | Files | Susp | Duration(ms) | Target\n"
              << "  ----+-------------+----------+-----------+-------+------+--------------+----------------\n";
    for (const auto& s : scans) {
        std::cout << "  " << std::setw(3) << s.scanId << " | "
                  << std::setw(11) << std::left << parascan::toString(s.mode) << " | "
                  << std::setw(8) << parascan::toString(s.schedulingPolicy) << " | "
                  << std::setw(9) << parascan::toString(s.status) << std::right << " | "
                  << std::setw(5) << s.totalFiles << " | "
                  << std::setw(4) << s.suspiciousFiles << " | "
                  << std::setw(12) << std::fixed << std::setprecision(2) << s.durationMs << " | "
                  << s.targetPath << "\n";
    }

    std::cout << "\n  1. Inspect scan details by ID\n"
              << "  2. Delete a scan record by ID\n"
              << "  0. Return\n";
    int sub = readIntChoice("Select option: ", 0, 2);
    if (sub == 1) {
        std::string idStr = readLineTrimmed("Enter Scan ID: ");
        try {
            int64_t id = std::stoll(idStr);
            parascan::ScanRecord rec;
            if (!db.getScanById(id, rec)) {
                std::cout << "  Scan ID not found.\n";
                return;
            }
            std::string sumText;
            db.getScanResultSummary(id, sumText);
            std::cout << "\n  Summary: " << sumText << "\n";
            auto files = db.getScannedFilesByScan(id);
            for (const auto& f : files) {
                std::cout << "    " << (f.isSuspicious ? "[SUSPICIOUS] " : "[CLEAN]      ")
                          << f.fileName << " (" << f.fileSizeBytes << " B, worker=" << f.workerId
                          << ")\n";
            }
        } catch (...) {
            std::cout << "  Invalid Scan ID.\n";
        }
    } else if (sub == 2) {
        std::string idStr = readLineTrimmed("Enter Scan ID to delete: ");
        try {
            int64_t id = std::stoll(idStr);
            if (db.deleteScan(id)) {
                std::cout << "  Scan #" << id << " and all cascaded child records deleted.\n";
            } else {
                std::cout << "  Scan ID not found.\n";
            }
        } catch (...) {
            std::cout << "  Invalid Scan ID.\n";
        }
    }
}

void handleViewSuspiciousFiles(parascan::DatabaseManager& db) {
    auto files = db.getSuspiciousFiles(-1);
    if (files.empty()) {
        std::cout << "\n  No suspicious files recorded in SQLite database.\n";
        return;
    }

    std::cout << "\n=== SUSPICIOUS FILES LOG (SQLite) ===\n";
    for (const auto& f : files) {
        std::cout << "  [" << parascan::toString(f.maxSeverity) << "] " << f.filePath << "\n"
                  << "    Size: " << f.fileSizeBytes << " B | Worker: " << f.workerId
                  << " | Scanned: " << f.scannedAt << "\n";
        if (!f.sha256Hash.empty()) {
            std::cout << "    SHA-256: " << f.sha256Hash << "\n";
        }
        for (const auto& t : f.threats) {
            std::cout << "    - " << t.ruleName << " (" << parascan::toString(t.severity) << "): "
                      << t.description << " [" << t.matchedToken << "]\n";
        }
    }
}

void handlePerformanceComparison(parascan::Scanner& scanner, parascan::DatabaseManager& db) {
    std::cout << "\n=== PERFORMANCE HISTORY & BENCHMARK ===\n";
    auto history = db.getPerformanceHistory();
    std::cout << parascan::PerformanceAnalyzer::formatHistoryComparison(history);

    std::cout << "\n  1. Run live scaling benchmark (1T / 2T / 4T) & export CSV\n"
              << "  2. Export SQLite performance history to " << kBenchmarkCsvPath << "\n"
              << "  0. Back to main menu\n";
    int sub = readIntChoice("Select option: ", 0, 2);
    if (sub == 2) {
        if (history.empty()) {
            std::cout << "  No performance history available to export.\n";
            return;
        }
        std::cout << (parascan::PerformanceAnalyzer::exportBenchmarkCsv(kBenchmarkCsvPath, history)
                          ? "  Exported performance history to database/benchmark_results.csv.\n"
                          : "  Failed to export CSV file.\n");
        return;
    }
    if (sub != 1) return;

    std::string dir = readLineTrimmed("Enter directory path to benchmark: ");
    if (dir.empty()) return;

    parascan::ScanConfig originalCfg = scanner.getConfig();
    std::vector<parascan::PerformanceMetrics> exported;
    {
        ActiveScanGuard guard;
        std::cout << "  Running Sequential baseline (1 thread)...\n";
        auto seqSum = scanner.scanSequential(dir, true);
        exported.push_back(seqSum.performance);

        if (!gCtrlCRequested.load(std::memory_order_acquire)) {
            parascan::ScanConfig cfg2 = originalCfg;
            cfg2.threadCount = 2;
            scanner.updateConfig(cfg2);
            std::cout << "  Running Parallel scan (2 threads, "
                      << parascan::toString(cfg2.schedulingPolicy) << ")...\n";
            auto par2 = scanner.scanParallel(dir, true);
            exported.push_back(par2.performance);
            std::cout << parascan::PerformanceAnalyzer::formatComparisonReport(seqSum, par2);
        }

        if (!gCtrlCRequested.load(std::memory_order_acquire)) {
            parascan::ScanConfig cfg4 = originalCfg;
            cfg4.threadCount = 4;
            scanner.updateConfig(cfg4);
            std::cout << "  Running Parallel scan (4 threads, "
                      << parascan::toString(cfg4.schedulingPolicy) << ")...\n";
            auto par4 = scanner.scanParallel(dir, true);
            exported.push_back(par4.performance);
            std::cout << parascan::PerformanceAnalyzer::formatComparisonReport(seqSum, par4);
        }
    }
    scanner.updateConfig(originalCfg);

    if (parascan::PerformanceAnalyzer::exportBenchmarkCsv(kBenchmarkCsvPath, exported)) {
        std::cout << "  Saved benchmark CSV to " << kBenchmarkCsvPath << "\n";
    } else {
        std::cout << "  [WARNING] Failed to write benchmark CSV to " << kBenchmarkCsvPath << "\n";
    }
}

} // namespace

int main(int argc, char* argv[]) {
    parascan::ScanConfig config;
    config.loadFromFile(kConfigFilePath);

    // Optional headless worker mode if user launches main binary with --worker
    if (argc > 1 && std::string(argv[1]) == "--worker") {
        std::string host = config.masterHost;
        uint16_t port = config.masterPort;
        std::string id = "worker-cli";
        for (int i = 2; i < argc; ++i) {
            std::string a = argv[i];
            if (a == "--host" && i + 1 < argc) host = argv[++i];
            else if (a == "--port" && i + 1 < argc) {
                try {
                    int parsedPort = std::stoi(argv[++i]);
                    if (parsedPort < 1 || parsedPort > 65535) {
                        std::cerr << "[ERROR] Invalid --port value (must be 1-65535).\n";
                        return 1;
                    }
                    port = static_cast<uint16_t>(parsedPort);
                } catch (...) {
                    std::cerr << "[ERROR] Invalid --port value (expected integer 1-65535).\n";
                    return 1;
                }
            }
            else if (a == "--id" && i + 1 < argc) id = argv[++i];
        }
        parascan::DistributedWorkerClient client(id, config);
        return client.run(host, port) ? 0 : 1;
    }

    parascan::DatabaseManager db(config.databasePath);
    if (!db.initialize()) {
        std::cerr << "[ERROR] Failed to initialize SQLite database: " << db.getLastError() << "\n";
        return 1;
    }

    parascan::Scanner scanner(config, db);
    parascan::DistributedManager distManager(config, db);

    gActiveScanner.store(&scanner, std::memory_order_release);
    gActiveDistManager.store(&distManager, std::memory_order_release);
#ifdef _WIN32
    SetConsoleCtrlHandler(consoleCtrlHandler, TRUE);
#endif

    std::cout << "======================================================\n"
              << "   ParaScan - Parallel & Distributed File Scanner\n"
              << "   OS & PDC Backend Engine (C++17 / SQLite / Winsock2)\n"
              << "======================================================\n"
              << "  Database : " << db.getDatabasePath() << "\n"
              << "  CPU Cores: " << parascan::ResourceMonitor::getHardwareConcurrency() << "\n";

    while (true) {
        std::cout << "\n---------------------- MAIN MENU ----------------------\n"
                  << "  1. Scan a directory\n"
                  << "  2. Scan a single file\n"
                  << "  3. Run sequential scanning\n"
                  << "  4. Run parallel scanning\n"
                  << "  5. Start distributed scanning\n"
                  << "  6. View scan history\n"
                  << "  7. View suspicious files\n"
                  << "  8. View performance comparison\n"
                  << "  9. View system resource information\n"
                  << " 10. Manage scanning configuration\n"
                  << " 11. Exit\n"
                  << "-------------------------------------------------------\n";

        int choice = readIntChoice("Enter choice (1-11): ", 1, 11);
        if (!std::cin || choice == 11) {
            std::cout << "Shutting down ParaScan cleanly. Goodbye.\n";
            break;
        }

        switch (choice) {
            case 1: {
                std::string path = readLineTrimmed("Enter directory path: ");
                if (path.empty()) break;
                std::cout << "  1. Parallel (" << config.threadCount << " threads, "
                          << parascan::toString(config.schedulingPolicy) << ")\n"
                          << "  2. Sequential (1 thread)\n";
                int modeChoice = readIntChoice("Choose mode: ", 1, 2);
                auto summary = [&]() {
                    ActiveScanGuard guard;
                    return (modeChoice == 2) ? scanner.scanSequential(path, true)
                                             : scanner.scanParallel(path, true);
                }();
                printScanSummary(summary);
                break;
            }
            case 2: {
                std::string path = readLineTrimmed("Enter file path: ");
                if (path.empty()) break;
                ActiveScanGuard guard;
                auto summary = scanner.scanSingleFile(path, true);
                printScanSummary(summary);
                break;
            }
            case 3: {
                std::string path = readLineTrimmed("Enter directory path for sequential scan: ");
                if (path.empty()) break;
                ActiveScanGuard guard;
                auto summary = scanner.scanSequential(path, true);
                printScanSummary(summary);
                break;
            }
            case 4: {
                std::string path = readLineTrimmed("Enter directory path for parallel scan: ");
                if (path.empty()) break;
                std::cout << "  Active Scheduling Policy: "
                          << parascan::TaskScheduler::describePolicy(config.schedulingPolicy) << "\n";
                ActiveScanGuard guard;
                auto summary = scanner.scanParallel(path, true);
                printScanSummary(summary);
                break;
            }
            case 5: {
                std::string path = readLineTrimmed("Enter directory path for distributed scan: ");
                if (path.empty()) break;
                std::cout << "  1. Auto-spawn local worker OS processes (parascan_worker.exe)\n"
                          << "  2. Wait for external/remote TCP workers\n";
                int dmode = readIntChoice("Choose distributed mode: ", 1, 2);
                uint32_t spawnCount = 0;
                uint32_t waitMs = 6000;
                if (dmode == 1) {
                    int wc = readIntChoice("Number of worker processes to spawn (1-16): ", 1, 16);
                    spawnCount = static_cast<uint32_t>(std::max(1, wc));
                } else {
                    int sec = readIntChoice("Seconds to wait for external workers (5-120): ", 5, 120);
                    waitMs = static_cast<uint32_t>(std::max(5, sec) * 1000);
                }

                ActiveScanGuard guard;
                auto summary = distManager.runDistributedScan(
                    path, spawnCount, true, waitMs,
                    [dmode](uint16_t boundPort) {
                        std::cout << "  [Distributed Master] Listening on TCP port " << boundPort
                                  << "\n";
                        if (dmode == 2) {
                            std::cout << "  Start worker(s) now with:\n"
                                      << "    parascan_worker.exe --host 127.0.0.1 --port "
                                      << boundPort << " --id worker-1\n";
                        }
                    });
                printScanSummary(summary);
                break;
            }
            case 6:
                handleViewScanHistory(db);
                break;
            case 7:
                handleViewSuspiciousFiles(db);
                break;
            case 8:
                handlePerformanceComparison(scanner, db);
                break;
            case 9:
                std::cout << "\n=== SYSTEM RESOURCE MONITOR (Windows API) ===\n"
                          << parascan::ResourceMonitor::getSystemInfoSummary();
                break;
            case 10:
                handleManageConfig(config, scanner, distManager);
                break;
            default:
                break;
        }

        if (gCtrlCRequested.load(std::memory_order_acquire)) {
            std::cout << "Exiting after graceful Ctrl+C cancellation. Goodbye.\n";
            break;
        }
    }

#ifdef _WIN32
    SetConsoleCtrlHandler(consoleCtrlHandler, FALSE);
#endif
    gActiveScanner.store(nullptr, std::memory_order_release);
    gActiveDistManager.store(nullptr, std::memory_order_release);
    return 0;
}
