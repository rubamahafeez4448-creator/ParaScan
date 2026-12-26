#include "config.h"
#include "database_manager.h"
#include "distributed_manager.h"
#include "performance_analyzer.h"
#include "resource_monitor.h"
#include "scanner.h"
#include "sha256.h"
#include "synchronization_manager.h"
#include "task_scheduler.h"
#include "threat_detector.h"
#include "thread_manager.h"

#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;

namespace {

int gPassed = 0;
int gFailed = 0;

void assertTrue(bool cond, const std::string& label) {
    if (cond) {
        ++gPassed;
    } else {
        ++gFailed;
        std::cerr << "[FAIL] " << label << "\n";
    }
}

struct TempDirGuard {
    fs::path path;
    explicit TempDirGuard(const std::string& name) {
        path = fs::temp_directory_path() / ("parascan_test_" + name);
        std::error_code ec;
        fs::remove_all(path, ec);
        fs::create_directories(path, ec);
    }
    ~TempDirGuard() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
};

void writeTextFile(const fs::path& p, const std::string& content) {
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
}

void testSha256AndThreatDetection() {
    std::cout << "Running testSha256AndThreatDetection...\n";
    assertTrue(parascan::Sha256::hashString("") ==
                   "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
               "SHA-256 empty string NIST vector");
    assertTrue(parascan::Sha256::hashString("abc") ==
                   "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
               "SHA-256 'abc' NIST vector");

    TempDirGuard tmp("threats");
    fs::path cleanFile = tmp.path / "notes.txt";
    fs::path scriptFile = tmp.path / "updater.ps1";
    fs::path doubleExtFile = tmp.path / "invoice.pdf.exe";
    fs::path headerMismatchFile = tmp.path / "readme.txt";
    fs::path keywordFile = tmp.path / "keygen_helper.txt";
    fs::path apiPatternFile = tmp.path / "injector_sim.txt";

    writeTextFile(cleanFile, "Normal university project documentation.\n");
    writeTextFile(scriptFile, "Write-Host 'Checking'; Invoke-Expression $cmd\n");
    writeTextFile(doubleExtFile, "dummy binary placeholder");
    writeTextFile(headerMismatchFile, "MZ\x90\x00This pretends to be text");
    writeTextFile(keywordFile, "Safe text inside");
    writeTextFile(apiPatternFile, "// simulated pattern: CreateRemoteThread(hProc, ...);");

    parascan::ScanConfig cfg;
    parascan::ThreatDetector detector(cfg);

    auto cleanRes = detector.inspectFile(cleanFile.string());
    assertTrue(!cleanRes.isSuspicious && !cleanRes.accessError, "Clean file has no threats");
    assertTrue(cleanRes.sha256Hash.size() == 64, "SHA-256 computed for file");

    auto scriptRes = detector.inspectFile(scriptFile.string());
    assertTrue(scriptRes.isSuspicious && scriptRes.maxSeverity >= parascan::ThreatSeverity::HIGH,
               "Suspicious script content detected");

    auto doubleRes = detector.inspectFile(doubleExtFile.string());
    assertTrue(doubleRes.isSuspicious && doubleRes.maxSeverity >= parascan::ThreatSeverity::HIGH,
               "Double extension masquerade detected");

    auto mzRes = detector.inspectFile(headerMismatchFile.string());
    assertTrue(mzRes.isSuspicious && mzRes.maxSeverity == parascan::ThreatSeverity::CRITICAL,
               "PE MZ header in .txt flagged CRITICAL");

    auto keygenRes = detector.inspectFile(keywordFile.string());
    assertTrue(keygenRes.isSuspicious, "Filename pattern 'keygen' flagged");

    auto apiRes = detector.inspectFile(apiPatternFile.string());
    assertTrue(apiRes.isSuspicious && apiRes.maxSeverity == parascan::ThreatSeverity::CRITICAL,
               "Critical API content signature detected");

    auto missingRes = detector.inspectFile((tmp.path / "does_not_exist.txt").string());
    assertTrue(missingRes.accessError, "Missing file reports accessError safely");
}

void testSynchronizationAndDeadlockPrevention() {
    std::cout << "Running testSynchronizationAndDeadlockPrevention...\n";
    parascan::ThreadSafeQueue<int> q;
    std::atomic<int> sum{0};
    std::atomic<bool> cancel{false};

    std::thread producer([&]() {
        for (int i = 1; i <= 100; ++i) q.push(i);
        q.close();
    });

    std::vector<std::thread> consumers;
    for (int t = 0; t < 4; ++t) {
        consumers.emplace_back([&]() {
            int val = 0;
            while (q.waitPop(val, cancel)) {
                sum.fetch_add(val, std::memory_order_relaxed);
            }
        });
    }
    producer.join();
    for (auto& c : consumers) c.join();
    assertTrue(sum.load() == 5050, "ThreadSafeQueue concurrent sum == 5050");

    // Verify strict lock ordering prevents circular wait
    std::mutex m1, m2;
    bool threwOutOfOrder = false;
    {
        parascan::OrderedLockGuard g1(m1, parascan::LockLevel::RESULTS);
        try {
            parascan::OrderedLockGuard g2(m2, parascan::LockLevel::QUEUE);
        } catch (const std::logic_error&) {
            threwOutOfOrder = true;
        }
    }
    assertTrue(threwOutOfOrder, "OrderedLockGuard throws on lock hierarchy violation");

    bool validNestedOk = false;
    {
        parascan::OrderedLockGuard g1(m1, parascan::LockLevel::QUEUE);
        parascan::OrderedLockGuard g2(m2, parascan::LockLevel::RESULTS);
        validNestedOk = (parascan::SynchronizationManager::currentThreadLockLevel() ==
                         parascan::LockLevel::RESULTS);
    }
    assertTrue(validNestedOk &&
                   parascan::SynchronizationManager::currentThreadLockLevel() ==
                       parascan::LockLevel::NONE,
               "OrderedLockGuard allows ascending order and restores level on unwind");
}

void testTaskSchedulerPolicies() {
    std::cout << "Running testTaskSchedulerPolicies...\n";
    parascan::TaskScheduler fifo(parascan::SchedulingPolicy::FIFO);
    fifo.enqueue("first.txt", 100, 10);
    fifo.enqueue("second.exe", 100, 90);
    fifo.enqueue("third.txt", 100, 50);

    parascan::ScanTask t{};
    assertTrue(fifo.tryDequeue(t) && t.filePath == "first.txt", "FIFO pops first enqueued");
    assertTrue(fifo.tryDequeue(t) && t.filePath == "second.exe", "FIFO pops second enqueued");
    assertTrue(fifo.tryDequeue(t) && t.filePath == "third.txt", "FIFO pops third enqueued");

    parascan::TaskScheduler prio(parascan::SchedulingPolicy::PRIORITY);
    prio.enqueue("low.txt", 100, 20);
    prio.enqueue("high.exe", 100, 95);
    prio.enqueue("mid.bat", 100, 70);
    prio.enqueue("high_second.ps1", 100, 95);

    assertTrue(prio.tryDequeue(t) && t.filePath == "high.exe", "PRIORITY pops highest (FIFO tie)");
    assertTrue(prio.tryDequeue(t) && t.filePath == "high_second.ps1",
               "PRIORITY respects FIFO tie-breaker");
    assertTrue(prio.tryDequeue(t) && t.filePath == "mid.bat", "PRIORITY pops medium next");
    assertTrue(prio.tryDequeue(t) && t.filePath == "low.txt", "PRIORITY pops lowest last");

    // Dynamic priority aging: waiting low-priority task overtakes newly arrived higher-priority task
    parascan::TaskScheduler aged(parascan::SchedulingPolicy::PRIORITY);
    aged.setAgingIntervalMs(20, 10); // +10 priority per 20 ms wait
    aged.enqueue("starving_low.txt", 100, 20);
    std::this_thread::sleep_for(std::chrono::milliseconds(90)); // ~+40 boost -> effective ~60
    aged.enqueue("fresh_mid.ps1", 100, 50);

    assertTrue(aged.tryDequeue(t) && t.filePath == "starving_low.txt",
               "PRIORITY aging boosts starving low-priority task above fresh higher-priority task");
    assertTrue(aged.tryDequeue(t) && t.filePath == "fresh_mid.ps1",
               "PRIORITY aging dequeues remaining task after aged task");
}

void testDatabaseCrudAndPersistence() {
    std::cout << "Running testDatabaseCrudAndPersistence...\n";
    TempDirGuard tmp("db");
    std::string dbFile = (tmp.path / "test_parascan.db").string();
    int64_t scanId = -1;

    {
        parascan::DatabaseManager db(dbFile);
        assertTrue(db.initialize(), "Database initialize succeeds");

        parascan::ScanRecord rec;
        rec.targetPath = "C:\\Temp\\Sample";
        rec.mode = parascan::ScanMode::PARALLEL;
        rec.schedulingPolicy = parascan::SchedulingPolicy::PRIORITY;
        rec.status = parascan::ScanStatus::RUNNING;
        rec.threadCount = 4;
        rec.workerCount = 4;
        scanId = db.createScan(rec);
        assertTrue(scanId > 0, "createScan returns positive row id");

        parascan::FileScanResult f1;
        f1.filePath = "C:\\Temp\\Sample\\bad.bat";
        f1.fileName = "bad.bat";
        f1.extension = ".bat";
        f1.fileSizeBytes = 256;
        f1.sha256Hash = "abcd1234";
        f1.isSuspicious = true;
        f1.maxSeverity = parascan::ThreatSeverity::HIGH;
        f1.workerId = "thread-1";
        f1.threats.push_back({"SuspiciousContentSignature", "ContentRule", "cmd.exe /c",
                              parascan::ThreatSeverity::HIGH, "cmd.exe /c"});

        assertTrue(db.saveScanResults(scanId, {f1}, "Test summary"),
                   "saveScanResults transactional insert");
        // Re-inserting same file for same scan_id should update instead of duplicating
        assertTrue(db.saveScanResults(scanId, {f1}, "Test summary updated"),
                   "saveScanResults prevents duplicate file entries");

        assertTrue(db.updateScanStatus(scanId, parascan::ScanStatus::COMPLETED, 1, 1, 256, 12.5,
                                       "2026-12-14 11:00:00"),
                   "updateScanStatus succeeds");

        parascan::WorkerInfo w;
        w.workerId = "worker-test-1";
        w.host = "127.0.0.1";
        w.port = 9090;
        w.pid = 1234;
        w.mode = "distributed";
        w.state = parascan::WorkerState::IDLE;
        w.tasksAssigned = 1;
        w.tasksCompleted = 1;
        assertTrue(db.upsertWorker(w), "upsertWorker succeeds");

        parascan::PerformanceMetrics pm;
        pm.scanId = scanId;
        pm.mode = parascan::ScanMode::PARALLEL;
        pm.totalFiles = 1;
        pm.suspiciousFiles = 1;
        pm.totalBytes = 256;
        pm.durationMs = 12.5;
        pm.speedup = 2.0;
        pm.efficiency = 0.5;
        pm.workerCount = 4;
        pm.workerUtilizationPercent = 75.0;
        assertTrue(db.savePerformance(pm), "savePerformance succeeds");
    }

    // Reopen DB to verify persistence across restarts
    {
        parascan::DatabaseManager db2(dbFile);
        assertTrue(db2.initialize(), "Database reopen succeeds");
        auto scans = db2.getAllScans();
        assertTrue(scans.size() == 1 && scans[0].status == parascan::ScanStatus::COMPLETED,
                   "Scan persisted across restart");
        auto files = db2.getScannedFilesByScan(scanId);
        assertTrue(files.size() == 1 && files[0].threats.size() == 1,
                   "Scanned file & threat persisted without duplicates");
        auto susp = db2.getSuspiciousFiles(scanId);
        assertTrue(susp.size() == 1, "getSuspiciousFiles returns flagged file");
        auto workers = db2.getWorkers();
        assertTrue(workers.size() == 1 && workers[0].workerId == "worker-test-1",
                   "Worker record persisted");
        auto perfs = db2.getPerformanceHistory();
        assertTrue(perfs.size() == 1 && perfs[0].speedup == 2.0, "Performance record persisted");

        assertTrue(db2.deleteScan(scanId), "deleteScan succeeds");
        assertTrue(db2.getScannedFilesByScan(scanId).empty(),
                   "Foreign key cascade deleted scanned_files");
        assertTrue(db2.getThreatsByScan(scanId).empty(), "Foreign key cascade deleted threats");
        assertTrue(db2.getPerformanceHistory().empty(),
                   "Foreign key cascade deleted performance");
        assertTrue(db2.deleteWorker("worker-test-1"), "deleteWorker succeeds");
    }
}

void testSequentialAndParallelScanning() {
    std::cout << "Running testSequentialAndParallelScanning...\n";
    TempDirGuard tmp("scan");
    fs::path targetDir = tmp.path / "target";
    fs::create_directories(targetDir);
    for (int i = 0; i < 20; ++i) {
        writeTextFile(targetDir / ("clean_" + std::to_string(i) + ".txt"),
                      std::string(2048, 'A'));
    }
    writeTextFile(targetDir / "payload_drop.bat", "@echo off\ncmd.exe /c calc\n");
    writeTextFile(targetDir / "doc.pdf.exe", "MZ");

    std::string dbFile = (tmp.path / "scan.db").string();
    parascan::DatabaseManager db(dbFile);
    assertTrue(db.initialize(), "Scan test DB init");

    parascan::ScanConfig cfg;
    cfg.threadCount = 4;
    cfg.schedulingPolicy = parascan::SchedulingPolicy::PRIORITY;
    parascan::Scanner scanner(cfg, db);

    auto seq = scanner.scanSequential(targetDir.string(), true);
    auto par = scanner.scanParallel(targetDir.string(), true);

    assertTrue(seq.record.totalFiles == 22 && seq.record.suspiciousFiles == 2,
               "Sequential scan finds all 22 files and 2 suspicious");
    assertTrue(par.record.totalFiles == 22 && par.record.suspiciousFiles == 2,
               "Parallel scan matches sequential totals (22 files, 2 suspicious)");
    assertTrue(par.performance.workerCount == 4, "Parallel scan recorded 4 thread workers");

    std::string report = parascan::PerformanceAnalyzer::formatComparisonReport(seq, par);
    assertTrue(report.find("Speedup") != std::string::npos,
               "Performance comparison report generated");
}

void testDistributedScanningAndFaultTolerance() {
    std::cout << "Running testDistributedScanningAndFaultTolerance...\n";
    TempDirGuard tmp("dist");
    fs::path targetDir = tmp.path / "target";
    fs::create_directories(targetDir);
    for (int i = 0; i < 12; ++i) {
        writeTextFile(targetDir / ("item_" + std::to_string(i) + ".txt"),
                      "Data payload " + std::to_string(i));
    }
    writeTextFile(targetDir / "stealer_mod.ps1", "Invoke-Expression $x");

    parascan::DatabaseManager db((tmp.path / "dist.db").string());
    assertTrue(db.initialize(), "Distributed test DB init");

    parascan::ScanConfig cfg;
    cfg.masterPort = 0; // Ephemeral port for conflict-free tests

    // 1. Test real local multi-process workers via CreateProcessA (if parascan_worker.exe exists)
    parascan::DistributedManager distProc(cfg, db);
    auto procSummary = distProc.runDistributedScan(targetDir.string(), 2, true, 8000);
    assertTrue(procSummary.record.status == parascan::ScanStatus::COMPLETED,
               "Distributed multi-process scan completed");
    assertTrue(procSummary.record.totalFiles == 13 && procSummary.record.suspiciousFiles == 1,
               "Distributed multi-process scan inspected all 13 files and 1 suspicious");
    assertTrue(!procSummary.workers.empty(), "Distributed multi-process registered TCP workers");

    // 2. Test worker disconnection/fault tolerance using in-process TCP worker clients
    parascan::DistributedManager distFault(cfg, db);
    std::unique_ptr<parascan::DistributedWorkerClient> goodWorker =
        std::make_unique<parascan::DistributedWorkerClient>("tcp-good-1", cfg);
    std::unique_ptr<parascan::DistributedWorkerClient> flakyWorker =
        std::make_unique<parascan::DistributedWorkerClient>("tcp-flaky-2", cfg);

    std::thread goodThread;
    std::thread flakyThread;

    auto faultSummary = distFault.runDistributedScan(
        targetDir.string(), 0, true, 6000,
        [&](uint16_t boundPort) {
            goodThread = std::thread([&goodWorker, boundPort]() {
                goodWorker->run("127.0.0.1", boundPort);
            });
            flakyThread = std::thread([&flakyWorker, boundPort]() {
                // Simulate sudden worker crash/disconnect shortly after connecting
                std::thread killer([&flakyWorker]() {
                    std::this_thread::sleep_for(std::chrono::milliseconds(80));
                    flakyWorker->requestStop();
                });
                flakyWorker->run("127.0.0.1", boundPort);
                killer.join();
            });
        });

    if (goodThread.joinable()) goodThread.join();
    if (flakyThread.joinable()) flakyThread.join();

    assertTrue(faultSummary.record.status == parascan::ScanStatus::COMPLETED,
               "Distributed scan completed despite worker disconnect");
    assertTrue(faultSummary.record.totalFiles == 13 && faultSummary.record.suspiciousFiles == 1,
               "Surviving worker completed all 13 files after peer failure");
}

void testResourceMonitoring() {
    std::cout << "Running testResourceMonitoring...\n";
    parascan::ResourceMonitor mon;
    mon.startMonitoring(50);
    std::this_thread::sleep_for(std::chrono::milliseconds(180));
    mon.stopMonitoring();
    auto summary = mon.getSummary();
    assertTrue(summary.sampleCount >= 1 && summary.metricsAvailable,
               "Windows ResourceMonitor collected valid CPU/Memory samples");
    assertTrue(parascan::ResourceMonitor::getHardwareConcurrency() >= 1,
               "Hardware concurrency >= 1");
}

void testThreadManagerContentionAndCancellation() {
    std::cout << "Running testThreadManagerContentionAndCancellation...\n";

    // 1. ThreadManager creation, per-worker stats, and clean join
    parascan::ThreadManager tm;
    std::atomic<int> workCounter{0};
    tm.startWorkers(4, [&](uint32_t idx, const std::string&) {
        for (int i = 0; i < 25; ++i) {
            workCounter.fetch_add(1, std::memory_order_relaxed);
            tm.recordThreadTask(idx, 0.5);
        }
    });
    tm.waitForAll();
    auto stats = tm.getStats();
    assertTrue(workCounter.load() == 100 && stats.size() == 4,
               "ThreadManager executed 4 workers and joined cleanly");
    uint64_t recordedTotal = 0;
    for (const auto& s : stats) recordedTotal += s.tasksProcessed;
    assertTrue(recordedTotal == 100, "ThreadManager recorded all 100 per-thread tasks");

    // 2. Race condition prevention under 8-thread contention on SynchronizationManager
    parascan::SynchronizationManager sync;
    sync.reset(800);
    std::vector<std::thread> racers;
    for (int t = 0; t < 8; ++t) {
        racers.emplace_back([&sync, t]() {
            for (int i = 0; i < 100; ++i) {
                parascan::FileScanResult r;
                r.filePath = "file_" + std::to_string(t) + "_" + std::to_string(i);
                r.fileSizeBytes = 100;
                r.isSuspicious = (i % 2 == 0);
                sync.addResult(std::move(r));
            }
        });
    }
    assertTrue(sync.waitForAllTasksTimeout(5000),
               "SynchronizationManager condition_variable woke on completion");
    for (auto& th : racers) th.join();
    assertTrue(sync.getCompletedTasks() == 800 &&
                   sync.getTotalBytesScanned() == 80000 &&
                   sync.getSuspiciousCount() == 400 &&
                   sync.getResultsSnapshot().size() == 800,
               "SynchronizationManager prevented race conditions across 8 threads x 100 items");

    // 3. Safe cancellation & non-existent path error handling
    TempDirGuard tmp("cancel");
    fs::path targetDir = tmp.path / "target";
    fs::create_directories(targetDir);
    std::string bigChunk(262144, 'Z'); // 256 KB
    for (int i = 0; i < 30; ++i) {
        writeTextFile(targetDir / ("blk_" + std::to_string(i) + ".txt"), bigChunk);
    }

    parascan::DatabaseManager db((tmp.path / "cancel.db").string());
    assertTrue(db.initialize(), "Cancel test DB init");
    parascan::ScanConfig cfg;
    cfg.threadCount = 2;
    parascan::Scanner scanner(cfg, db);

    parascan::ScanSummary cancelSummary;
    std::thread scanThread([&]() {
        cancelSummary = scanner.scanParallel(targetDir.string(), true);
    });
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    scanner.requestCancellation();
    scanThread.join();
    assertTrue(cancelSummary.record.status == parascan::ScanStatus::CANCELLED ||
                   cancelSummary.record.status == parascan::ScanStatus::COMPLETED,
               "Safe cancellation exited cleanly without deadlock or crash");

    std::string missingDir = (tmp.path / "nonexistent_dir").string();
    auto badSeq = scanner.scanSequential(missingDir, true);
    auto badPar = scanner.scanParallel(missingDir, true);
    auto badSingle = scanner.scanSingleFile((tmp.path / "missing.txt").string(), true);
    parascan::DistributedManager badDist(cfg, db);
    auto badDistRes = badDist.runDistributedScan(missingDir, 0, true, 1000);
    assertTrue(badSeq.record.status == parascan::ScanStatus::FAILED && badSeq.errorFiles >= 1,
               "Sequential scan handles missing path safely as FAILED");
    assertTrue(badPar.record.status == parascan::ScanStatus::FAILED && badPar.errorFiles >= 1,
               "Parallel scan handles missing path safely as FAILED");
    assertTrue(badSingle.record.status == parascan::ScanStatus::FAILED && badSingle.errorFiles >= 1,
               "Single file scan handles missing path safely as FAILED");
    assertTrue(badDistRes.record.status == parascan::ScanStatus::FAILED &&
                   badDistRes.errorFiles >= 1,
               "Distributed scan handles missing path safely as FAILED");
}

void testPerformanceAndIntegrationScaling() {
    std::cout << "Running testPerformanceAndIntegrationScaling...\n";
    TempDirGuard tmp("perf");
    fs::path targetDir = tmp.path / "dataset";
    fs::create_directories(targetDir);

    std::string payload(131072, 'P'); // 128 KB per file
    for (int i = 0; i < 48; ++i) {
        writeTextFile(targetDir / ("sample_" + std::to_string(i) + ".txt"), payload);
    }
    writeTextFile(targetDir / "suspect_a.bat", "@echo off\ncmd.exe /c echo hi\n");
    writeTextFile(targetDir / "suspect_b.ps1", "Invoke-Expression $x\n");

    parascan::DatabaseManager db((tmp.path / "perf.db").string());
    assertTrue(db.initialize(), "Perf test DB init");

    parascan::ScanConfig cfg;
    cfg.schedulingPolicy = parascan::SchedulingPolicy::PRIORITY;
    parascan::Scanner scanner(cfg, db);

    auto seq = scanner.scanSequential(targetDir.string(), true);

    cfg.threadCount = 2;
    scanner.updateConfig(cfg);
    auto par2 = scanner.scanParallel(targetDir.string(), true);

    cfg.threadCount = 4;
    scanner.updateConfig(cfg);
    auto par4 = scanner.scanParallel(targetDir.string(), true);

    assertTrue(seq.record.totalFiles == 50 && seq.record.suspiciousFiles == 2,
               "Perf dataset sequential scanned 50 files, 2 suspicious");
    assertTrue(par2.record.totalFiles == 50 && par2.record.suspiciousFiles == 2,
               "Perf dataset 2-thread parallel matched 50 files, 2 suspicious");
    assertTrue(par4.record.totalFiles == 50 && par4.record.suspiciousFiles == 2,
               "Perf dataset 4-thread parallel matched 50 files, 2 suspicious");

    // Verify SQLite records match scan summaries
    parascan::ScanRecord dbPar4;
    assertTrue(db.getScanById(par4.record.scanId, dbPar4) &&
                   dbPar4.totalFiles == 50 && dbPar4.suspiciousFiles == 2,
               "SQLite scan record matches 4-thread scan summary");
    assertTrue(db.getScannedFilesByScan(par4.record.scanId).size() == 50 &&
                   db.getSuspiciousFiles(par4.record.scanId).size() == 2,
               "SQLite scanned_files and suspicious query match scan summary");

    // Verify benchmark CSV export writes header and 3 rows
    fs::path csvFile = tmp.path / "out" / "benchmark_results.csv";
    bool csvOk = parascan::PerformanceAnalyzer::exportBenchmarkCsv(
        csvFile.string(), {seq.performance, par2.performance, par4.performance});
    std::ifstream csvIn(csvFile);
    size_t lineCount = 0;
    std::string csvLine;
    while (std::getline(csvIn, csvLine)) ++lineCount;
    assertTrue(csvOk && lineCount == 4,
               "exportBenchmarkCsv writes CSV header and 3 benchmark rows");

    std::cout << "  [Benchmark 50 files x ~128KB]\n"
              << "    Sequential (1T): " << seq.record.durationMs << " ms ("
              << seq.performance.throughputFilesPerSec << " files/s)\n"
              << "    Parallel   (2T): " << par2.record.durationMs << " ms, speedup="
              << par2.performance.speedup << "x, eff=" << (par2.performance.efficiency * 100.0)
              << "%, util=" << par2.performance.workerUtilizationPercent << "%\n"
              << "    Parallel   (4T): " << par4.record.durationMs << " ms, speedup="
              << par4.performance.speedup << "x, eff=" << (par4.performance.efficiency * 100.0)
              << "%, util=" << par4.performance.workerUtilizationPercent << "%\n";
}

} // namespace

int main() {
    std::cout << "=== ParaScan Unit & Integration Test Suite ===\n";
    testSha256AndThreatDetection();
    testSynchronizationAndDeadlockPrevention();
    testTaskSchedulerPolicies();
    testDatabaseCrudAndPersistence();
    testSequentialAndParallelScanning();
    testDistributedScanningAndFaultTolerance();
    testResourceMonitoring();
    testThreadManagerContentionAndCancellation();
    testPerformanceAndIntegrationScaling();

    std::cout << "\nResults: " << gPassed << " passed, " << gFailed << " failed.\n";
    return gFailed == 0 ? 0 : 1;
}
