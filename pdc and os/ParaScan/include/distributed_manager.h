#pragma once

#include "config.h"
#include "database_manager.h"
#include "models.h"
#include "resource_monitor.h"
#include "synchronization_manager.h"
#include "task_scheduler.h"
#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>

namespace parascan {

// Master-Worker distributed coordinator over Windows Winsock2 TCP.
// Supports both spawning local worker OS processes (CreateProcess) and
// accepting external/remote worker processes connecting over TCP.
class DistributedManager {
public:
    DistributedManager(const ScanConfig& config, DatabaseManager& db);
    ~DistributedManager();

    DistributedManager(const DistributedManager&) = delete;
    DistributedManager& operator=(const DistributedManager&) = delete;

    void updateConfig(const ScanConfig& config);

    // Runs a distributed scan on `targetPath`.
    // If `spawnLocalWorkers > 0`, launches that many `parascan_worker.exe` processes.
    // `waitForExternalMs` gives remote/external workers time to register if none spawned.
    ScanSummary runDistributedScan(const std::string& targetPath,
                                   uint32_t spawnLocalWorkers,
                                   bool persist = true,
                                   uint32_t waitForExternalMs = 5000,
                                   const std::function<void(uint16_t)>& onServerReady = nullptr);

    void requestCancellation();
    uint16_t getListeningPort() const;
    std::vector<WorkerInfo> getActiveWorkersSnapshot() const;

private:
    struct WorkerSession;
    struct SpawnedProcess;

    bool startMasterServer(uint16_t requestedPort);
    void stopMasterServer();
    void acceptLoop();
    void handleWorkerSession(std::shared_ptr<WorkerSession> session);

    bool dispatchTaskToWorker(const std::shared_ptr<WorkerSession>& session, const ScanTask& task);
    bool sendWireMessage(const std::shared_ptr<WorkerSession>& session, const std::string& payload);
    void dispatchPendingToIdleWorkers();
    void checkWorkerTimeouts();

    bool spawnLocalWorkerProcesses(uint32_t count, uint16_t port);
    void stopLocalWorkerProcesses();

    static std::string findWorkerExecutablePath();
    static std::string nowTimestamp();

    ScanConfig config_;
    DatabaseManager& db_;
    TaskScheduler scheduler_;
    SynchronizationManager syncManager_;
    ResourceMonitor resourceMonitor_;

    std::atomic<bool> running_{false};
    std::atomic<bool> cancelFlag_{false};
    std::atomic<uint16_t> listeningPort_{0};

    uintptr_t listenSocket_ = ~uintptr_t(0); // SOCKET-sized handle without exposing winsock2.h
    std::thread acceptThread_;

    mutable std::mutex sessionsMutex_;
    std::vector<std::shared_ptr<WorkerSession>> sessions_;
    std::unordered_set<uint64_t> completedTaskIds_;
    std::vector<std::thread> sessionThreads_;

    std::vector<SpawnedProcess> spawnedProcesses_;
};

// TCP Worker Client used by `parascan_worker.exe` (and tests) to connect to Master.
class DistributedWorkerClient {
public:
    DistributedWorkerClient(const std::string& workerId, const ScanConfig& config);
    ~DistributedWorkerClient();

    // Connects to master, registers, processes tasks until SHUTDOWN or disconnect.
    bool run(const std::string& masterHost, uint16_t masterPort);
    void requestStop();

private:
    std::string workerId_;
    ScanConfig config_;
    std::atomic<bool> stopRequested_{false};
};

} // namespace parascan
