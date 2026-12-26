#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace parascan {

struct ThreadWorkerStats {
    uint32_t workerIndex = 0;
    std::string workerId;
    uint64_t tasksProcessed = 0;
    uint64_t tasksFailed = 0;
    double activeTimeMs = 0.0;
    bool running = false;
};

// Manages OS worker thread creation, execution lifecycle, and safe joining.
class ThreadManager {
public:
    ThreadManager() = default;
    ~ThreadManager();

    ThreadManager(const ThreadManager&) = delete;
    ThreadManager& operator=(const ThreadManager&) = delete;

    // Launches `threadCount` worker threads executing `workerBody(workerIndex, workerId)`.
    void startWorkers(uint32_t threadCount,
                      const std::function<void(uint32_t, const std::string&)>& workerBody);

    void waitForAll();
    void stopAll();

    bool isRunning() const;
    uint32_t getConfiguredThreadCount() const;
    uint32_t getActiveThreadCount() const;

    void recordThreadTask(uint32_t workerIndex, double elapsedMs, bool failed = false);
    std::vector<ThreadWorkerStats> getStats() const;

private:
    mutable std::mutex statsMutex_;
    std::vector<std::thread> threads_;
    std::vector<ThreadWorkerStats> stats_;
    std::atomic<bool> running_{false};
    std::atomic<uint32_t> activeCount_{0};
    uint32_t configuredCount_ = 0;
};

} // namespace parascan
