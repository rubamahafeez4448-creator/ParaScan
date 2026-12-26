#pragma once

#include "config.h"
#include "models.h"
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <mutex>
#include <queue>
#include <string>
#include <vector>

namespace parascan {

// OS CPU/Task Scheduler supporting FIFO (FCFS) and Priority-based policies.
class TaskScheduler {
public:
    explicit TaskScheduler(SchedulingPolicy policy = SchedulingPolicy::FIFO);

    void setPolicy(SchedulingPolicy policy);
    SchedulingPolicy getPolicy() const;
    // Configures dynamic priority aging for PRIORITY mode to prevent starvation.
    void setAgingIntervalMs(uint32_t intervalMs, int boostPerInterval = 5);

    void reset();
    uint64_t enqueue(const std::string& filePath, uint64_t fileSizeBytes, int priority);
    void enqueueExisting(ScanTask task);
    void enqueueBatch(const std::vector<std::pair<std::string, uint64_t>>& files,
                      const ScanConfig& config);

    // Blocks until a task is available, scheduler is shut down/drained, or cancelled.
    bool dequeueBlocking(ScanTask& outTask, const std::atomic<bool>& cancelFlag);
    bool tryDequeue(ScanTask& outTask);

    // Signals no more tasks will arrive so idle workers exit once the queue drains.
    void markNoMoreTasks();
    // Immediate shutdown (wakes all threads regardless of remaining tasks).
    void shutdown();

    size_t pendingCount() const;
    bool isEmpty() const;
    bool isFinished() const;

    static int computeTaskPriority(const std::string& filePath,
                                   uint64_t fileSizeBytes,
                                   const ScanConfig& config);
    static std::string describePolicy(SchedulingPolicy policy);

private:
    int effectivePriorityLocked(const ScanTask& task,
                                std::chrono::steady_clock::time_point now) const;
    bool popPriorityLocked(ScanTask& outTask);

    mutable std::mutex mutex_;
    std::condition_variable cv_;
    SchedulingPolicy policy_;
    std::deque<ScanTask> fifoQueue_;
    std::vector<ScanTask> priorityQueue_;
    uint32_t agingIntervalMs_ = 500;
    int agingBoostPerInterval_ = 5;
    uint64_t nextSequence_ = 1;
    uint64_t nextTaskId_ = 1;
    bool noMoreTasks_ = false;
    bool shutdown_ = false;
};

} // namespace parascan
