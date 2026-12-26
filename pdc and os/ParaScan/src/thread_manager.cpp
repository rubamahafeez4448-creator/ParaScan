#include "thread_manager.h"

#include <algorithm>
#include <sstream>

namespace parascan {

ThreadManager::~ThreadManager() {
    waitForAll();
}

void ThreadManager::startWorkers(
    uint32_t threadCount,
    const std::function<void(uint32_t, const std::string&)>& workerBody) {
    waitForAll();

    uint32_t count = std::max<uint32_t>(1, threadCount);
    configuredCount_ = count;
    running_.store(true, std::memory_order_release);
    activeCount_.store(0, std::memory_order_release);

    {
        std::lock_guard<std::mutex> lock(statsMutex_);
        stats_.clear();
        stats_.resize(count);
        for (uint32_t i = 0; i < count; ++i) {
            stats_[i].workerIndex = i;
            stats_[i].workerId = "thread-" + std::to_string(i + 1);
            stats_[i].running = true;
        }
    }

    threads_.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
        std::string workerId = "thread-" + std::to_string(i + 1);
        threads_.emplace_back([this, i, workerId, workerBody]() {
            activeCount_.fetch_add(1, std::memory_order_acq_rel);
            try {
                workerBody(i, workerId);
            } catch (...) {
                // Keep worker exit exception-safe
            }
            {
                std::lock_guard<std::mutex> lock(statsMutex_);
                if (i < stats_.size()) {
                    stats_[i].running = false;
                }
            }
            activeCount_.fetch_sub(1, std::memory_order_acq_rel);
        });
    }
}

void ThreadManager::waitForAll() {
    for (auto& t : threads_) {
        if (t.joinable()) {
            t.join();
        }
    }
    threads_.clear();
    running_.store(false, std::memory_order_release);
}

void ThreadManager::stopAll() {
    running_.store(false, std::memory_order_release);
    waitForAll();
}

bool ThreadManager::isRunning() const {
    return running_.load(std::memory_order_acquire);
}

uint32_t ThreadManager::getConfiguredThreadCount() const {
    return configuredCount_;
}

uint32_t ThreadManager::getActiveThreadCount() const {
    return activeCount_.load(std::memory_order_acquire);
}

void ThreadManager::recordThreadTask(uint32_t workerIndex, double elapsedMs, bool failed) {
    std::lock_guard<std::mutex> lock(statsMutex_);
    if (workerIndex < stats_.size()) {
        stats_[workerIndex].tasksProcessed++;
        if (failed) {
            stats_[workerIndex].tasksFailed++;
        }
        stats_[workerIndex].activeTimeMs += elapsedMs;
    }
}

std::vector<ThreadWorkerStats> ThreadManager::getStats() const {
    std::lock_guard<std::mutex> lock(statsMutex_);
    return stats_;
}

} // namespace parascan
