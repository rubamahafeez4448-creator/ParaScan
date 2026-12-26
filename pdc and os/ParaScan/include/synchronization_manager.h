#pragma once

#include "models.h"
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <mutex>
#include <queue>
#include <stdexcept>
#include <string>
#include <vector>

namespace parascan {

// OS Deadlock Prevention: strict lock hierarchy levels.
// A thread holding lock level N may only acquire locks with level > N.
enum class LockLevel : int {
    NONE = 0,
    QUEUE = 1,
    RESULTS = 2,
    STATS = 3,
    DATABASE = 4
};

// RAII lock guard that enforces strict lock ordering on the current thread
// to prevent circular wait (Coffman's 4th deadlock condition).
class OrderedLockGuard {
public:
    OrderedLockGuard(std::mutex& mtx, LockLevel level);
    ~OrderedLockGuard();

    OrderedLockGuard(const OrderedLockGuard&) = delete;
    OrderedLockGuard& operator=(const OrderedLockGuard&) = delete;

private:
    std::mutex& mutex_;
    LockLevel prevLevel_;
};

// Thread-safe producer-consumer queue using mutex + condition_variable.
template <typename T>
class ThreadSafeQueue {
public:
    ThreadSafeQueue() = default;

    void push(const T& item) {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (closed_) return;
            queue_.push(item);
        }
        cv_.notify_one();
    }

    void push(T&& item) {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (closed_) return;
            queue_.push(std::move(item));
        }
        cv_.notify_one();
    }

    bool waitPop(T& out, const std::atomic<bool>& cancelFlag) {
        std::unique_lock<std::mutex> lock(mutex_);
        cv_.wait(lock, [this, &cancelFlag]() {
            return !queue_.empty() || closed_ || cancelFlag.load(std::memory_order_acquire);
        });
        if (cancelFlag.load(std::memory_order_acquire) || queue_.empty()) {
            return false;
        }
        out = std::move(queue_.front());
        queue_.pop();
        return true;
    }

    bool tryPop(T& out) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (queue_.empty()) return false;
        out = std::move(queue_.front());
        queue_.pop();
        return true;
    }

    void close() {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            closed_ = true;
        }
        cv_.notify_all();
    }

    void reopen() {
        std::lock_guard<std::mutex> lock(mutex_);
        closed_ = false;
    }

    size_t size() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return queue_.size();
    }

    bool empty() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return queue_.empty();
    }

private:
    mutable std::mutex mutex_;
    std::condition_variable cv_;
    std::queue<T> queue_;
    bool closed_ = false;
};

// Coordinates shared scan results, atomic progress counters, cancellation,
// and completion signaling without race conditions or deadlocks.
class SynchronizationManager {
public:
    SynchronizationManager();

    void reset(uint64_t expectedTasks);

    void addResult(FileScanResult result);
    std::vector<FileScanResult> getResultsSnapshot() const;
    std::vector<FileScanResult> takeResults();

    void recordTaskFailure();
    void requestCancellation();
    bool isCancellationRequested() const;

    void waitForAllTasks();
    bool waitForAllTasksTimeout(uint32_t timeoutMs);

    uint64_t getExpectedTasks() const;
    uint64_t getCompletedTasks() const;
    uint64_t getFailedTasks() const;
    uint64_t getSuspiciousCount() const;
    uint64_t getTotalBytesScanned() const;

    static LockLevel currentThreadLockLevel();

private:
    friend class OrderedLockGuard;
    static thread_local LockLevel tlsCurrentLevel_;

    mutable std::mutex resultsMutex_;
    std::vector<FileScanResult> results_;

    mutable std::mutex completionMutex_;
    std::condition_variable completionCv_;

    std::atomic<uint64_t> expectedTasks_{0};
    std::atomic<uint64_t> completedTasks_{0};
    std::atomic<uint64_t> failedTasks_{0};
    std::atomic<uint64_t> suspiciousCount_{0};
    std::atomic<uint64_t> totalBytesScanned_{0};
    std::atomic<bool> cancelRequested_{false};
};

} // namespace parascan
