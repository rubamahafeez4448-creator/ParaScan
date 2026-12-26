#include "synchronization_manager.h"

#include <chrono>

namespace parascan {

thread_local LockLevel SynchronizationManager::tlsCurrentLevel_ = LockLevel::NONE;

OrderedLockGuard::OrderedLockGuard(std::mutex& mtx, LockLevel level)
    : mutex_(mtx), prevLevel_(SynchronizationManager::tlsCurrentLevel_) {
    if (static_cast<int>(level) <= static_cast<int>(prevLevel_)) {
        throw std::logic_error(
            "Lock hierarchy violation detected: attempted to acquire lower/equal lock level");
    }
    mutex_.lock();
    SynchronizationManager::tlsCurrentLevel_ = level;
}

OrderedLockGuard::~OrderedLockGuard() {
    SynchronizationManager::tlsCurrentLevel_ = prevLevel_;
    mutex_.unlock();
}

SynchronizationManager::SynchronizationManager() = default;

void SynchronizationManager::reset(uint64_t expectedTasks) {
    {
        OrderedLockGuard guard(resultsMutex_, LockLevel::RESULTS);
        results_.clear();
        results_.reserve(static_cast<size_t>(expectedTasks));
    }
    expectedTasks_.store(expectedTasks, std::memory_order_release);
    completedTasks_.store(0, std::memory_order_release);
    failedTasks_.store(0, std::memory_order_release);
    suspiciousCount_.store(0, std::memory_order_release);
    totalBytesScanned_.store(0, std::memory_order_release);
    cancelRequested_.store(false, std::memory_order_release);
}

void SynchronizationManager::addResult(FileScanResult result) {
    bool isSuspicious = result.isSuspicious;
    bool hasError = result.accessError;
    uint64_t bytes = result.fileSizeBytes;

    {
        OrderedLockGuard guard(resultsMutex_, LockLevel::RESULTS);
        results_.push_back(std::move(result));
    }

    totalBytesScanned_.fetch_add(bytes, std::memory_order_relaxed);
    if (isSuspicious) {
        suspiciousCount_.fetch_add(1, std::memory_order_relaxed);
    }
    if (hasError) {
        failedTasks_.fetch_add(1, std::memory_order_relaxed);
    }

    uint64_t done = completedTasks_.fetch_add(1, std::memory_order_acq_rel) + 1;
    if (done >= expectedTasks_.load(std::memory_order_acquire)) {
        std::lock_guard<std::mutex> lock(completionMutex_);
        completionCv_.notify_all();
    }
}

std::vector<FileScanResult> SynchronizationManager::getResultsSnapshot() const {
    OrderedLockGuard guard(resultsMutex_, LockLevel::RESULTS);
    return results_;
}

std::vector<FileScanResult> SynchronizationManager::takeResults() {
    OrderedLockGuard guard(resultsMutex_, LockLevel::RESULTS);
    std::vector<FileScanResult> out = std::move(results_);
    results_.clear();
    return out;
}

void SynchronizationManager::recordTaskFailure() {
    failedTasks_.fetch_add(1, std::memory_order_relaxed);
    uint64_t done = completedTasks_.fetch_add(1, std::memory_order_acq_rel) + 1;
    if (done >= expectedTasks_.load(std::memory_order_acquire)) {
        std::lock_guard<std::mutex> lock(completionMutex_);
        completionCv_.notify_all();
    }
}

void SynchronizationManager::requestCancellation() {
    cancelRequested_.store(true, std::memory_order_release);
    std::lock_guard<std::mutex> lock(completionMutex_);
    completionCv_.notify_all();
}

bool SynchronizationManager::isCancellationRequested() const {
    return cancelRequested_.load(std::memory_order_acquire);
}

void SynchronizationManager::waitForAllTasks() {
    std::unique_lock<std::mutex> lock(completionMutex_);
    completionCv_.wait(lock, [this]() {
        return completedTasks_.load(std::memory_order_acquire) >=
                   expectedTasks_.load(std::memory_order_acquire) ||
               cancelRequested_.load(std::memory_order_acquire);
    });
}

bool SynchronizationManager::waitForAllTasksTimeout(uint32_t timeoutMs) {
    std::unique_lock<std::mutex> lock(completionMutex_);
    return completionCv_.wait_for(lock, std::chrono::milliseconds(timeoutMs), [this]() {
        return completedTasks_.load(std::memory_order_acquire) >=
                   expectedTasks_.load(std::memory_order_acquire) ||
               cancelRequested_.load(std::memory_order_acquire);
    });
}

uint64_t SynchronizationManager::getExpectedTasks() const {
    return expectedTasks_.load(std::memory_order_acquire);
}

uint64_t SynchronizationManager::getCompletedTasks() const {
    return completedTasks_.load(std::memory_order_acquire);
}

uint64_t SynchronizationManager::getFailedTasks() const {
    return failedTasks_.load(std::memory_order_acquire);
}

uint64_t SynchronizationManager::getSuspiciousCount() const {
    return suspiciousCount_.load(std::memory_order_acquire);
}

uint64_t SynchronizationManager::getTotalBytesScanned() const {
    return totalBytesScanned_.load(std::memory_order_acquire);
}

LockLevel SynchronizationManager::currentThreadLockLevel() {
    return tlsCurrentLevel_;
}

} // namespace parascan
