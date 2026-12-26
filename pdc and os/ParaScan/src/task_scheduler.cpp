#include "task_scheduler.h"

#include <algorithm>
#include <cctype>
#include <filesystem>

namespace parascan {

namespace {

std::string toLowerStr(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

} // namespace

TaskScheduler::TaskScheduler(SchedulingPolicy policy) : policy_(policy) {}

void TaskScheduler::setPolicy(SchedulingPolicy policy) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (policy_ == policy) return;

    // Migrate any queued tasks into the newly selected queue structure
    if (policy == SchedulingPolicy::PRIORITY) {
        while (!fifoQueue_.empty()) {
            priorityQueue_.push_back(std::move(fifoQueue_.front()));
            fifoQueue_.pop_front();
        }
    } else {
        std::sort(priorityQueue_.begin(), priorityQueue_.end(),
                  [](const ScanTask& a, const ScanTask& b) {
                      return a.sequenceOrder < b.sequenceOrder;
                  });
        for (auto& t : priorityQueue_) {
            fifoQueue_.push_back(std::move(t));
        }
        priorityQueue_.clear();
    }
    policy_ = policy;
}

void TaskScheduler::setAgingIntervalMs(uint32_t intervalMs, int boostPerInterval) {
    std::lock_guard<std::mutex> lock(mutex_);
    agingIntervalMs_ = intervalMs;
    agingBoostPerInterval_ = std::max(0, boostPerInterval);
}

int TaskScheduler::effectivePriorityLocked(const ScanTask& task,
                                           std::chrono::steady_clock::time_point now) const {
    if (agingIntervalMs_ == 0 || agingBoostPerInterval_ <= 0) {
        return task.priority;
    }
    auto waitedMs = std::chrono::duration_cast<std::chrono::milliseconds>(now - task.enqueuedAt).count();
    if (waitedMs <= 0) {
        return task.priority;
    }
    uint64_t intervals = static_cast<uint64_t>(waitedMs) / agingIntervalMs_;
    // Cap boost before addition to avoid signed overflow on long waits
    uint64_t rawBoost = intervals * static_cast<uint64_t>(agingBoostPerInterval_);
    int boost = static_cast<int>(std::min<uint64_t>(rawBoost, 100));
    return std::min(100, task.priority + boost);
}

bool TaskScheduler::popPriorityLocked(ScanTask& outTask) {
    if (priorityQueue_.empty()) return false;

    auto now = std::chrono::steady_clock::now();
    size_t bestIdx = 0;
    int bestEff = effectivePriorityLocked(priorityQueue_[0], now);
    uint64_t bestSeq = priorityQueue_[0].sequenceOrder;

    for (size_t i = 1; i < priorityQueue_.size(); ++i) {
        int eff = effectivePriorityLocked(priorityQueue_[i], now);
        uint64_t seq = priorityQueue_[i].sequenceOrder;
        if (eff > bestEff || (eff == bestEff && seq < bestSeq)) {
            bestIdx = i;
            bestEff = eff;
            bestSeq = seq;
        }
    }

    outTask = std::move(priorityQueue_[bestIdx]);
    if (bestIdx + 1 < priorityQueue_.size()) {
        priorityQueue_[bestIdx] = std::move(priorityQueue_.back());
    }
    priorityQueue_.pop_back();
    return true;
}

SchedulingPolicy TaskScheduler::getPolicy() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return policy_;
}

void TaskScheduler::reset() {
    std::lock_guard<std::mutex> lock(mutex_);
    fifoQueue_.clear();
    priorityQueue_.clear();
    nextSequence_ = 1;
    nextTaskId_ = 1;
    noMoreTasks_ = false;
    shutdown_ = false;
}

uint64_t TaskScheduler::enqueue(const std::string& filePath, uint64_t fileSizeBytes, int priority) {
    uint64_t assignedId = 0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        ScanTask task;
        task.taskId = nextTaskId_++;
        task.filePath = filePath;
        task.fileSizeBytes = fileSizeBytes;
        task.priority = priority;
        task.sequenceOrder = nextSequence_++;
        task.enqueuedAt = std::chrono::steady_clock::now();
        assignedId = task.taskId;

        if (policy_ == SchedulingPolicy::PRIORITY) {
            priorityQueue_.push_back(std::move(task));
        } else {
            fifoQueue_.push_back(std::move(task));
        }
    }
    cv_.notify_one();
    return assignedId;
}

void TaskScheduler::enqueueExisting(ScanTask task) {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        task.sequenceOrder = nextSequence_++;
        task.enqueuedAt = std::chrono::steady_clock::now();
        if (task.taskId == 0) {
            task.taskId = nextTaskId_++;
        }
        if (policy_ == SchedulingPolicy::PRIORITY) {
            priorityQueue_.push_back(std::move(task));
        } else {
            fifoQueue_.push_back(std::move(task));
        }
    }
    cv_.notify_one();
}

void TaskScheduler::enqueueBatch(const std::vector<std::pair<std::string, uint64_t>>& files,
                                 const ScanConfig& config) {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        auto now = std::chrono::steady_clock::now();
        for (const auto& entry : files) {
            ScanTask task;
            task.taskId = nextTaskId_++;
            task.filePath = entry.first;
            task.fileSizeBytes = entry.second;
            task.priority = computeTaskPriority(entry.first, entry.second, config);
            task.sequenceOrder = nextSequence_++;
            task.enqueuedAt = now;

            if (policy_ == SchedulingPolicy::PRIORITY) {
                priorityQueue_.push_back(std::move(task));
            } else {
                fifoQueue_.push_back(std::move(task));
            }
        }
    }
    cv_.notify_all();
}

bool TaskScheduler::dequeueBlocking(ScanTask& outTask, const std::atomic<bool>& cancelFlag) {
    std::unique_lock<std::mutex> lock(mutex_);
    cv_.wait(lock, [this, &cancelFlag]() {
        bool hasWork = (policy_ == SchedulingPolicy::PRIORITY) ? !priorityQueue_.empty()
                                                               : !fifoQueue_.empty();
        return hasWork || noMoreTasks_ || shutdown_ ||
               cancelFlag.load(std::memory_order_acquire);
    });

    if (shutdown_ || cancelFlag.load(std::memory_order_acquire)) {
        return false;
    }

    if (policy_ == SchedulingPolicy::PRIORITY) {
        return popPriorityLocked(outTask);
    }

    if (fifoQueue_.empty()) return false;
    outTask = std::move(fifoQueue_.front());
    fifoQueue_.pop_front();
    return true;
}

bool TaskScheduler::tryDequeue(ScanTask& outTask) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (shutdown_) return false;
    if (policy_ == SchedulingPolicy::PRIORITY) {
        return popPriorityLocked(outTask);
    }
    if (fifoQueue_.empty()) return false;
    outTask = std::move(fifoQueue_.front());
    fifoQueue_.pop_front();
    return true;
}

void TaskScheduler::markNoMoreTasks() {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        noMoreTasks_ = true;
    }
    cv_.notify_all();
}

void TaskScheduler::shutdown() {
    {
        std::lock_guard<std::mutex> lock(mutex_);
        shutdown_ = true;
    }
    cv_.notify_all();
}

size_t TaskScheduler::pendingCount() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return (policy_ == SchedulingPolicy::PRIORITY) ? priorityQueue_.size() : fifoQueue_.size();
}

bool TaskScheduler::isEmpty() const {
    return pendingCount() == 0;
}

bool TaskScheduler::isFinished() const {
    std::lock_guard<std::mutex> lock(mutex_);
    bool empty = (policy_ == SchedulingPolicy::PRIORITY) ? priorityQueue_.empty()
                                                         : fifoQueue_.empty();
    return shutdown_ || (noMoreTasks_ && empty);
}

int TaskScheduler::computeTaskPriority(const std::string& filePath,
                                       uint64_t fileSizeBytes,
                                       const ScanConfig& config) {
    std::filesystem::path p(filePath);
    std::string ext = toLowerStr(p.extension().string());
    std::string name = toLowerStr(p.filename().string());

    int priority = 20; // Base priority for ordinary files

    // Executables & scripts get elevated priority so likely threats are scanned early
    if (std::find(config.suspiciousExtensions.begin(),
                  config.suspiciousExtensions.end(), ext) != config.suspiciousExtensions.end()) {
        priority += 50;
    }

    // Suspicious filename keywords elevate priority further
    for (const auto& pat : config.suspiciousFilenamePatterns) {
        if (name.find(pat) != std::string::npos) {
            priority += 25;
            break;
        }
    }

    // Shortest-Job-First tie-breaker: smaller files complete quickly and improve responsiveness
    if (fileSizeBytes < 64ULL * 1024ULL) {
        priority += 5;
    } else if (fileSizeBytes > 10ULL * 1024ULL * 1024ULL) {
        priority -= 5;
    }

    return std::clamp(priority, 1, 100);
}

std::string TaskScheduler::describePolicy(SchedulingPolicy policy) {
    if (policy == SchedulingPolicy::PRIORITY) {
        return "PRIORITY Scheduling: Tasks with higher risk scores (executables, scripts, "
               "suspicious filenames, and smaller quick-scan files) are dispatched first, "
               "with dynamic priority aging (+5 per 500 ms wait, capped at 100) and FIFO "
               "sequence tie-breaking to prevent starvation.";
    }
    return "FIFO (First-Come, First-Served) Scheduling: Tasks are dispatched strictly in "
           "the order they were discovered during directory traversal.";
}

} // namespace parascan
