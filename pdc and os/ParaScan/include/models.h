#pragma once

#include <chrono>
#include <cstdint>
#include <string>
#include <vector>

namespace parascan {

enum class ScanMode {
    SEQUENTIAL = 0,
    PARALLEL = 1,
    DISTRIBUTED = 2
};

enum class ScanStatus {
    PENDING = 0,
    RUNNING = 1,
    COMPLETED = 2,
    CANCELLED = 3,
    FAILED = 4
};

enum class SchedulingPolicy {
    FIFO = 0,
    PRIORITY = 1
};

enum class ThreatSeverity {
    NONE = 0,
    LOW = 1,
    MEDIUM = 2,
    HIGH = 3,
    CRITICAL = 4
};

enum class WorkerState {
    IDLE = 0,
    BUSY = 1,
    DISCONNECTED = 2,
    FAILED = 3,
    TERMINATED = 4
};

struct ScanTask {
    uint64_t taskId = 0;
    std::string filePath;
    uint64_t fileSizeBytes = 0;
    int priority = 0;
    uint64_t sequenceOrder = 0;
    std::chrono::steady_clock::time_point enqueuedAt{};
};

struct ThreatFinding {
    std::string ruleName;
    std::string category;
    std::string description;
    ThreatSeverity severity = ThreatSeverity::NONE;
    std::string matchedToken;
};

struct FileScanResult {
    std::string filePath;
    std::string fileName;
    std::string extension;
    uint64_t fileSizeBytes = 0;
    std::string sha256Hash;
    bool isSuspicious = false;
    ThreatSeverity maxSeverity = ThreatSeverity::NONE;
    std::vector<ThreatFinding> threats;
    double scanDurationMs = 0.0;
    std::string workerId = "local";
    bool accessError = false;
    std::string errorMessage;
    std::string scannedAt;
};

struct ResourceSample {
    std::string timestamp;
    double cpuUsagePercent = 0.0;
    double memoryUsedMB = 0.0;
    double memoryTotalMB = 0.0;
    double memoryUsagePercent = 0.0;
    double processMemoryMB = 0.0;
    uint32_t activeThreadCount = 0;
    bool metricsAvailable = false;
};

struct ResourceSummary {
    size_t sampleCount = 0;
    double avgCpuPercent = 0.0;
    double maxCpuPercent = 0.0;
    double avgMemoryPercent = 0.0;
    double peakProcessMemoryMB = 0.0;
    bool metricsAvailable = false;
};

struct WorkerInfo {
    std::string workerId;
    std::string host = "127.0.0.1";
    int port = 0;
    uint64_t pid = 0;
    std::string mode = "thread";
    WorkerState state = WorkerState::IDLE;
    uint64_t tasksAssigned = 0;
    uint64_t tasksCompleted = 0;
    uint64_t tasksFailed = 0;
    double totalProcessingMs = 0.0;
    std::string lastHeartbeat;
};

struct PerformanceMetrics {
    int64_t scanId = 0;
    ScanMode mode = ScanMode::SEQUENTIAL;
    uint64_t totalFiles = 0;
    uint64_t suspiciousFiles = 0;
    uint64_t totalBytes = 0;
    double durationMs = 0.0;
    double speedup = 1.0;
    double efficiency = 1.0;
    double throughputFilesPerSec = 0.0;
    double throughputMBPerSec = 0.0;
    double avgCpuPercent = 0.0;
    double peakMemoryMB = 0.0;
    uint32_t workerCount = 1;
    double workerUtilizationPercent = 100.0;
    std::string recordedAt;
};

struct ScanRecord {
    int64_t scanId = 0;
    std::string targetPath;
    ScanMode mode = ScanMode::SEQUENTIAL;
    SchedulingPolicy schedulingPolicy = SchedulingPolicy::FIFO;
    ScanStatus status = ScanStatus::PENDING;
    uint32_t threadCount = 1;
    uint32_t workerCount = 1;
    uint64_t totalFiles = 0;
    uint64_t suspiciousFiles = 0;
    uint64_t totalBytes = 0;
    double durationMs = 0.0;
    std::string startedAt;
    std::string completedAt;
};

struct ScanSummary {
    ScanRecord record;
    std::vector<FileScanResult> results;
    PerformanceMetrics performance;
    ResourceSummary resources;
    std::vector<WorkerInfo> workers;
    uint64_t errorFiles = 0;
};

inline std::string toString(ScanMode mode) {
    switch (mode) {
        case ScanMode::SEQUENTIAL: return "SEQUENTIAL";
        case ScanMode::PARALLEL: return "PARALLEL";
        case ScanMode::DISTRIBUTED: return "DISTRIBUTED";
    }
    return "UNKNOWN";
}

inline std::string toString(ScanStatus status) {
    switch (status) {
        case ScanStatus::PENDING: return "PENDING";
        case ScanStatus::RUNNING: return "RUNNING";
        case ScanStatus::COMPLETED: return "COMPLETED";
        case ScanStatus::CANCELLED: return "CANCELLED";
        case ScanStatus::FAILED: return "FAILED";
    }
    return "UNKNOWN";
}

inline std::string toString(SchedulingPolicy policy) {
    switch (policy) {
        case SchedulingPolicy::FIFO: return "FIFO";
        case SchedulingPolicy::PRIORITY: return "PRIORITY";
    }
    return "FIFO";
}

inline std::string toString(ThreatSeverity severity) {
    switch (severity) {
        case ThreatSeverity::NONE: return "NONE";
        case ThreatSeverity::LOW: return "LOW";
        case ThreatSeverity::MEDIUM: return "MEDIUM";
        case ThreatSeverity::HIGH: return "HIGH";
        case ThreatSeverity::CRITICAL: return "CRITICAL";
    }
    return "NONE";
}

inline std::string toString(WorkerState state) {
    switch (state) {
        case WorkerState::IDLE: return "IDLE";
        case WorkerState::BUSY: return "BUSY";
        case WorkerState::DISCONNECTED: return "DISCONNECTED";
        case WorkerState::FAILED: return "FAILED";
        case WorkerState::TERMINATED: return "TERMINATED";
    }
    return "UNKNOWN";
}

inline ScanMode scanModeFromString(const std::string& s) {
    if (s == "PARALLEL") return ScanMode::PARALLEL;
    if (s == "DISTRIBUTED") return ScanMode::DISTRIBUTED;
    return ScanMode::SEQUENTIAL;
}

inline SchedulingPolicy policyFromString(const std::string& s) {
    if (s == "PRIORITY") return SchedulingPolicy::PRIORITY;
    return SchedulingPolicy::FIFO;
}

inline ScanStatus scanStatusFromString(const std::string& s) {
    if (s == "RUNNING") return ScanStatus::RUNNING;
    if (s == "COMPLETED") return ScanStatus::COMPLETED;
    if (s == "CANCELLED") return ScanStatus::CANCELLED;
    if (s == "FAILED") return ScanStatus::FAILED;
    return ScanStatus::PENDING;
}

inline ThreatSeverity severityFromString(const std::string& s) {
    if (s == "CRITICAL") return ThreatSeverity::CRITICAL;
    if (s == "HIGH") return ThreatSeverity::HIGH;
    if (s == "MEDIUM") return ThreatSeverity::MEDIUM;
    if (s == "LOW") return ThreatSeverity::LOW;
    return ThreatSeverity::NONE;
}

inline WorkerState workerStateFromString(const std::string& s) {
    if (s == "BUSY") return WorkerState::BUSY;
    if (s == "DISCONNECTED") return WorkerState::DISCONNECTED;
    if (s == "FAILED") return WorkerState::FAILED;
    if (s == "TERMINATED") return WorkerState::TERMINATED;
    return WorkerState::IDLE;
}

} // namespace parascan
