#pragma once

#include "models.h"
#include <cstdint>
#include <string>
#include <vector>

namespace parascan {

class ScanConfig {
public:
    ScanConfig();

    uint32_t threadCount;
    SchedulingPolicy schedulingPolicy;
    bool computeSha256;
    bool recursive;
    uint64_t maxContentScanBytes;
    uint64_t largeFileThresholdBytes;
    uint32_t resourceSampleIntervalMs;

    std::string databasePath;
    std::string masterHost;
    uint16_t masterPort;
    uint32_t workerTimeoutMs;
    uint32_t taskTimeoutMs;
    uint32_t defaultDistributedWorkers;

    std::vector<std::string> suspiciousExtensions;
    std::vector<std::string> suspiciousFilenamePatterns;
    std::vector<std::string> suspiciousContentPatterns;

    void resetDefaults();
    bool addSuspiciousExtension(const std::string& ext);
    bool removeSuspiciousExtension(const std::string& ext);
    bool addFilenamePattern(const std::string& pattern);
    bool addContentPattern(const std::string& pattern);

    bool saveToFile(const std::string& path) const;
    bool loadFromFile(const std::string& path);
    std::string summaryString() const;

    static std::string normalizeExtension(const std::string& ext);
};

} // namespace parascan
