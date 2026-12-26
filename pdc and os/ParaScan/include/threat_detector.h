#pragma once

#include "config.h"
#include "models.h"
#include <string>

namespace parascan {

// Rule-based educational file analyzer.
// Never executes or modifies scanned files; all file access is read-only.
class ThreatDetector {
public:
    explicit ThreatDetector(const ScanConfig& config);

    void updateConfig(const ScanConfig& config);
    FileScanResult inspectFile(const std::string& filePath,
                               const std::string& workerId = "local") const;

private:
    ScanConfig config_;

    static ThreatSeverity maxOf(ThreatSeverity a, ThreatSeverity b);
    static std::string toLower(const std::string& s);
    static bool hasDoubleExecutableExtension(const std::string& filenameLower,
                                             const std::vector<std::string>& execExts);
    static std::string currentTimestamp();
};

} // namespace parascan
