#include "threat_detector.h"
#include "high_res_timer.h"
#include "sha256.h"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <vector>

namespace parascan {

namespace {

constexpr const char* kEicarSha256 =
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

bool containsCaseInsensitive(const std::string& haystack, const std::string& needle) {
    if (needle.empty() || haystack.size() < needle.size()) return false;
    auto it = std::search(
        haystack.begin(), haystack.end(),
        needle.begin(), needle.end(),
        [](char a, char b) {
            return std::tolower(static_cast<unsigned char>(a)) ==
                   std::tolower(static_cast<unsigned char>(b));
        });
    return it != haystack.end();
}

} // namespace

ThreatDetector::ThreatDetector(const ScanConfig& config) : config_(config) {}

void ThreatDetector::updateConfig(const ScanConfig& config) {
    config_ = config;
}

ThreatSeverity ThreatDetector::maxOf(ThreatSeverity a, ThreatSeverity b) {
    return static_cast<int>(a) >= static_cast<int>(b) ? a : b;
}

std::string ThreatDetector::toLower(const std::string& s) {
    std::string out = s;
    std::transform(out.begin(), out.end(), out.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return out;
}

bool ThreatDetector::hasDoubleExecutableExtension(const std::string& filenameLower,
                                                  const std::vector<std::string>& execExts) {
    size_t lastDot = filenameLower.rfind('.');
    if (lastDot == std::string::npos || lastDot == 0) return false;
    std::string finalExt = filenameLower.substr(lastDot);

    bool finalIsExec = std::find(execExts.begin(), execExts.end(), finalExt) != execExts.end();
    if (!finalIsExec) return false;

    size_t prevDot = filenameLower.rfind('.', lastDot - 1);
    if (prevDot == std::string::npos) return false;
    std::string innerExt = filenameLower.substr(prevDot, lastDot - prevDot);

    static const std::vector<std::string> decoyExts = {
        ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".txt", ".jpg", ".jpeg", ".png", ".mp3", ".mp4"
    };
    return std::find(decoyExts.begin(), decoyExts.end(), innerExt) != decoyExts.end();
}

std::string ThreatDetector::currentTimestamp() {
    return parascan::currentTimestamp();
}

FileScanResult ThreatDetector::inspectFile(const std::string& filePath,
                                           const std::string& workerId) const {
    HighResTimer timer;

    FileScanResult result;
    result.filePath = filePath;
    result.workerId = workerId;
    result.scannedAt = currentTimestamp();

    std::filesystem::path p(filePath);
    result.fileName = p.filename().string();
    result.extension = toLower(p.extension().string());

    std::error_code ec;
    if (!std::filesystem::exists(p, ec) || ec) {
        result.accessError = true;
        result.errorMessage = ec ? ec.message() : "File does not exist";
        return result;
    }
    if (!std::filesystem::is_regular_file(p, ec) || ec) {
        result.accessError = true;
        result.errorMessage = ec ? ec.message() : "Path is not a regular file";
        return result;
    }

    uint64_t size = std::filesystem::file_size(p, ec);
    if (ec) {
        result.accessError = true;
        result.errorMessage = ec.message();
        return result;
    }
    result.fileSizeBytes = size;

    std::string nameLower = toLower(result.fileName);

    // 1. Suspicious extension check
    bool hasSuspiciousExt =
        std::find(config_.suspiciousExtensions.begin(),
                  config_.suspiciousExtensions.end(),
                  result.extension) != config_.suspiciousExtensions.end();
    if (hasSuspiciousExt) {
        ThreatSeverity sev = (result.extension == ".exe" || result.extension == ".dll" ||
                              result.extension == ".ps1" || result.extension == ".bat" ||
                              result.extension == ".vbs" || result.extension == ".scr")
                                 ? ThreatSeverity::MEDIUM
                                 : ThreatSeverity::LOW;
        result.threats.push_back({
            "SuspiciousExtension",
            "ExtensionRule",
            "File uses a configured executable/script extension (" + result.extension + ")",
            sev,
            result.extension
        });
    }

    // 2. Double-extension masquerading check (e.g., invoice.pdf.exe)
    if (hasDoubleExecutableExtension(nameLower, config_.suspiciousExtensions)) {
        result.threats.push_back({
            "DoubleExtensionMasquerade",
            "FilenameRule",
            "File combines a document/media extension with an executable extension",
            ThreatSeverity::HIGH,
            result.fileName
        });
    }

    // 3. Suspicious filename pattern check
    for (const auto& pat : config_.suspiciousFilenamePatterns) {
        if (nameLower.find(pat) != std::string::npos) {
            result.threats.push_back({
                "SuspiciousFilenamePattern",
                "FilenameRule",
                "Filename matches suspicious keyword '" + pat + "'",
                ThreatSeverity::HIGH,
                pat
            });
        }
    }

    // 4. Size anomaly check
    if (size == 0 && hasSuspiciousExt) {
        result.threats.push_back({
            "ZeroByteExecutable",
            "SizeAnomaly",
            "Executable or script file has 0 bytes",
            ThreatSeverity::LOW,
            "0 bytes"
        });
    } else if (size > config_.largeFileThresholdBytes &&
               (result.extension == ".bat" || result.extension == ".ps1" ||
                result.extension == ".vbs" || result.extension == ".js")) {
        result.threats.push_back({
            "OversizedScript",
            "SizeAnomaly",
            "Script file exceeds large file threshold",
            ThreatSeverity::MEDIUM,
            std::to_string(size) + " bytes"
        });
    }

    // 5. Read-only content inspection + optional SHA-256 hash
    std::ifstream in(filePath, std::ios::binary);
    if (!in.is_open()) {
        result.accessError = true;
        result.errorMessage = "Unable to open file for read-only inspection";
    } else {
        uint64_t bytesToInspect = std::min<uint64_t>(size, config_.maxContentScanBytes);
        std::string contentBuffer;
        contentBuffer.resize(static_cast<size_t>(bytesToInspect));
        if (bytesToInspect > 0) {
            in.read(&contentBuffer[0], static_cast<std::streamsize>(bytesToInspect));
            contentBuffer.resize(static_cast<size_t>(in.gcount()));
        }

        // Check PE "MZ" header inside non-executable extensions
        if (contentBuffer.size() >= 2 && contentBuffer[0] == 'M' && contentBuffer[1] == 'Z') {
            if (result.extension == ".txt" || result.extension == ".pdf" ||
                result.extension == ".jpg" || result.extension == ".png" ||
                result.extension == ".doc" || result.extension == ".docx") {
                result.threats.push_back({
                    "ExecutableHeaderMismatch",
                    "HeaderSignature",
                    "File contains Windows PE 'MZ' header despite non-executable extension",
                    ThreatSeverity::CRITICAL,
                    "MZ"
                });
            }
        }

        // Check configured content patterns
        for (const auto& pattern : config_.suspiciousContentPatterns) {
            if (containsCaseInsensitive(contentBuffer, pattern)) {
                ThreatSeverity sev = ThreatSeverity::HIGH;
                if (pattern.find("EICAR") != std::string::npos ||
                    pattern.find("CreateRemoteThread") != std::string::npos) {
                    sev = ThreatSeverity::CRITICAL;
                }
                result.threats.push_back({
                    "SuspiciousContentSignature",
                    "ContentRule",
                    "File content matched suspicious rule pattern",
                    sev,
                    pattern
                });
            }
        }

        in.close();

        if (config_.computeSha256) {
            result.sha256Hash = Sha256::hashFile(filePath, config_.maxContentScanBytes);
            if (result.sha256Hash == kEicarSha256) {
                result.threats.push_back({
                    "KnownTestSignatureHash",
                    "HashRule",
                    "SHA-256 matches standard EICAR test file signature",
                    ThreatSeverity::CRITICAL,
                    result.sha256Hash
                });
            }
        }
    }

    for (const auto& t : result.threats) {
        result.maxSeverity = maxOf(result.maxSeverity, t.severity);
    }
    result.isSuspicious = !result.threats.empty();
    result.scanDurationMs = timer.elapsedMs();

    return result;
}

} // namespace parascan
