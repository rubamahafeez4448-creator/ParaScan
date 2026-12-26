#include "config.h"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <thread>

namespace parascan {

namespace {

std::string toLowerCopy(const std::string& s) {
    std::string out = s;
    std::transform(out.begin(), out.end(), out.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return out;
}

std::string trimCopy(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) {
        ++start;
    }
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) {
        --end;
    }
    return s.substr(start, end - start);
}

std::vector<std::string> splitComma(const std::string& line) {
    std::vector<std::string> items;
    std::stringstream ss(line);
    std::string item;
    while (std::getline(ss, item, ',')) {
        std::string trimmed = trimCopy(item);
        if (!trimmed.empty()) {
            items.push_back(trimmed);
        }
    }
    return items;
}

std::string joinComma(const std::vector<std::string>& items) {
    std::ostringstream oss;
    for (size_t i = 0; i < items.size(); ++i) {
        if (i > 0) oss << ",";
        oss << items[i];
    }
    return oss.str();
}

} // namespace

ScanConfig::ScanConfig() {
    resetDefaults();
}

void ScanConfig::resetDefaults() {
    unsigned int hw = std::thread::hardware_concurrency();
    threadCount = hw > 0 ? static_cast<uint32_t>(hw) : 4;
    schedulingPolicy = SchedulingPolicy::PRIORITY;
    computeSha256 = true;
    recursive = true;
    maxContentScanBytes = 4ULL * 1024ULL * 1024ULL;       // 4 MB content scan cap
    largeFileThresholdBytes = 50ULL * 1024ULL * 1024ULL; // 50 MB size warning threshold
    resourceSampleIntervalMs = 200;

    databasePath = "database/parascan.db";
    masterHost = "127.0.0.1";
    masterPort = 9090;
    workerTimeoutMs = 15000;
    taskTimeoutMs = 15000;
    defaultDistributedWorkers = 3;

    suspiciousExtensions = {
        ".exe", ".bat", ".cmd", ".ps1", ".vbs",
        ".js",  ".scr", ".dll", ".hta", ".pif", ".msi"
    };

    suspiciousFilenamePatterns = {
        "keygen", "crack", "payload", "ransom", "trojan",
        "mimikatz", "reverse_shell", "stealer", "exploit", "backdoor"
    };

    suspiciousContentPatterns = {
        "CreateRemoteThread",
        "VirtualAllocEx",
        "WriteProcessMemory",
        "powershell -enc",
        "Invoke-Expression",
        "WScript.Shell",
        "cmd.exe /c",
        "CurrentVersion\\Run",
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    };
}

std::string ScanConfig::normalizeExtension(const std::string& ext) {
    std::string clean = toLowerCopy(trimCopy(ext));
    if (!clean.empty() && clean[0] != '.') {
        clean.insert(clean.begin(), '.');
    }
    return clean;
}

bool ScanConfig::addSuspiciousExtension(const std::string& ext) {
    std::string norm = normalizeExtension(ext);
    if (norm.empty() || norm == ".") return false;
    if (std::find(suspiciousExtensions.begin(), suspiciousExtensions.end(), norm) !=
        suspiciousExtensions.end()) {
        return false;
    }
    suspiciousExtensions.push_back(norm);
    return true;
}

bool ScanConfig::removeSuspiciousExtension(const std::string& ext) {
    std::string norm = normalizeExtension(ext);
    auto it = std::remove(suspiciousExtensions.begin(), suspiciousExtensions.end(), norm);
    if (it == suspiciousExtensions.end()) return false;
    suspiciousExtensions.erase(it, suspiciousExtensions.end());
    return true;
}

bool ScanConfig::addFilenamePattern(const std::string& pattern) {
    std::string clean = toLowerCopy(trimCopy(pattern));
    if (clean.empty()) return false;
    if (std::find(suspiciousFilenamePatterns.begin(), suspiciousFilenamePatterns.end(), clean) !=
        suspiciousFilenamePatterns.end()) {
        return false;
    }
    suspiciousFilenamePatterns.push_back(clean);
    return true;
}

bool ScanConfig::addContentPattern(const std::string& pattern) {
    std::string clean = trimCopy(pattern);
    if (clean.empty()) return false;
    if (std::find(suspiciousContentPatterns.begin(), suspiciousContentPatterns.end(), clean) !=
        suspiciousContentPatterns.end()) {
        return false;
    }
    suspiciousContentPatterns.push_back(clean);
    return true;
}

bool ScanConfig::saveToFile(const std::string& path) const {
    std::error_code ec;
    std::filesystem::path p(path);
    if (p.has_parent_path()) {
        std::filesystem::create_directories(p.parent_path(), ec);
    }

    std::ofstream out(path, std::ios::trunc);
    if (!out.is_open()) return false;

    out << "threadCount=" << threadCount << "\n";
    out << "schedulingPolicy=" << toString(schedulingPolicy) << "\n";
    out << "computeSha256=" << (computeSha256 ? "true" : "false") << "\n";
    out << "recursive=" << (recursive ? "true" : "false") << "\n";
    out << "maxContentScanBytes=" << maxContentScanBytes << "\n";
    out << "largeFileThresholdBytes=" << largeFileThresholdBytes << "\n";
    out << "resourceSampleIntervalMs=" << resourceSampleIntervalMs << "\n";
    out << "databasePath=" << databasePath << "\n";
    out << "masterHost=" << masterHost << "\n";
    out << "masterPort=" << masterPort << "\n";
    out << "workerTimeoutMs=" << workerTimeoutMs << "\n";
    out << "taskTimeoutMs=" << taskTimeoutMs << "\n";
    out << "defaultDistributedWorkers=" << defaultDistributedWorkers << "\n";
    out << "suspiciousExtensions=" << joinComma(suspiciousExtensions) << "\n";
    out << "suspiciousFilenamePatterns=" << joinComma(suspiciousFilenamePatterns) << "\n";
    out << "suspiciousContentPatterns=" << joinComma(suspiciousContentPatterns) << "\n";
    return out.good();
}

bool ScanConfig::loadFromFile(const std::string& path) {
    std::ifstream in(path);
    if (!in.is_open()) return false;

    std::string line;
    while (std::getline(in, line)) {
        line = trimCopy(line);
        if (line.empty() || line[0] == '#') continue;
        size_t eq = line.find('=');
        if (eq == std::string::npos) continue;

        std::string key = trimCopy(line.substr(0, eq));
        std::string val = trimCopy(line.substr(eq + 1));

        try {
            if (key == "threadCount") {
                threadCount = std::max<uint32_t>(1, static_cast<uint32_t>(std::stoul(val)));
            } else if (key == "schedulingPolicy") {
                schedulingPolicy = policyFromString(val);
            } else if (key == "computeSha256") {
                computeSha256 = (toLowerCopy(val) == "true" || val == "1");
            } else if (key == "recursive") {
                recursive = (toLowerCopy(val) == "true" || val == "1");
            } else if (key == "maxContentScanBytes") {
                maxContentScanBytes = std::stoull(val);
            } else if (key == "largeFileThresholdBytes") {
                largeFileThresholdBytes = std::stoull(val);
            } else if (key == "resourceSampleIntervalMs") {
                resourceSampleIntervalMs = std::max<uint32_t>(50, static_cast<uint32_t>(std::stoul(val)));
            } else if (key == "databasePath") {
                if (!val.empty()) databasePath = val;
            } else if (key == "masterHost") {
                if (!val.empty()) masterHost = val;
            } else if (key == "masterPort") {
                masterPort = static_cast<uint16_t>(std::stoul(val));
            } else if (key == "workerTimeoutMs") {
                workerTimeoutMs = static_cast<uint32_t>(std::stoul(val));
            } else if (key == "taskTimeoutMs") {
                taskTimeoutMs = static_cast<uint32_t>(std::stoul(val));
            } else if (key == "defaultDistributedWorkers") {
                defaultDistributedWorkers = std::max<uint32_t>(1, static_cast<uint32_t>(std::stoul(val)));
            } else if (key == "suspiciousExtensions") {
                auto items = splitComma(val);
                suspiciousExtensions.clear();
                for (const auto& item : items) addSuspiciousExtension(item);
            } else if (key == "suspiciousFilenamePatterns") {
                auto items = splitComma(val);
                suspiciousFilenamePatterns.clear();
                for (const auto& item : items) addFilenamePattern(item);
            } else if (key == "suspiciousContentPatterns") {
                auto items = splitComma(val);
                suspiciousContentPatterns.clear();
                for (const auto& item : items) addContentPattern(item);
            }
        } catch (...) {
            // Ignore malformed numeric entries and preserve defaults for that key
        }
    }
    return true;
}

std::string ScanConfig::summaryString() const {
    std::ostringstream oss;
    oss << "  Thread Count             : " << threadCount << "\n"
        << "  Scheduling Policy        : " << toString(schedulingPolicy) << "\n"
        << "  Compute SHA-256          : " << (computeSha256 ? "Enabled" : "Disabled") << "\n"
        << "  Recursive Traversal      : " << (recursive ? "Enabled" : "Disabled") << "\n"
        << "  Max Content Scan (bytes) : " << maxContentScanBytes << "\n"
        << "  Large File Threshold     : " << largeFileThresholdBytes << " bytes\n"
        << "  Database Path            : " << databasePath << "\n"
        << "  Master Endpoint          : " << masterHost << ":" << masterPort << "\n"
        << "  Default Dist. Workers    : " << defaultDistributedWorkers << "\n"
        << "  Suspicious Extensions    : " << joinComma(suspiciousExtensions) << "\n"
        << "  Filename Patterns (" << suspiciousFilenamePatterns.size() << ")   : "
        << joinComma(suspiciousFilenamePatterns) << "\n"
        << "  Content Rules (" << suspiciousContentPatterns.size() << " rules configured)\n";
    return oss.str();
}

} // namespace parascan
