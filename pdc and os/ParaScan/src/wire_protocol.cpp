#include "wire_protocol.h"

#include <iomanip>
#include <sstream>

namespace parascan {

std::string WireMessage::get(const std::string& key, const std::string& defVal) const {
    auto it = fields.find(key);
    return it != fields.end() ? it->second : defVal;
}

int64_t WireMessage::getInt64(const std::string& key, int64_t defVal) const {
    auto it = fields.find(key);
    if (it == fields.end() || it->second.empty()) return defVal;
    try {
        return std::stoll(it->second);
    } catch (...) {
        return defVal;
    }
}

double WireMessage::getDouble(const std::string& key, double defVal) const {
    auto it = fields.find(key);
    if (it == fields.end() || it->second.empty()) return defVal;
    try {
        return std::stod(it->second);
    } catch (...) {
        return defVal;
    }
}

std::string WireProtocol::escape(const std::string& input) {
    std::ostringstream oss;
    for (unsigned char c : input) {
        if (c == '%' || c == '|' || c == '=' || c == '\n' || c == '\r') {
            oss << '%' << std::uppercase << std::hex << std::setw(2) << std::setfill('0')
                << static_cast<int>(c);
        } else {
            oss << static_cast<char>(c);
        }
    }
    return oss.str();
}

std::string WireProtocol::unescape(const std::string& input) {
    std::string out;
    out.reserve(input.size());
    for (size_t i = 0; i < input.size(); ++i) {
        if (input[i] == '%' && i + 2 < input.size()) {
            char hex[3] = {input[i + 1], input[i + 2], '\0'};
            char* endPtr = nullptr;
            long val = std::strtol(hex, &endPtr, 16);
            if (endPtr == hex + 2) {
                out.push_back(static_cast<char>(val));
                i += 2;
                continue;
            }
        }
        out.push_back(input[i]);
    }
    return out;
}

std::string WireProtocol::serialize(const WireMessage& msg) {
    std::ostringstream oss;
    oss << escape(msg.type);
    for (const auto& kv : msg.fields) {
        oss << "|" << escape(kv.first) << "=" << escape(kv.second);
    }
    oss << "\n";
    return oss.str();
}

bool WireProtocol::parse(const std::string& line, WireMessage& outMsg) {
    std::string clean = line;
    while (!clean.empty() && (clean.back() == '\n' || clean.back() == '\r')) {
        clean.pop_back();
    }
    if (clean.empty()) return false;

    outMsg.fields.clear();
    std::stringstream ss(clean);
    std::string token;
    bool first = true;
    while (std::getline(ss, token, '|')) {
        if (first) {
            outMsg.type = unescape(token);
            first = false;
            continue;
        }
        size_t eq = token.find('=');
        if (eq != std::string::npos) {
            std::string k = unescape(token.substr(0, eq));
            std::string v = unescape(token.substr(eq + 1));
            outMsg.fields[k] = v;
        }
    }
    return !outMsg.type.empty();
}

WireMessage WireProtocol::makeRegister(const std::string& workerId, uint64_t pid, uint32_t threads) {
    WireMessage m;
    m.type = "REGISTER";
    m.fields["worker_id"] = workerId;
    m.fields["pid"] = std::to_string(pid);
    m.fields["threads"] = std::to_string(threads);
    return m;
}

WireMessage WireProtocol::makeRegisterAck(bool ok, const std::string& reason) {
    WireMessage m;
    m.type = "REGISTER_ACK";
    m.fields["status"] = ok ? "OK" : "ERROR";
    if (!reason.empty()) m.fields["reason"] = reason;
    return m;
}

WireMessage WireProtocol::makeHeartbeat(const std::string& workerId, WorkerState state) {
    WireMessage m;
    m.type = "HEARTBEAT";
    m.fields["worker_id"] = workerId;
    m.fields["state"] = toString(state);
    return m;
}

WireMessage WireProtocol::makeTask(const ScanTask& task) {
    WireMessage m;
    m.type = "TASK";
    m.fields["task_id"] = std::to_string(task.taskId);
    m.fields["file_path"] = task.filePath;
    m.fields["file_size"] = std::to_string(task.fileSizeBytes);
    m.fields["priority"] = std::to_string(task.priority);
    return m;
}

WireMessage WireProtocol::makeResult(uint64_t taskId, const FileScanResult& result) {
    WireMessage m;
    m.type = "RESULT";
    m.fields["task_id"] = std::to_string(taskId);
    m.fields["worker_id"] = result.workerId;
    m.fields["file_path"] = result.filePath;
    m.fields["file_name"] = result.fileName;
    m.fields["extension"] = result.extension;
    m.fields["file_size"] = std::to_string(result.fileSizeBytes);
    m.fields["sha256"] = result.sha256Hash;
    m.fields["suspicious"] = result.isSuspicious ? "1" : "0";
    m.fields["severity"] = toString(result.maxSeverity);
    m.fields["duration_ms"] = std::to_string(result.scanDurationMs);
    m.fields["access_error"] = result.accessError ? "1" : "0";
    m.fields["error_msg"] = result.errorMessage;
    m.fields["scanned_at"] = result.scannedAt;
    m.fields["tcount"] = std::to_string(result.threats.size());

    for (size_t i = 0; i < result.threats.size(); ++i) {
        std::string prefix = "t" + std::to_string(i) + "_";
        m.fields[prefix + "rule"] = result.threats[i].ruleName;
        m.fields[prefix + "cat"] = result.threats[i].category;
        m.fields[prefix + "desc"] = result.threats[i].description;
        m.fields[prefix + "sev"] = toString(result.threats[i].severity);
        m.fields[prefix + "tok"] = result.threats[i].matchedToken;
    }
    return m;
}

WireMessage WireProtocol::makeShutdown() {
    WireMessage m;
    m.type = "SHUTDOWN";
    return m;
}

bool WireProtocol::extractTask(const WireMessage& msg, ScanTask& outTask) {
    if (msg.type != "TASK") return false;
    outTask.taskId = static_cast<uint64_t>(msg.getInt64("task_id", 0));
    outTask.filePath = msg.get("file_path");
    outTask.fileSizeBytes = static_cast<uint64_t>(msg.getInt64("file_size", 0));
    outTask.priority = static_cast<int>(msg.getInt64("priority", 0));
    return outTask.taskId > 0 && !outTask.filePath.empty();
}

bool WireProtocol::extractResult(const WireMessage& msg,
                                 uint64_t& outTaskId,
                                 FileScanResult& outResult) {
    if (msg.type != "RESULT") return false;
    outTaskId = static_cast<uint64_t>(msg.getInt64("task_id", 0));
    outResult.workerId = msg.get("worker_id", "remote");
    outResult.filePath = msg.get("file_path");
    outResult.fileName = msg.get("file_name");
    outResult.extension = msg.get("extension");
    outResult.fileSizeBytes = static_cast<uint64_t>(msg.getInt64("file_size", 0));
    outResult.sha256Hash = msg.get("sha256");
    outResult.isSuspicious = (msg.get("suspicious", "0") == "1");
    outResult.maxSeverity = severityFromString(msg.get("severity", "NONE"));
    outResult.scanDurationMs = msg.getDouble("duration_ms", 0.0);
    outResult.accessError = (msg.get("access_error", "0") == "1");
    outResult.errorMessage = msg.get("error_msg");
    outResult.scannedAt = msg.get("scanned_at");

    int64_t tcount = msg.getInt64("tcount", 0);
    outResult.threats.clear();
    for (int64_t i = 0; i < tcount; ++i) {
        std::string prefix = "t" + std::to_string(i) + "_";
        ThreatFinding tf;
        tf.ruleName = msg.get(prefix + "rule");
        tf.category = msg.get(prefix + "cat");
        tf.description = msg.get(prefix + "desc");
        tf.severity = severityFromString(msg.get(prefix + "sev", "NONE"));
        tf.matchedToken = msg.get(prefix + "tok");
        outResult.threats.push_back(std::move(tf));
    }
    return true;
}

} // namespace parascan
