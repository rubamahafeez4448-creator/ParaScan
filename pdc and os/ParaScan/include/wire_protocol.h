#pragma once

#include "models.h"
#include <cstdint>
#include <map>
#include <string>

namespace parascan {

struct WireMessage {
    std::string type;
    std::map<std::string, std::string> fields;

    std::string get(const std::string& key, const std::string& defVal = "") const;
    int64_t getInt64(const std::string& key, int64_t defVal = 0) const;
    double getDouble(const std::string& key, double defVal = 0.0) const;
};

class WireProtocol {
public:
    static std::string escape(const std::string& input);
    static std::string unescape(const std::string& input);

    static std::string serialize(const WireMessage& msg);
    static bool parse(const std::string& line, WireMessage& outMsg);

    static WireMessage makeRegister(const std::string& workerId, uint64_t pid, uint32_t threads);
    static WireMessage makeRegisterAck(bool ok, const std::string& reason = "");
    static WireMessage makeHeartbeat(const std::string& workerId, WorkerState state);
    static WireMessage makeTask(const ScanTask& task);
    static WireMessage makeResult(uint64_t taskId, const FileScanResult& result);
    static WireMessage makeShutdown();

    static bool extractTask(const WireMessage& msg, ScanTask& outTask);
    static bool extractResult(const WireMessage& msg, uint64_t& outTaskId, FileScanResult& outResult);
};

} // namespace parascan
