#include "config.h"
#include "distributed_manager.h"

#include <cstdlib>
#include <iostream>
#include <string>

int main(int argc, char* argv[]) {
    std::string host = "127.0.0.1";
    uint16_t port = 9090;
    std::string workerId = "worker-1";

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--host" && i + 1 < argc) {
            host = argv[++i];
        } else if (arg == "--port" && i + 1 < argc) {
            try {
                int parsedPort = std::stoi(argv[++i]);
                if (parsedPort < 1 || parsedPort > 65535) {
                    std::cerr << "[ERROR] Invalid --port value (must be 1-65535).\n";
                    return 1;
                }
                port = static_cast<uint16_t>(parsedPort);
            } catch (...) {
                std::cerr << "[ERROR] Invalid --port value (expected integer 1-65535).\n";
                return 1;
            }
        } else if (arg == "--id" && i + 1 < argc) {
            workerId = argv[++i];
        } else if (arg == "--help") {
            std::cout << "Usage: parascan_worker [--host IP] [--port PORT] [--id WORKER_ID]\n";
            return 0;
        }
    }

    parascan::ScanConfig config;
    config.loadFromFile("database/parascan.cfg");

    std::cout << "[ParaScan Worker] '" << workerId << "' connecting to master "
              << host << ":" << port << "...\n";

    parascan::DistributedWorkerClient client(workerId, config);
    bool ok = client.run(host, port);

    std::cout << "[ParaScan Worker] '" << workerId << "' exited ("
              << (ok ? "clean" : "connection closed/failed") << ").\n";
    return ok ? 0 : 1;
}
