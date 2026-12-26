#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include "distributed_manager.h"
#include "high_res_timer.h"
#include "performance_analyzer.h"
#include "scanner.h"
#include "threat_detector.h"
#include "wire_protocol.h"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <iomanip>
#include <sstream>

namespace parascan {

namespace {

// RAII guard for Winsock2 WSAStartup / WSACleanup.
class WinsockGuard {
public:
    WinsockGuard() {
        WSADATA wsaData{};
        ok_ = (WSAStartup(MAKEWORD(2, 2), &wsaData) == 0);
    }
    ~WinsockGuard() {
        if (ok_) {
            WSACleanup();
        }
    }
    bool isOk() const { return ok_; }

private:
    bool ok_ = false;
};

bool sendAll(SOCKET sock, const std::string& data) {
    size_t totalSent = 0;
    while (totalSent < data.size()) {
        int sent = send(sock, data.data() + totalSent,
                        static_cast<int>(data.size() - totalSent), 0);
        if (sent == SOCKET_ERROR || sent == 0) {
            return false;
        }
        totalSent += static_cast<size_t>(sent);
    }
    return true;
}

constexpr size_t kMaxRecvBufferBytes = 1024ULL * 1024ULL; // 1 MB framing cap

void closeSocketAtomic(std::atomic<SOCKET>& sockRef, std::mutex& sendMutex) {
    std::lock_guard<std::mutex> sendLock(sendMutex);
    SOCKET s = sockRef.exchange(INVALID_SOCKET, std::memory_order_acq_rel);
    if (s != INVALID_SOCKET) {
        shutdown(s, SD_BOTH);
        closesocket(s);
    }
}

} // namespace

struct DistributedManager::WorkerSession {
    std::atomic<SOCKET> sock{INVALID_SOCKET};
    std::mutex sendMutex;
    WorkerInfo info;
    bool registered = false;
    bool hasInFlightTask = false;
    ScanTask inFlightTask{};
    std::chrono::steady_clock::time_point lastActivity{};
    std::chrono::steady_clock::time_point taskAssignedAt{};
    std::atomic<bool> alive{true};
};

struct DistributedManager::SpawnedProcess {
    HANDLE hProcess = nullptr;
    HANDLE hThread = nullptr;
    DWORD pid = 0;
};

DistributedManager::DistributedManager(const ScanConfig& config, DatabaseManager& db)
    : config_(config), db_(db), scheduler_(config.schedulingPolicy) {}

DistributedManager::~DistributedManager() {
    requestCancellation();
    stopMasterServer();
    stopLocalWorkerProcesses();
}

void DistributedManager::updateConfig(const ScanConfig& config) {
    config_ = config;
    scheduler_.setPolicy(config.schedulingPolicy);
}

std::string DistributedManager::nowTimestamp() {
    return currentTimestamp();
}

uint16_t DistributedManager::getListeningPort() const {
    return listeningPort_.load(std::memory_order_acquire);
}

std::vector<WorkerInfo> DistributedManager::getActiveWorkersSnapshot() const {
    std::lock_guard<std::mutex> lock(sessionsMutex_);
    std::vector<WorkerInfo> out;
    out.reserve(sessions_.size());
    for (const auto& s : sessions_) {
        if (s->registered && s->alive.load(std::memory_order_acquire)) {
            out.push_back(s->info);
        }
    }
    return out;
}

bool DistributedManager::startMasterServer(uint16_t requestedPort) {
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) {
        return false;
    }

    int opt = 1;
#ifdef _WIN32
    setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char*>(&opt), sizeof(opt));
#else
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&opt), sizeof(opt));
#endif

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(requestedPort);

    if (bind(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR) {
        closesocket(s);
        return false;
    }

    if (listen(s, SOMAXCONN) == SOCKET_ERROR) {
        closesocket(s);
        return false;
    }

    sockaddr_in boundAddr{};
    int len = sizeof(boundAddr);
    if (getsockname(s, reinterpret_cast<sockaddr*>(&boundAddr), &len) == 0) {
        listeningPort_.store(ntohs(boundAddr.sin_port), std::memory_order_release);
    } else {
        listeningPort_.store(requestedPort, std::memory_order_release);
    }

    listenSocket_ = static_cast<uintptr_t>(s);
    running_.store(true, std::memory_order_release);
    acceptThread_ = std::thread(&DistributedManager::acceptLoop, this);
    return true;
}

void DistributedManager::stopMasterServer() {
    running_.store(false, std::memory_order_release);

    SOCKET ls = static_cast<SOCKET>(listenSocket_);
    if (ls != INVALID_SOCKET) {
        closesocket(ls);
        listenSocket_ = static_cast<uintptr_t>(INVALID_SOCKET);
    }

    if (acceptThread_.joinable()) {
        acceptThread_.join();
    }

    // Send SHUTDOWN to all connected workers and close sockets
    std::vector<std::shared_ptr<WorkerSession>> copy;
    {
        std::lock_guard<std::mutex> lock(sessionsMutex_);
        copy = sessions_;
    }

    std::string shutdownFrame = WireProtocol::serialize(WireProtocol::makeShutdown());
    for (const auto& s : copy) {
        sendWireMessage(s, shutdownFrame);
        closeSocketAtomic(s->sock, s->sendMutex);
    }

    for (auto& t : sessionThreads_) {
        if (t.joinable()) {
            t.join();
        }
    }
    sessionThreads_.clear();
}

void DistributedManager::acceptLoop() {
    while (running_.load(std::memory_order_acquire)) {
        SOCKET ls = static_cast<SOCKET>(listenSocket_);
        if (ls == INVALID_SOCKET) break;

        fd_set readSet;
        FD_ZERO(&readSet);
        FD_SET(ls, &readSet);

        timeval tv{};
        tv.tv_sec = 0;
        tv.tv_usec = 100000; // 100ms

        int ready = select(0, &readSet, nullptr, nullptr, &tv);
        if (ready <= 0) continue;

        sockaddr_in clientAddr{};
        int addrLen = sizeof(clientAddr);
        SOCKET clientSock = accept(ls, reinterpret_cast<sockaddr*>(&clientAddr), &addrLen);
        if (clientSock == INVALID_SOCKET) continue;

        DWORD rcvTimeoutMs = 500;
        setsockopt(clientSock, SOL_SOCKET, SO_RCVTIMEO,
                   reinterpret_cast<const char*>(&rcvTimeoutMs), sizeof(rcvTimeoutMs));

        char ipBuf[INET_ADDRSTRLEN] = "127.0.0.1";
        inet_ntop(AF_INET, &clientAddr.sin_addr, ipBuf, sizeof(ipBuf));

        auto session = std::make_shared<WorkerSession>();
        session->sock.store(clientSock, std::memory_order_release);
        session->info.host = ipBuf;
        session->info.port = ntohs(clientAddr.sin_port);
        session->info.mode = "distributed";
        session->info.state = WorkerState::IDLE;
        session->lastActivity = std::chrono::steady_clock::now();

        {
            std::lock_guard<std::mutex> lock(sessionsMutex_);
            sessions_.push_back(session);
            sessionThreads_.emplace_back(&DistributedManager::handleWorkerSession, this, session);
        }
    }
}

bool DistributedManager::sendWireMessage(const std::shared_ptr<WorkerSession>& session,
                                         const std::string& payload) {
    if (!session) return false;
    std::lock_guard<std::mutex> lock(session->sendMutex);
    SOCKET s = session->sock.load(std::memory_order_acquire);
    if (s == INVALID_SOCKET) return false;
    return sendAll(s, payload);
}

bool DistributedManager::dispatchTaskToWorker(const std::shared_ptr<WorkerSession>& session,
                                              const ScanTask& task) {
    std::string payload = WireProtocol::serialize(WireProtocol::makeTask(task));
    if (!sendWireMessage(session, payload)) {
        return false;
    }
    return true;
}

void DistributedManager::dispatchPendingToIdleWorkers() {
    std::vector<std::shared_ptr<WorkerSession>> candidates;
    {
        std::lock_guard<std::mutex> lock(sessionsMutex_);
        for (const auto& s : sessions_) {
            if (s->alive.load(std::memory_order_acquire) && s->registered && !s->hasInFlightTask &&
                s->info.state == WorkerState::IDLE) {
                candidates.push_back(s);
            }
        }
    }

    for (const auto& session : candidates) {
        ScanTask task;
        bool gotTask = false;
        while (scheduler_.tryDequeue(task)) {
            std::lock_guard<std::mutex> lock(sessionsMutex_);
            if (completedTaskIds_.count(task.taskId) == 0) {
                gotTask = true;
                break;
            }
        }
        if (!gotTask) break;

        {
            std::lock_guard<std::mutex> lock(sessionsMutex_);
            if (!session->alive.load(std::memory_order_acquire) || session->hasInFlightTask) {
                if (completedTaskIds_.count(task.taskId) == 0) {
                    scheduler_.enqueueExisting(task);
                }
                continue;
            }
            session->hasInFlightTask = true;
            session->inFlightTask = task;
            session->info.state = WorkerState::BUSY;
            session->info.tasksAssigned++;
            session->taskAssignedAt = std::chrono::steady_clock::now();
        }

        if (!dispatchTaskToWorker(session, task)) {
            bool requeue = false;
            {
                std::lock_guard<std::mutex> lock(sessionsMutex_);
                session->hasInFlightTask = false;
                session->info.state = WorkerState::DISCONNECTED;
                session->alive.store(false, std::memory_order_release);
                requeue = (completedTaskIds_.count(task.taskId) == 0);
            }
            closeSocketAtomic(session->sock, session->sendMutex);
            if (requeue) {
                scheduler_.enqueueExisting(task);
            }
        }
    }
}

void DistributedManager::checkWorkerTimeouts() {
    auto now = std::chrono::steady_clock::now();
    std::vector<ScanTask> orphanedTasks;
    std::vector<std::shared_ptr<WorkerSession>> toClose;

    {
        std::lock_guard<std::mutex> lock(sessionsMutex_);
        for (const auto& s : sessions_) {
            if (!s->alive.load(std::memory_order_acquire) || !s->registered) continue;

            bool timedOut = false;
            if (s->hasInFlightTask) {
                auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                                     now - s->taskAssignedAt)
                                     .count();
                if (elapsedMs > static_cast<long long>(config_.taskTimeoutMs)) {
                    timedOut = true;
                }
            }

            if (!timedOut) {
                auto idleMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                                  now - s->lastActivity)
                                  .count();
                if (idleMs > static_cast<long long>(config_.workerTimeoutMs)) {
                    timedOut = true;
                }
            }

            if (timedOut) {
                s->info.state = WorkerState::FAILED;
                s->alive.store(false, std::memory_order_release);
                if (s->hasInFlightTask) {
                    s->info.tasksFailed++;
                    if (completedTaskIds_.count(s->inFlightTask.taskId) == 0) {
                        orphanedTasks.push_back(s->inFlightTask);
                    }
                    s->hasInFlightTask = false;
                }
                toClose.push_back(s);
            }
        }
    }

    for (const auto& s : toClose) {
        closeSocketAtomic(s->sock, s->sendMutex);
    }

    for (const auto& task : orphanedTasks) {
        scheduler_.enqueueExisting(task);
    }
}

void DistributedManager::handleWorkerSession(std::shared_ptr<WorkerSession> session) {
    std::string recvBuffer;
    char chunk[4096];

    while (running_.load(std::memory_order_acquire) &&
           session->alive.load(std::memory_order_acquire)) {
        SOCKET s = session->sock.load(std::memory_order_acquire);
        if (s == INVALID_SOCKET) break;

        int bytes = recv(s, chunk, sizeof(chunk), 0);
        if (bytes == 0) {
            break; // Clean disconnect
        }
        if (bytes == SOCKET_ERROR) {
            int err = WSAGetLastError();
            if (err == WSAETIMEDOUT) {
                continue;
            }
            break;
        }

        if (recvBuffer.size() + static_cast<size_t>(bytes) > kMaxRecvBufferBytes) {
            break; // Drop oversized/unterminated frame stream
        }

        recvBuffer.append(chunk, static_cast<size_t>(bytes));
        size_t pos = 0;
        while ((pos = recvBuffer.find('\n')) != std::string::npos) {
            std::string line = recvBuffer.substr(0, pos);
            recvBuffer.erase(0, pos + 1);

            WireMessage msg;
            if (!WireProtocol::parse(line, msg)) continue;

            {
                std::lock_guard<std::mutex> lock(sessionsMutex_);
                session->lastActivity = std::chrono::steady_clock::now();
            }

            if (msg.type == "REGISTER") {
                {
                    std::lock_guard<std::mutex> lock(sessionsMutex_);
                    session->info.workerId = msg.get("worker_id", "worker-unknown");
                    session->info.pid = static_cast<uint64_t>(msg.getInt64("pid", 0));
                    session->info.state = WorkerState::IDLE;
                    session->info.lastHeartbeat = nowTimestamp();
                    session->registered = true;
                }
                sendWireMessage(session, WireProtocol::serialize(WireProtocol::makeRegisterAck(true)));
                dispatchPendingToIdleWorkers();
            } else if (msg.type == "HEARTBEAT") {
                {
                    std::lock_guard<std::mutex> lock(sessionsMutex_);
                    session->info.lastHeartbeat = nowTimestamp();
                }
                dispatchPendingToIdleWorkers();
            } else if (msg.type == "RESULT") {
                uint64_t taskId = 0;
                FileScanResult result;
                if (WireProtocol::extractResult(msg, taskId, result)) {
                    bool isFirstCompletion = false;
                    {
                        std::lock_guard<std::mutex> lock(sessionsMutex_);
                        if (session->hasInFlightTask && session->inFlightTask.taskId == taskId) {
                            session->hasInFlightTask = false;
                        }
                        if (taskId > 0) {
                            isFirstCompletion = completedTaskIds_.insert(taskId).second;
                        }
                        if (isFirstCompletion) {
                            session->info.tasksCompleted++;
                            if (result.accessError) {
                                session->info.tasksFailed++;
                            }
                            session->info.totalProcessingMs += result.scanDurationMs;
                        }
                        session->info.state = WorkerState::IDLE;
                        session->info.lastHeartbeat = nowTimestamp();
                    }
                    if (isFirstCompletion) {
                        syncManager_.addResult(std::move(result));
                    }
                    dispatchPendingToIdleWorkers();
                }
            }
        }
    }

    // Worker disconnected: re-queue any unfinished in-flight task
    bool hasOrphan = false;
    ScanTask orphanTask{};
    {
        std::lock_guard<std::mutex> lock(sessionsMutex_);
        session->alive.store(false, std::memory_order_release);
        if (session->info.state != WorkerState::FAILED) {
            session->info.state = running_.load(std::memory_order_acquire)
                                      ? WorkerState::DISCONNECTED
                                      : WorkerState::TERMINATED;
        }
        if (session->hasInFlightTask) {
            orphanTask = session->inFlightTask;
            session->hasInFlightTask = false;
            hasOrphan = (completedTaskIds_.count(orphanTask.taskId) == 0);
        }
    }
    closeSocketAtomic(session->sock, session->sendMutex);

    if (hasOrphan && running_.load(std::memory_order_acquire)) {
        scheduler_.enqueueExisting(orphanTask);
    }
}

std::string DistributedManager::findWorkerExecutablePath() {
    char modulePath[MAX_PATH] = {};
    if (GetModuleFileNameA(nullptr, modulePath, MAX_PATH) > 0) {
        std::filesystem::path exeDir = std::filesystem::path(modulePath).parent_path();
        std::filesystem::path candidate = exeDir / "parascan_worker.exe";
        if (std::filesystem::exists(candidate)) {
            return candidate.string();
        }
    }
    return "parascan_worker.exe";
}

bool DistributedManager::spawnLocalWorkerProcesses(uint32_t count, uint16_t port) {
    std::string workerExe = findWorkerExecutablePath();
    if (!std::filesystem::exists(workerExe)) {
        return false;
    }

    for (uint32_t i = 0; i < count; ++i) {
        std::string workerId = "dist-worker-" + std::to_string(i + 1);
        std::ostringstream cmd;
        cmd << "\"" << workerExe << "\" --host 127.0.0.1 --port " << port
            << " --id " << workerId;
        std::string cmdLine = cmd.str();

        STARTUPINFOA si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};

        BOOL ok = CreateProcessA(
            nullptr,
            &cmdLine[0],
            nullptr,
            nullptr,
            FALSE,
            CREATE_NO_WINDOW,
            nullptr,
            nullptr,
            &si,
            &pi);

        if (ok) {
            SpawnedProcess sp;
            sp.hProcess = pi.hProcess;
            sp.hThread = pi.hThread;
            sp.pid = pi.dwProcessId;
            spawnedProcesses_.push_back(sp);
        }
    }
    return !spawnedProcesses_.empty();
}

void DistributedManager::stopLocalWorkerProcesses() {
    for (auto& sp : spawnedProcesses_) {
        if (sp.hProcess) {
            DWORD waitRes = WaitForSingleObject(sp.hProcess, 1500);
            if (waitRes == WAIT_TIMEOUT) {
                TerminateProcess(sp.hProcess, 0);
                WaitForSingleObject(sp.hProcess, 500);
            }
            CloseHandle(sp.hProcess);
            sp.hProcess = nullptr;
        }
        if (sp.hThread) {
            CloseHandle(sp.hThread);
            sp.hThread = nullptr;
        }
    }
    spawnedProcesses_.clear();
}

void DistributedManager::requestCancellation() {
    cancelFlag_.store(true, std::memory_order_release);
    syncManager_.requestCancellation();
}

ScanSummary DistributedManager::runDistributedScan(
    const std::string& targetPath,
    uint32_t spawnLocalWorkers,
    bool persist,
    uint32_t waitForExternalMs,
    const std::function<void(uint16_t)>& onServerReady) {
    WinsockGuard wsa;
    cancelFlag_.store(false, std::memory_order_release);
    {
        std::lock_guard<std::mutex> lock(sessionsMutex_);
        sessions_.clear();
        completedTaskIds_.clear();
    }

    ScanRecord record;
    record.targetPath = targetPath;
    record.mode = ScanMode::DISTRIBUTED;
    record.schedulingPolicy = config_.schedulingPolicy;
    record.status = ScanStatus::RUNNING;
    record.threadCount = 1;
    record.workerCount = std::max<uint32_t>(1, spawnLocalWorkers);
    record.startedAt = nowTimestamp();

    if (persist && db_.isOpen()) {
        record.scanId = db_.createScan(record);
    }

    std::vector<std::string> discoveryErrors;
    auto files = Scanner::collectFiles(targetPath, config_.recursive, discoveryErrors);

    scheduler_.reset();
    scheduler_.setPolicy(config_.schedulingPolicy);
    scheduler_.enqueueBatch(files, config_);
    scheduler_.markNoMoreTasks();
    syncManager_.reset(files.size());

    if (files.empty() && !discoveryErrors.empty()) {
        record.status = ScanStatus::FAILED;
        record.completedAt = nowTimestamp();
        if (persist && db_.isOpen() && record.scanId > 0) {
            db_.updateScanStatus(record.scanId, ScanStatus::FAILED, 0, 0, 0, 0.0,
                                 record.completedAt);
        }
        ScanSummary failed;
        failed.record = record;
        failed.errorFiles = discoveryErrors.size();
        return failed;
    }

    if (!wsa.isOk() || !startMasterServer(config_.masterPort)) {
        record.status = ScanStatus::FAILED;
        record.completedAt = nowTimestamp();
        if (persist && db_.isOpen() && record.scanId > 0) {
            db_.updateScanStatus(record.scanId, ScanStatus::FAILED, 0, 0, 0, 0.0,
                                 record.completedAt);
        }
        ScanSummary failed;
        failed.record = record;
        failed.errorFiles = 1;
        return failed;
    }

    uint16_t boundPort = listeningPort_.load(std::memory_order_acquire);
    if (onServerReady) {
        onServerReady(boundPort);
    }

    if (spawnLocalWorkers > 0) {
        if (!spawnLocalWorkerProcesses(spawnLocalWorkers, boundPort)) {
            stopMasterServer();
            record.status = ScanStatus::FAILED;
            record.completedAt = nowTimestamp();
            if (persist && db_.isOpen() && record.scanId > 0) {
                db_.updateScanStatus(record.scanId, ScanStatus::FAILED, 0, 0, 0, 0.0,
                                     record.completedAt);
            }
            ScanSummary failed;
            failed.record = record;
            failed.errorFiles = 1;
            return failed;
        }
    }

    resourceMonitor_.startMonitoring(config_.resourceSampleIntervalMs);
    HighResTimer timer;

    if (!files.empty()) {
        auto waitStart = std::chrono::steady_clock::now();
        while (!cancelFlag_.load(std::memory_order_acquire)) {
            dispatchPendingToIdleWorkers();
            checkWorkerTimeouts();

            size_t completedCount = 0;
            {
                std::lock_guard<std::mutex> lock(sessionsMutex_);
                completedCount = completedTaskIds_.size();
            }
            if (completedCount >= files.size()) {
                break;
            }

            // If no workers connected after grace timeout, avoid hanging forever
            auto activeWorkers = getActiveWorkersSnapshot();
            if (activeWorkers.empty()) {
                auto waitedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                                    std::chrono::steady_clock::now() - waitStart)
                                    .count();
                uint32_t maxWait = (spawnLocalWorkers > 0)
                                       ? std::max<uint32_t>(waitForExternalMs, 8000)
                                       : waitForExternalMs;
                if (waitedMs > static_cast<long long>(maxWait)) {
                    record.status = ScanStatus::FAILED;
                    break;
                }
            }

            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
    }

    record.durationMs = timer.elapsedMs();
    resourceMonitor_.stopMonitoring();

    std::vector<WorkerInfo> finalWorkers = getActiveWorkersSnapshot();
    stopMasterServer();
    stopLocalWorkerProcesses();

    record.completedAt = nowTimestamp();
    if (cancelFlag_.load(std::memory_order_acquire)) {
        record.status = ScanStatus::CANCELLED;
    } else if (record.status == ScanStatus::RUNNING) {
        record.status = ScanStatus::COMPLETED;
    }

    std::vector<FileScanResult> results = syncManager_.takeResults();
    uint64_t totalBytes = 0;
    uint64_t suspiciousCount = 0;
    uint64_t errorCount = discoveryErrors.size();

    for (const auto& r : results) {
        totalBytes += r.fileSizeBytes;
        if (r.isSuspicious) ++suspiciousCount;
        if (r.accessError) ++errorCount;
    }

    record.totalFiles = results.size();
    record.suspiciousFiles = suspiciousCount;
    record.totalBytes = totalBytes;
    if (!finalWorkers.empty()) {
        record.workerCount = static_cast<uint32_t>(finalWorkers.size());
    }

    ResourceSummary resSummary = resourceMonitor_.getSummary();
    double baselineSeqMs = 0.0;
    if (db_.isOpen()) {
        db_.getLatestSequentialDuration(record.targetPath, baselineSeqMs);
    }

    PerformanceMetrics perf =
        PerformanceAnalyzer::computeMetrics(record, resSummary, finalWorkers, baselineSeqMs);

    if (persist && db_.isOpen() && record.scanId > 0) {
        db_.updateScanStatus(record.scanId, record.status, record.totalFiles,
                             record.suspiciousFiles, record.totalBytes,
                             record.durationMs, record.completedAt);

        std::ostringstream sumOss;
        sumOss << "DISTRIBUTED scan of '" << record.targetPath << "' across "
               << record.workerCount << " TCP workers: " << record.totalFiles
               << " files, " << record.suspiciousFiles << " suspicious in "
               << std::fixed << std::setprecision(2) << record.durationMs << " ms.";
        db_.saveScanResults(record.scanId, results, sumOss.str());
        db_.savePerformance(perf);

        for (const auto& w : finalWorkers) {
            db_.upsertWorker(w);
        }
    }

    ScanSummary summary;
    summary.record = record;
    summary.results = std::move(results);
    summary.performance = perf;
    summary.resources = resSummary;
    summary.workers = finalWorkers;
    summary.errorFiles = errorCount;
    return summary;
}

// ---------------- DistributedWorkerClient ----------------

DistributedWorkerClient::DistributedWorkerClient(const std::string& workerId,
                                                 const ScanConfig& config)
    : workerId_(workerId), config_(config) {}

DistributedWorkerClient::~DistributedWorkerClient() {
    requestStop();
}

void DistributedWorkerClient::requestStop() {
    stopRequested_.store(true, std::memory_order_release);
}

bool DistributedWorkerClient::run(const std::string& masterHost, uint16_t masterPort) {
    WinsockGuard wsa;
    if (!wsa.isOk()) return false;

    SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock == INVALID_SOCKET) return false;

    sockaddr_in serverAddr{};
    serverAddr.sin_family = AF_INET;
    serverAddr.sin_port = htons(masterPort);
    if (inet_pton(AF_INET, masterHost.c_str(), &serverAddr.sin_addr) <= 0) {
        closesocket(sock);
        return false;
    }

    // Retry briefly in case worker started just before master finished listening
    bool connected = false;
    for (int attempt = 0; attempt < 20 && !stopRequested_.load(); ++attempt) {
        if (connect(sock, reinterpret_cast<sockaddr*>(&serverAddr), sizeof(serverAddr)) == 0) {
            connected = true;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }

    if (!connected) {
        closesocket(sock);
        return false;
    }

    DWORD rcvTimeoutMs = 1000;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO,
               reinterpret_cast<const char*>(&rcvTimeoutMs), sizeof(rcvTimeoutMs));

    uint64_t pid = static_cast<uint64_t>(GetCurrentProcessId());
    std::string regPayload =
        WireProtocol::serialize(WireProtocol::makeRegister(workerId_, pid, 1));
    if (!sendAll(sock, regPayload)) {
        closesocket(sock);
        return false;
    }

    ThreatDetector detector(config_);
    std::string recvBuffer;
    char chunk[4096];
    auto lastHeartbeat = std::chrono::steady_clock::now();
    bool registered = false;
    bool regFailed = false;

    while (!stopRequested_.load(std::memory_order_acquire)) {
        int bytes = recv(sock, chunk, sizeof(chunk), 0);
        if (bytes == 0) {
            break;
        }
        if (bytes == SOCKET_ERROR) {
            int err = WSAGetLastError();
            if (err == WSAETIMEDOUT) {
                if (registered) {
                    auto now = std::chrono::steady_clock::now();
                    if (std::chrono::duration_cast<std::chrono::milliseconds>(now - lastHeartbeat)
                            .count() >= 2000) {
                        sendAll(sock, WireProtocol::serialize(
                                          WireProtocol::makeHeartbeat(workerId_, WorkerState::IDLE)));
                        lastHeartbeat = now;
                    }
                }
                continue;
            }
            break;
        }

        if (recvBuffer.size() + static_cast<size_t>(bytes) > kMaxRecvBufferBytes) {
            regFailed = true;
            break;
        }

        recvBuffer.append(chunk, static_cast<size_t>(bytes));
        size_t pos = 0;
        while ((pos = recvBuffer.find('\n')) != std::string::npos) {
            std::string line = recvBuffer.substr(0, pos);
            recvBuffer.erase(0, pos + 1);

            WireMessage msg;
            if (!WireProtocol::parse(line, msg)) continue;

            if (msg.type == "SHUTDOWN") {
                stopRequested_.store(true, std::memory_order_release);
                break;
            } else if (msg.type == "REGISTER_ACK") {
                if (msg.get("status") == "OK") {
                    registered = true;
                } else {
                    regFailed = true;
                    stopRequested_.store(true, std::memory_order_release);
                    break;
                }
            } else if (msg.type == "TASK" && registered) {
                ScanTask task;
                if (WireProtocol::extractTask(msg, task)) {
                    FileScanResult res = detector.inspectFile(task.filePath, workerId_);
                    std::string resPayload =
                        WireProtocol::serialize(WireProtocol::makeResult(task.taskId, res));
                    if (!sendAll(sock, resPayload)) {
                        stopRequested_.store(true, std::memory_order_release);
                        break;
                    }
                    lastHeartbeat = std::chrono::steady_clock::now();
                }
            }
        }
    }

    shutdown(sock, SD_BOTH);
    closesocket(sock);
    return registered && !regFailed;
}

} // namespace parascan
