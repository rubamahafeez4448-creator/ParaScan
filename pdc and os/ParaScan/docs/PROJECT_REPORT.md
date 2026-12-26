# ParaScan — Academic Project Report (OS & PDC Mapping & Audit)

## 1. Executive Summary
**ParaScan** is a C++17 Windows backend engine for rule-based file inspection and system telemetry. It integrates **Operating Systems (OS)** internals and **Parallel & Distributed Computing (PDC)** architectures into a single modular codebase backed by persistent SQLite storage.

---

## 2. Operating Systems (OS) Concept Mapping

| OS Topic | ParaScan Module | Practical Implementation |
|---|---|---|
| **Process Management** | `DistributedManager` (`src/distributed_manager.cpp`), `worker_main.cpp` | Spawns independent OS worker processes via Win32 `CreateProcessA` (checking launch return status), tracks `HANDLE` and `dwProcessId`, performs graceful shutdown over TCP (`SHUTDOWN`) + `WaitForSingleObject`, and falls back to `TerminateProcess` on cancellation. |
| **Signal Handling** | `main.cpp` (`consoleCtrlHandler`) | Registers a Win32 `SetConsoleCtrlHandler` handler that catches `Ctrl+C` / `Ctrl+Break` during active scans, signals atomic cancellation to `Scanner` / `DistributedManager`, joins worker threads cleanly, persists `CANCELLED` state in SQLite, and exits gracefully. |
| **Multithreading & Lifecycle** | `ThreadManager` (`src/thread_manager.cpp`) | Creates configurable `std::thread` pools, records per-thread task counts, failure counts (`tasksFailed`), and active time, and guarantees exception-safe `join()` via RAII destructor. |
| **Thread Synchronization** | `SynchronizationManager` (`src/synchronization_manager.cpp`) | Uses `std::mutex`, `std::condition_variable`, and `std::atomic` counters to eliminate race conditions on shared scan results and completion signaling. Also provides a reusable `ThreadSafeQueue<T>` primitive verified in the test suite (`Scanner` and `DistributedManager` schedule through `TaskScheduler`). |
| **CPU / Task Scheduling** | `TaskScheduler` (`src/task_scheduler.cpp`) | Implements configurable **FIFO (FCFS)** and **Priority** queues. Priority mode weights suspicious extensions, suspicious filename keywords, and short-job file size with **dynamic priority aging** (+5 per 500 ms wait, capped at 100, configurable via `setAgingIntervalMs`) and FIFO sequence tie-breaking to prevent starvation. |
| **Deadlock Prevention** | `OrderedLockGuard` (`include/synchronization_manager.h`) | Eliminates Coffman's *Circular Wait* condition by enforcing a strict per-thread lock hierarchy (`QUEUE(1) -> RESULTS(2) -> STATS(3) -> DATABASE(4)`). Violations throw `std::logic_error`. `RESULTS` and `DATABASE` guards are active in production; all four levels are tested in `tests/test_main.cpp`. |
| **Resource Monitoring** | `ResourceMonitor` (`src/resource_monitor.cpp`) | Samples Windows kernel/user/idle CPU intervals (`GetSystemTimes`), physical RAM (`GlobalMemoryStatusEx`), and process working set (`GetProcessMemoryInfo`), safely degrading if metrics are unavailable. |
| **File System & Safe I/O** | `Scanner`, `ThreatDetector` | Uses `std::filesystem` with `skip_permission_denied` and read-only binary streams (`std::ifstream`), safely recording access errors without crashing or modifying user files. |

---

## 3. Parallel & Distributed Computing (PDC) Concept Mapping

| PDC Topic | ParaScan Module | Practical Implementation |
|---|---|---|
| **Sequential Baseline** | `Scanner::scanSequential` | Processes files sequentially on one thread to establish the $T_1$ baseline execution time. |
| **Data/Task Parallelism** | `Scanner::scanParallel` | Distributes independent file-inspection tasks across $P$ worker threads sharing a synchronized scheduling queue. |
| **Master-Worker Architecture** | `DistributedManager` & `DistributedWorkerClient` | Master server opens a TCP listener (`Winsock2`, `SO_EXCLUSIVEADDRUSE` on Windows); autonomous worker processes connect, send `REGISTER`, validate `REGISTER_ACK`, receive `TASK` frames, and return `RESULT` frames with a `1 MB` receive-buffer cap. |
| **Dynamic Load Balancing** | `DistributedManager::dispatchPendingToIdleWorkers` | Demand-driven dispatch assigns the next scheduled task immediately whenever a worker finishes or registers as `IDLE`, adapting automatically to heterogeneous worker speeds. |
| **Fault Tolerance & Recovery** | `DistributedManager::checkWorkerTimeouts` & `handleWorkerSession` | Uses atomic socket/liveness state (`std::atomic<SOCKET>`, `std::atomic<bool> alive`, `std::atomic<uint16_t> listeningPort_`), mutex-guarded `lastActivity`, and `completedTaskIds_` deduplication. Detects disconnects, task timeouts (`taskTimeoutMs`), and idle/heartbeat timeouts (`workerTimeoutMs`), re-enqueues unfinished orphaned tasks once, and exits cleanly as `FAILED` if all workers die mid-scan. |
| **Structured Wire Protocol** | `WireProtocol` (`src/wire_protocol.cpp`) | Percent-escaped newline-delimited `TYPE|key=value` framing over TCP (`REGISTER`, `REGISTER_ACK`, `HEARTBEAT`, `TASK`, `RESULT`, `SHUTDOWN`). |
| **Performance Metrics & CSV Export** | `PerformanceAnalyzer` (`src/performance_analyzer.cpp`) | Computes Speedup ($S = T_{\text{seq}} / T_{\text{par}}$), Efficiency ($E = S / P$), Throughput (files/s, MB/s), and Worker Utilization %, and exports `1T / 2T / 4T` scaling results or SQLite history to `database/benchmark_results.csv`. |

---

## 4. Database Schema & Persistence Architecture
`DatabaseManager` (`src/database_manager.cpp`) uses SQLite 3.55.0 with `PRAGMA foreign_keys = ON`, WAL mode, `sqlite3_busy_timeout(..., 5000)`, RAII prepared statements, and atomic transactions (`BEGIN IMMEDIATE` / `COMMIT` / `ROLLBACK`):
- `scans` — Parent scan session records.
- `scanned_files` — Per-file metadata & SHA-256 (`UNIQUE(scan_id, file_path)` + `ON DELETE CASCADE`).
- `threats` — Rule findings linked to `scans` and `scanned_files` (`ON DELETE CASCADE`).
- `workers` — Worker state & task counters (`worker_id` UNIQUE).
- `performance` — Speedup, efficiency, utilization, CPU/memory per scan (`scan_id` UNIQUE + `ON DELETE CASCADE`).
- `scan_results` — Summary text and severity counts (`scan_id` UNIQUE + `ON DELETE CASCADE`).

---

## 5. Testing Methodology & Verified Audit Results

### Automated Test Suite (`tests/test_main.cpp`)
- **Result**: **70 passed, 0 failed** (`ctest`: `1/1 Passed`, 13.29 s, zero compiler warnings with `-Wall -Wextra -Wpedantic`).
- **OS Tests**: Verified thread creation/joining (`ThreadManager`), 8-thread concurrent `SynchronizationManager` updates (`800/800` items), `ThreadSafeQueue` producer/consumer sum (`5050`), `OrderedLockGuard` hierarchy exception on out-of-order lock, FIFO vs. Priority queue ordering, **dynamic priority aging** (starving low-priority task overtaking fresh higher-priority task), safe parallel scan cancellation, and Windows `GetSystemTimes` / `GlobalMemoryStatusEx` / `GetProcessMemoryInfo` sampling.
- **PDC Tests**: Verified sequential vs. parallel parity (22 files, 2 suspicious), multi-process distributed execution spawning 2 `parascan_worker.exe` processes via `CreateProcessA` (13 files, 1 suspicious), fault-tolerant recovery when a connected TCP worker disconnects mid-scan, and **benchmark CSV export** (`exportBenchmarkCsv`).
- **Database Tests**: Verified all 6 tables' CRUD operations, `ON CONFLICT` deduplication, persistence after closing/reopening SQLite, and `ON DELETE CASCADE` deletion.
- **CLI & Error-Handling Checks**: Verified API-level non-existent file/directory handling (`FAILED`) in `tests/test_main.cpp`, safe `--port` validation (`1..65535`), runtime DB initialization, and `Ctrl+C` console control handling in `main.cpp`.

### Measured Performance Scaling (Identical 50-File Dataset, ~128 KB/file)

**Latest verified run (`70/70` tests):**
| Mode | Workers / Threads | Duration (ms) | Throughput (files/s) | Speedup | Efficiency | Worker Utilization |
|---|---|---:|---:|---:|---:|---:|
| Sequential | 1 | 1553.77 | 32.18 | 1.00x | 100.00% | 100.00% |
| Parallel | 2 | 615.08 | 81.29 | 2.53x | 126.31% | 97.67% |
| Parallel | 4 | 442.94 | 112.88 | 3.51x | 87.70% | 95.61% |

**Peak observed run (same dataset, prior run):**
| Mode | Workers / Threads | Duration (ms) | Throughput (files/s) | Speedup | Efficiency | Worker Utilization |
|---|---|---:|---:|---:|---:|---:|
| Sequential | 1 | 1390.24 | 35.97 | 1.00x | 100.00% | 100.00% |
| Parallel | 2 | 652.10 | 76.68 | 2.13x | 106.60% | 99.62% |
| Parallel | 4 | 338.25 | 147.82 | 4.11x | 102.75% | 98.73% |

*(Note: Super-linear speedups > 100% efficiency reflect OS file-cache warmth and scheduling variance on short disk-backed runs.)*

---

## 6. Known Limitations & Future Work
- **Known Limitations**: MSVC Visual Studio compilation could not be executed on this machine because the Windows 10/11 SDK is not installed in the host's Visual Studio 2026 installation (verified via CMake + TDM-GCC-64 instead). Distributed workers require local filesystem access to target paths.
- **Future Work**: Byte-streamed file transfer over TCP for multi-host scanning without shared storage, YARA rule integration, and TLS-secured worker sockets.
