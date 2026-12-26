# ParaScan — Parallel & Distributed File Scanner Backend

ParaScan is a modular C++17 Windows backend system designed to demonstrate **Operating Systems (OS)** and **Parallel & Distributed Computing (PDC)** principles in a real, persistent file-scanning and resource-monitoring engine.

> **Disclaimer:** ParaScan is a rule-based educational scanner for OS/PDC coursework. It never executes scanned binaries or modifies user files, and it is not a replacement for production antivirus software.

## 1. Key Concepts Implemented

### Operating Systems (OS)
- **Process Management**: Spawning, tracking (`HANDLE`, `dwProcessId`), graceful shutdown (`SHUTDOWN` message + `WaitForSingleObject`), and safe termination (`TerminateProcess`) of local worker OS processes (`parascan_worker.exe`) via Win32 `CreateProcessA`.
- **Signal Handling & Graceful Cancellation**: Windows `SetConsoleCtrlHandler` catches `Ctrl+C` / `Ctrl+Break` during active scans, signals atomic cancellation into `Scanner` and `DistributedManager`, joins worker threads cleanly, persists `CANCELLED` state to SQLite, and shuts down without crashing.
- **Multithreading**: Configurable thread pool (`ThreadManager`) using `std::thread`, per-worker execution and failure (`tasksFailed`) statistics, and RAII lifecycle management.
- **Thread Synchronization**: Mutexes, RAII `std::lock_guard`, `std::condition_variable` completion signaling, `std::atomic` lock-free progress counters, and a reusable `ThreadSafeQueue<T>` primitive (verified in the unit test suite).
- **CPU Task Scheduling**: `TaskScheduler` supporting both **FIFO (First-Come, First-Served)** and **Priority-based** scheduling (risk-weighted + shortest-job tie-breaking) with **dynamic priority aging** (+5 priority per 500 ms waited, capped at 100, FIFO sequence tie-breaking) to prevent starvation.
- **Deadlock Prevention**: `OrderedLockGuard` enforces a strict global lock hierarchy (`QUEUE(1) -> RESULTS(2) -> STATS(3) -> DATABASE(4)`) per thread and throws `std::logic_error` on out-of-order lock acquisition, breaking Coffman's circular-wait condition (`RESULTS` and `DATABASE` levels enforced in production; all four levels verified in tests).
- **Resource Monitoring**: Native Windows API monitoring via `GetSystemTimes` (CPU %), `GlobalMemoryStatusEx` (physical RAM), and `GetProcessMemoryInfo` (`psapi.h` process working set), with safe fallback when metrics are unavailable.

### Parallel & Distributed Computing (PDC)
- **Sequential vs. Parallel Execution**: Single-threaded baseline scanner vs. multi-threaded work-queue scanner.
- **Master-Worker Architecture**: TCP master coordinator (`DistributedManager`) distributing scan tasks across independent worker processes (`parascan_worker.exe`) over Winsock2 (`SO_EXCLUSIVEADDRUSE` on Windows, `REGISTER_ACK` handshake validation, and a `1 MB` receive-buffer framing cap).
- **Dynamic Load Balancing**: Pull/ready-driven assignment so idle workers immediately pull the next scheduled file task, preventing idle skew across fast/slow nodes.
- **Fault Tolerance & Thread Safety**: Atomic socket/liveness state (`std::atomic<SOCKET>`, `std::atomic<bool> alive`, `std::atomic<uint16_t> listeningPort_`), `sessionsMutex_`-guarded activity timestamps, `completedTaskIds_` deduplication to prevent double-counting retried tasks, task and heartbeat (`workerTimeoutMs`) timeout detection, automatic re-queueing of orphaned tasks, and clean `FAILED` exit if all workers die mid-scan.
- **Performance Analysis & CSV Export**: Computes speedup ($S = T_{\text{seq}} / T_{\text{par}}$), parallel efficiency ($E = S / P$), throughput (files/s and MB/s), and worker utilization %, and exports scaling benchmark results (`1T / 2T / 4T`) or history to `database/benchmark_results.csv`.

## 2. Project Architecture & Module Descriptions

```text
ParaScan/
├── CMakeLists.txt
├── main.cpp
├── README.md
├── include/
│   ├── config.h                  # Runtime & persisted configuration model
│   ├── database_manager.h        # SQLite CRUD, transactions, foreign-key storage
│   ├── distributed_manager.h     # Winsock2 TCP master server & worker client
│   ├── high_res_timer.h          # QueryPerformanceCounter timer & timestamp helper
│   ├── models.h                  # Core enums and data records
│   ├── performance_analyzer.h    # Speedup, efficiency, utilization, and reports
│   ├── resource_monitor.h        # Windows CPU/RAM/process working-set sampler
│   ├── scanner.h                 # File traversal, sequential & parallel engines
│   ├── sha256.h                  # FIPS 180-4 streaming SHA-256 implementation
│   ├── synchronization_manager.h # ThreadSafeQueue, OrderedLockGuard, atomics
│   ├── task_scheduler.h          # FIFO and Priority task scheduling queues
│   ├── thread_manager.h          # Worker std::thread lifecycle & stats
│   ├── threat_detector.h         # Rule-based read-only file analyzer
│   └── wire_protocol.h           # Escaped TCP message framing & parsing
├── src/                          # Corresponding implementations + worker_main.cpp
├── third_party/sqlite/           # Bundled SQLite 3.55.0 amalgamation (sqlite3.c/h)
├── database/                     # Runtime SQLite DB & config storage
├── tests/
│   └── test_main.cpp             # Automated unit & integration test suite
└── docs/
    └── PROJECT_REPORT.md         # Detailed OS/PDC mapping & verified audit results
```

## 3. Dependencies

- **C++17 Compiler**: MSVC (Visual Studio 2022/2026 with Windows 10/11 SDK) or MinGW-w64 / TDM-GCC-64.
- **CMake** 3.16 or newer.
- **Windows Libraries**: `ws2_32` (Winsock2), `psapi` (Process Status API).
- **SQLite3**: Official SQLite 3.55.0 amalgamation bundled directly in `third_party/sqlite/`.

## 4. Build Instructions

### Option A: Microsoft Visual Studio (requires Desktop development with C++ / Windows 10 or 11 SDK)
```powershell
cmake -S . -B build_vs -G "Visual Studio 17 2022" -A x64
cmake --build build_vs --config Release
```
*(For Visual Studio 2026, use `-G "Visual Studio 18 2026" -A x64`, or open the `ParaScan/` folder directly in Visual Studio.)*

### Option B: MinGW-w64 / TDM-GCC-64 (`MinGW Makefiles`)
```powershell
cmake -S . -B build -G "MinGW Makefiles" -DCMAKE_BUILD_TYPE=Release
cmake --build build -j 4
```

## 5. Database Structure (`database/parascan.db`)

SQLite is initialized with `PRAGMA foreign_keys = ON`, `PRAGMA journal_mode = WAL`, and `sqlite3_busy_timeout(..., 5000)`, using prepared statements and atomic transactions across 6 tables:
1. `scans`: Scan metadata (`target_path`, `mode`, `scheduling_policy`, `status`, `thread_count`, `worker_count`, `total_files`, `suspicious_files`, `total_bytes`, `duration_ms`, timestamps).
2. `scanned_files`: Per-file metadata, SHA-256 hash, severity, worker ID, error info, and `UNIQUE(scan_id, file_path)` deduplication (`FOREIGN KEY(scan_id) REFERENCES scans(id) ON DELETE CASCADE`).
3. `threats`: Individual rule hits linked via foreign keys to `scans` and `scanned_files` (`ON DELETE CASCADE`).
4. `workers`: Thread and TCP distributed worker registry (`worker_id` UNIQUE, `host`, `port`, `pid`, `mode`, `state`, task counters).
5. `performance`: Speedup, efficiency, throughput, CPU/memory metrics, and worker utilization (`scan_id` UNIQUE FK `ON DELETE CASCADE`).
6. `scan_results`: Aggregated summary text and severity breakdown (`scan_id` UNIQUE FK `ON DELETE CASCADE`).

## 6. Running the Application & Distributed Workers

```powershell
.\build\parascan.exe
```

Manual standalone worker nodes (same machine or LAN):
```powershell
.\build\parascan_worker.exe --host 127.0.0.1 --port 9090 --id worker-1
.\build\parascan_worker.exe --host 127.0.0.1 --port 9090 --id worker-2
```

## 7. Testing Methodology & Actual Verified Results

Run tests directly or via CTest:
```powershell
.\build\parascan_tests.exe
ctest --test-dir build --output-on-failure
```

Verified on Windows with `CMake` and `TDM-GCC-64` (GCC 9.2.0, `-Wall -Wextra -Wpedantic`, zero warnings):
- **Automated Test Suite (`parascan_tests.exe`)**: **70 passed, 0 failed** (`ctest`: `1/1 Passed` in 13.29 s), covering SHA-256 NIST vectors, threat detection rules, `OrderedLockGuard` deadlock-hierarchy enforcement, `ThreadSafeQueue` & 8-thread `SynchronizationManager` contention, FIFO/PRIORITY scheduling **and dynamic priority aging**, SQLite CRUD + foreign-key cascades + restart persistence, safe scan cancellation, missing-path error handling, sequential/parallel parity, multi-process Winsock2 distributed scanning, worker disconnect recovery, Windows CPU/memory sampling, multi-thread scaling, and **benchmark CSV export**.
- **Measured Performance Benchmarks (50 files × ~128 KB, identical dataset)**:
  - **Latest run (`70/70` pass)**:
    - Sequential (1 thread): `1553.77 ms` (`32.18 files/s`)
    - Parallel (2 threads): `615.08 ms`, speedup `2.53x`, efficiency `126.31%`, worker utilization `97.67%`
    - Parallel (4 threads): `442.94 ms`, speedup `3.51x`, efficiency `87.70%`, worker utilization `95.61%`
  - **Peak run (same build config, prior run)**:
    - Sequential (1 thread): `1390.24 ms` (`35.97 files/s`)
    - Parallel (2 threads): `652.10 ms`, speedup `2.13x`, efficiency `106.60%`, worker utilization `99.62%`
    - Parallel (4 threads): `338.25 ms`, speedup `4.11x`, efficiency `102.75%`, worker utilization `98.73%`

## 8. Known Limitations & Future Work
- **Known Limitations**:
  - Visual Studio MSVC build was not verified on the current host because the Windows 10/11 SDK (`Windows Kits\10`) is not installed alongside Visual Studio 2026's Unity workload.
  - Rule-based educational detection only (no heuristic emulation or kernel driver).
  - Distributed workers inspect file paths accessible on their local filesystem (remote machines without shared storage would require streaming file bytes over TCP).
- **Future Work**: Streamed file payloads over TCP for zero-shared-storage remote scanning, YARA rule support, and TLS encryption for distributed worker sockets.
