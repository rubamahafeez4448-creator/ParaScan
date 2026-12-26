#include "database_manager.h"
#include "high_res_timer.h"
#include "synchronization_manager.h"
#include "sqlite3.h"

#include <chrono>
#include <ctime>
#include <filesystem>
#include <iomanip>
#include <sstream>
#include <stdexcept>

namespace parascan {

namespace {

std::string nowTimestamp() {
    return currentTimestamp();
}

// RAII wrapper for SQLite prepared statements.
class SqliteStmt {
public:
    SqliteStmt(sqlite3* db, const std::string& sql) : stmt_(nullptr) {
        int rc = sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt_, nullptr);
        if (rc != SQLITE_OK) {
            std::string err = db ? sqlite3_errmsg(db) : "Unknown SQLite prepare error";
            throw std::runtime_error("SQLite prepare failed: " + err);
        }
    }

    ~SqliteStmt() {
        if (stmt_) {
            sqlite3_finalize(stmt_);
        }
    }

    SqliteStmt(const SqliteStmt&) = delete;
    SqliteStmt& operator=(const SqliteStmt&) = delete;

    sqlite3_stmt* get() const { return stmt_; }

    void bindText(int idx, const std::string& value) {
        int rc = sqlite3_bind_text(stmt_, idx, value.c_str(),
                                   static_cast<int>(value.size()), SQLITE_TRANSIENT);
        if (rc != SQLITE_OK) throw std::runtime_error("sqlite3_bind_text failed");
    }

    void bindInt(int idx, int value) {
        if (sqlite3_bind_int(stmt_, idx, value) != SQLITE_OK) {
            throw std::runtime_error("sqlite3_bind_int failed");
        }
    }

    void bindInt64(int idx, int64_t value) {
        if (sqlite3_bind_int64(stmt_, idx, static_cast<sqlite3_int64>(value)) != SQLITE_OK) {
            throw std::runtime_error("sqlite3_bind_int64 failed");
        }
    }

    void bindDouble(int idx, double value) {
        if (sqlite3_bind_double(stmt_, idx, value) != SQLITE_OK) {
            throw std::runtime_error("sqlite3_bind_double failed");
        }
    }

    void reset() {
        sqlite3_reset(stmt_);
        sqlite3_clear_bindings(stmt_);
    }

    int step() { return sqlite3_step(stmt_); }

    static std::string colText(sqlite3_stmt* s, int col) {
        const unsigned char* txt = sqlite3_column_text(s, col);
        return txt ? reinterpret_cast<const char*>(txt) : "";
    }

private:
    sqlite3_stmt* stmt_;
};

// RAII transaction guard ensuring atomic commit or automatic rollback on failure.
class SqliteTransaction {
public:
    explicit SqliteTransaction(sqlite3* db) : db_(db), committed_(false) {
        char* errMsg = nullptr;
        int rc = sqlite3_exec(db_, "BEGIN IMMEDIATE TRANSACTION;", nullptr, nullptr, &errMsg);
        if (rc != SQLITE_OK) {
            std::string msg = errMsg ? errMsg : "BEGIN TRANSACTION failed";
            if (errMsg) sqlite3_free(errMsg);
            throw std::runtime_error(msg);
        }
    }

    ~SqliteTransaction() {
        if (!committed_ && db_) {
            sqlite3_exec(db_, "ROLLBACK;", nullptr, nullptr, nullptr);
        }
    }

    void commit() {
        char* errMsg = nullptr;
        int rc = sqlite3_exec(db_, "COMMIT;", nullptr, nullptr, &errMsg);
        if (rc != SQLITE_OK) {
            std::string msg = errMsg ? errMsg : "COMMIT failed";
            if (errMsg) sqlite3_free(errMsg);
            throw std::runtime_error(msg);
        }
        committed_ = true;
    }

private:
    sqlite3* db_;
    bool committed_;
};

} // namespace

DatabaseManager::DatabaseManager(const std::string& dbPath) : dbPath_(dbPath) {}

DatabaseManager::~DatabaseManager() {
    if (db_) {
        sqlite3_close(db_);
        db_ = nullptr;
    }
}

void DatabaseManager::setError(const std::string& msg) const {
    lastError_ = msg;
}

std::string DatabaseManager::getLastError() const {
    OrderedLockGuard guard(dbMutex_, LockLevel::DATABASE);
    return lastError_;
}

std::string DatabaseManager::getDatabasePath() const {
    return dbPath_;
}

bool DatabaseManager::isOpen() const {
    OrderedLockGuard guard(dbMutex_, LockLevel::DATABASE);
    return db_ != nullptr;
}

bool DatabaseManager::executeSql(const std::string& sql) {
    char* errMsg = nullptr;
    int rc = sqlite3_exec(db_, sql.c_str(), nullptr, nullptr, &errMsg);
    if (rc != SQLITE_OK) {
        setError(errMsg ? errMsg : sqlite3_errmsg(db_));
        if (errMsg) sqlite3_free(errMsg);
        return false;
    }
    return true;
}

bool DatabaseManager::initialize() {
    OrderedLockGuard guard(dbMutex_, LockLevel::DATABASE);
    if (db_) return true;

    try {
        std::filesystem::path p(dbPath_);
        if (p.has_parent_path()) {
            std::filesystem::create_directories(p.parent_path());
        }
    } catch (const std::exception& ex) {
        setError(std::string("Failed to create database directory: ") + ex.what());
        return false;
    }

    int rc = sqlite3_open(dbPath_.c_str(), &db_);
    if (rc != SQLITE_OK) {
        setError(db_ ? sqlite3_errmsg(db_) : "Failed to open SQLite database");
        if (db_) {
            sqlite3_close(db_);
            db_ = nullptr;
        }
        return false;
    }

    sqlite3_busy_timeout(db_, 5000);
    if (!executeSql("PRAGMA foreign_keys = ON;")) {
        sqlite3_close(db_);
        db_ = nullptr;
        return false;
    }
    executeSql("PRAGMA journal_mode = WAL;");

    if (!createTables()) {
        sqlite3_close(db_);
        db_ = nullptr;
        return false;
    }
    return true;
}

bool DatabaseManager::createTables() {
    const char* ddl = R"SQL(
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target_path TEXT NOT NULL,
            mode TEXT NOT NULL,
            scheduling_policy TEXT NOT NULL,
            status TEXT NOT NULL,
            thread_count INTEGER NOT NULL DEFAULT 1,
            worker_count INTEGER NOT NULL DEFAULT 1,
            total_files INTEGER NOT NULL DEFAULT 0,
            suspicious_files INTEGER NOT NULL DEFAULT 0,
            total_bytes INTEGER NOT NULL DEFAULT 0,
            duration_ms REAL NOT NULL DEFAULT 0.0,
            started_at TEXT NOT NULL,
            completed_at TEXT
        );

        CREATE TABLE IF NOT EXISTS scanned_files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL,
            file_path TEXT NOT NULL,
            file_name TEXT NOT NULL,
            extension TEXT,
            file_size INTEGER NOT NULL DEFAULT 0,
            sha256_hash TEXT,
            is_suspicious INTEGER NOT NULL DEFAULT 0,
            max_severity TEXT NOT NULL DEFAULT 'NONE',
            scan_duration_ms REAL NOT NULL DEFAULT 0.0,
            worker_id TEXT NOT NULL DEFAULT 'local',
            access_error INTEGER NOT NULL DEFAULT 0,
            error_message TEXT,
            scanned_at TEXT NOT NULL,
            UNIQUE(scan_id, file_path),
            FOREIGN KEY(scan_id) REFERENCES scans(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS threats (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL,
            file_id INTEGER NOT NULL,
            rule_name TEXT NOT NULL,
            category TEXT NOT NULL,
            description TEXT NOT NULL,
            severity TEXT NOT NULL,
            matched_token TEXT,
            detected_at TEXT NOT NULL,
            FOREIGN KEY(scan_id) REFERENCES scans(id) ON DELETE CASCADE,
            FOREIGN KEY(file_id) REFERENCES scanned_files(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS workers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            worker_id TEXT NOT NULL UNIQUE,
            host TEXT NOT NULL,
            port INTEGER NOT NULL DEFAULT 0,
            pid INTEGER NOT NULL DEFAULT 0,
            mode TEXT NOT NULL DEFAULT 'thread',
            state TEXT NOT NULL,
            tasks_assigned INTEGER NOT NULL DEFAULT 0,
            tasks_completed INTEGER NOT NULL DEFAULT 0,
            tasks_failed INTEGER NOT NULL DEFAULT 0,
            last_heartbeat TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS performance (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL UNIQUE,
            mode TEXT NOT NULL,
            total_files INTEGER NOT NULL DEFAULT 0,
            suspicious_files INTEGER NOT NULL DEFAULT 0,
            total_bytes INTEGER NOT NULL DEFAULT 0,
            duration_ms REAL NOT NULL DEFAULT 0.0,
            speedup REAL NOT NULL DEFAULT 1.0,
            efficiency REAL NOT NULL DEFAULT 1.0,
            throughput_files_sec REAL NOT NULL DEFAULT 0.0,
            throughput_mb_sec REAL NOT NULL DEFAULT 0.0,
            avg_cpu_percent REAL NOT NULL DEFAULT 0.0,
            peak_memory_mb REAL NOT NULL DEFAULT 0.0,
            worker_count INTEGER NOT NULL DEFAULT 1,
            worker_utilization_percent REAL NOT NULL DEFAULT 0.0,
            recorded_at TEXT NOT NULL,
            FOREIGN KEY(scan_id) REFERENCES scans(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS scan_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL UNIQUE,
            summary_text TEXT NOT NULL,
            clean_files INTEGER NOT NULL DEFAULT 0,
            suspicious_files INTEGER NOT NULL DEFAULT 0,
            error_files INTEGER NOT NULL DEFAULT 0,
            critical_count INTEGER NOT NULL DEFAULT 0,
            high_count INTEGER NOT NULL DEFAULT 0,
            medium_count INTEGER NOT NULL DEFAULT 0,
            low_count INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            FOREIGN KEY(scan_id) REFERENCES scans(id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_scanned_files_scan_id ON scanned_files(scan_id);
        CREATE INDEX IF NOT EXISTS idx_scanned_files_suspicious ON scanned_files(is_suspicious);
        CREATE INDEX IF NOT EXISTS idx_threats_scan_id ON threats(scan_id);
    )SQL";

    return executeSql(ddl);
}

int64_t DatabaseManager::createScan(const ScanRecord& record) {
    OrderedLockGuard guard(dbMutex_, LockLevel::DATABASE);
    if (!db_) {
        setError("Database not initialized");
        return -1;
    }

    try {
        SqliteStmt stmt(db_, R"SQL(
            INSERT INTO scans (
                target_path, mode, scheduling_policy, status,
                thread_count, worker_count, total_files, suspicious_files,
                total_bytes, duration_ms, started_at, completed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
        )SQL");

        std::string started = record.startedAt.empty() ? nowTimestamp() : record.startedAt;
        stmt.bindText(1, record.targetPath);
        stmt.bindText(2, toString(record.mode));
        stmt.bindText(3, toString(record.schedulingPolicy));
        stmt.bindText(4, toString(record.status));
        stmt.bindInt(5, static_cast<int>(record.threadCount));
        stmt.bindInt(6, static_cast<int>(record.workerCount));
        stmt.bindInt64(7, static_cast<int64_t>(record.totalFiles));
        stmt.bindInt64(8, static_cast<int64_t>(record.suspiciousFiles));
        stmt.bindInt64(9, static_cast<int64_t>(record.totalBytes));
        stmt.bindDouble(10, record.durationMs);
        stmt.bindText(11, started);
        stmt.bindText(12, record.completedAt);

        if (stmt.step() != SQLITE_DONE) {
            setError(sqlite3_errmsg(db_));
            return -1;
        }
        return static_cast<int64_t>(sqlite3_last_insert_rowid(db_));
    } catch (const std::exception& ex) {
        setError(ex.what());
        return -1;
    }
}

bool DatabaseManager::updateScanStatus(int64_t scanId,
                                       ScanStatus status,
                                       uint64_t totalFiles,
                                       uint64_t suspiciousFiles,
                                       uint64_t totalBytes,
                                       double durationMs,
                                       const std::string& completedAt) {
    OrderedLockGuard guard(dbMutex_, LockLevel::DATABASE);
    if (!db_) return false;

    try {
        SqliteStmt stmt(db_, R"SQL(
            UPDATE scans
            SET status = ?, total_files = ?, suspicious_files = ?,
                total_bytes = ?, duration_ms = ?, completed_at = ?
            WHERE id = ?;
        )SQL");

        stmt.bindText(1, toString(status));
        stmt.bindInt64(2, static_cast<int64_t>(totalFiles));
        stmt.bindInt64(3, static_cast<int64_t>(suspiciousFiles));
        stmt.bindInt64(4, static_cast<int64_t>(totalBytes));
        stmt.bindDouble(5, durationMs);
        stmt.bindText(6, completedAt.empty() ? nowTimestamp() : completedAt);
        stmt.bindInt64(7, scanId);

        if (stmt.step() != SQLITE_DONE) {
            setError(sqlite3_errmsg(db_));
            return false;
        }
        return sqlite3_changes(db_) > 0;
    } catch (const std::exception& ex) {
        setError(ex.what());
        return false;
    }
}

bool DatabaseManager::deleteScan(int64_t scanId) {
    OrderedLockGuard guard(dbMutex_, LockLevel::DATABASE);
    if (!db_) return false;

    try {
        SqliteStmt stmt(db_, "DELETE FROM scans WHERE id = ?;");
        stmt.bindInt64(1, scanId);
        if (stmt.step() != SQLITE_DONE) {
            setError(sqlite3_errmsg(db_));
            return false;
        }
        return sqlite3_changes(db_) > 0;
    } catch (const std::exception& ex) {
        setError(ex.what());
        return false;
    }
}

std::vector<ScanRecord> DatabaseManager::getAllScans() const {
    OrderedLockGuard guard(dbMutex_, LockLevel::DATABASE);
    std::vector<ScanRecord> out;
    if (!db_) return out;

    try {
        SqliteStmt stmt(db_, R"SQL(
            SELECT id, target_path, mode, scheduling_policy, status,
                   thread_count, worker_count, total_files, suspicious_files,
                   total_bytes, duration_ms, started_at, completed_at
            FROM scans
            ORDER BY id DESC;
        )SQL");

        while (stmt.step() == SQLITE_ROW) {
            ScanRecord r;
            r.scanId = sqlite3_column_int64(stmt.get(), 0);
            r.targetPath = SqliteStmt::colText(stmt.get(), 1);
            r.mode = scanModeFromString(SqliteStmt::colText(stmt.get(), 2));
            r.schedulingPolicy = policyFromString(SqliteStmt::colText(stmt.get(), 3));
            r.status = scanStatusFromString(SqliteStmt::colText(stmt.get(), 4));
            r.threadCount = static_cast<uint32_t>(sqlite3_column_int(stmt.get(), 5));
            r.workerCount = static_cast<uint32_t>(sqlite3_column_int(stmt.get(), 6));
            r.totalFiles = static_cast<uint64_t>(sqlite3_column_int64(stmt.get(), 7));
            r.suspiciousFiles = static_cast<uint64_t>(sqlite3_column_int64(stmt.get(), 8));
            r.totalBytes = static_cast<uint64_t>(sqlite3_column_int64(stmt.get(), 9));
            r.durationMs = sqlite3_column_double(stmt.get(), 10);
            r.startedAt = SqliteStmt::colText(stmt.get(), 11);
            r.completedAt = SqliteStmt::colText(stmt.get(), 12);
            out.push_back(std::move(r));
        }
    } catch (const std::exception& ex) {
        setError(ex.what());
    }
    return out;
}

bool DatabaseManager::getScanById(int64_t scanId, ScanRecord& outRecord) const {
    OrderedLockGuard guard(dbMutex_, LockLevel::DATABASE);
    if (!db_) return false;

    try {
        SqliteStmt stmt(db_, R"SQL(
            SELECT id, target_path, mode, scheduling_policy, status,
                   thread_count, worker_count, total_files, suspicious_files,
                   total_bytes, duration_ms, started_at, completed_at
            FROM scans WHERE id = ?;
        )SQL");
        stmt.bindInt64(1, scanId);

        if (stmt.step() == SQLITE_ROW) {
            outRecord.scanId = sqlite3_column_int64(stmt.get(), 0);
            outRecord.targetPath = SqliteStmt::colText(stmt.get(), 1);
            outRecord.mode = scanModeFromString(SqliteStmt::colText(stmt.get(), 2));
            outRecord.schedulingPolicy = policyFromString(SqliteStmt::colText(stmt.get(), 3));
            outRecord.status = scanStatusFromString(SqliteStmt::colText(stmt.get(), 4));
            outRecord.threadCount = static_cast<uint32_t>(sqlite3_column_int(stmt.get(), 5));
            outRecord.workerCount = static_cast<uint32_t>(sqlite3_column_int(stmt.get(), 6));
            outRecord.totalFiles = static_cast<uint64_t>(sqlite3_column_int64(stmt.get(), 7));
            outRecord.suspiciousFiles = static_cast<uint64_t>(sqlite3_column_int64(stmt.get(), 8));
            outRecord.totalBytes = static_cast<uint64_t>(sqlite3_column_int64(stmt.get(), 9));
            outRecord.durationMs = sqlite3_column_double(stmt.get(), 10);
            outRecord.startedAt = SqliteStmt::colText(stmt.get(), 11);
            outRecord.completedAt = SqliteStmt::colText(stmt.get(), 12);
            return true;
        }
    } catch (const std::exception& ex) {
        setError(ex.what());
    }
    return false;
}

bool DatabaseManager::saveScanResults(int64_t scanId,
                                      const std::vector<FileScanResult>& results,
                                      const std::string& summaryText) {
    OrderedLockGuard guard(dbMutex_, LockLevel::DATABASE);
    if (!db_) return false;

    try {
        SqliteTransaction tx(db_);

        SqliteStmt fileStmt(db_, R"SQL(
            INSERT INTO scanned_files (
                scan_id, file_path, file_name, extension, file_size,
                sha256_hash, is_suspicious, max_severity, scan_duration_ms,
                worker_id, access_error, error_message, scanned_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(scan_id, file_path) DO UPDATE SET
                file_size = excluded.file_size,
                sha256_hash = excluded.sha256_hash,
                is_suspicious = excluded.is_suspicious,
                max_severity = excluded.max_severity,
                scan_duration_ms = excluded.scan_duration_ms,
                worker_id = excluded.worker_id,
                access_error = excluded.access_error,
                error_message = excluded.error_message,
                scanned_at = excluded.scanned_at;
        )SQL");

        SqliteStmt lookupFileIdStmt(db_, R"SQL(
            SELECT id FROM scanned_files WHERE scan_id = ? AND file_path = ?;
        )SQL");

        SqliteStmt deleteOldThreatsStmt(db_, R"SQL(
            DELETE FROM threats WHERE scan_id = ? AND file_id = ?;
        )SQL");

        SqliteStmt threatStmt(db_, R"SQL(
            INSERT INTO threats (
                scan_id, file_id, rule_name, category, description,
                severity, matched_token, detected_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
        )SQL");

        uint64_t cleanCount = 0;
        uint64_t suspiciousCount = 0;
        uint64_t errorCount = 0;
        uint64_t critCount = 0;
        uint64_t highCount = 0;
        uint64_t medCount = 0;
        uint64_t lowCount = 0;

        for (const auto& r : results) {
            std::string scannedAt = r.scannedAt.empty() ? nowTimestamp() : r.scannedAt;

            fileStmt.reset();
            fileStmt.bindInt64(1, scanId);
            fileStmt.bindText(2, r.filePath);
            fileStmt.bindText(3, r.fileName);
            fileStmt.bindText(4, r.extension);
            fileStmt.bindInt64(5, static_cast<int64_t>(r.fileSizeBytes));
            fileStmt.bindText(6, r.sha256Hash);
            fileStmt.bindInt(7, r.isSuspicious ? 1 : 0);
            fileStmt.bindText(8, toString(r.maxSeverity));
            fileStmt.bindDouble(9, r.scanDurationMs);
            fileStmt.bindText(10, r.workerId);
            fileStmt.bindInt(11, r.accessError ? 1 : 0);
            fileStmt.bindText(12, r.errorMessage);
            fileStmt.bindText(13, scannedAt);

            if (fileStmt.step() != SQLITE_DONE) {
                throw std::runtime_error(sqlite3_errmsg(db_));
            }

            lookupFileIdStmt.reset();
            lookupFileIdStmt.bindInt64(1, scanId);
            lookupFileIdStmt.bindText(2, r.filePath);
            int64_t fileId = -1;
            if (lookupFileIdStmt.step() == SQLITE_ROW) {
                fileId = sqlite3_column_int64(lookupFileIdStmt.get(), 0);
            }

            if (fileId > 0) {
                deleteOldThreatsStmt.reset();
                deleteOldThreatsStmt.bindInt64(1, scanId);
                deleteOldThreatsStmt.bindInt64(2, fileId);
                deleteOldThreatsStmt.step();

                for (const auto& t : r.threats) {
                    threatStmt.reset();
                    threatStmt.bindInt64(1, scanId);
                    threatStmt.bindInt64(2, fileId);
                    threatStmt.bindText(3, t.ruleName);
                    threatStmt.bindText(4, t.category);
                    threatStmt.bindText(5, t.description);
                    threatStmt.bindText(6, toString(t.severity));
                    threatStmt.bindText(7, t.matchedToken);
                    threatStmt.bindText(8, scannedAt);
                    if (threatStmt.step() != SQLITE_DONE) {
                        throw std::runtime_error(sqlite3_errmsg(db_));
                    }

                    switch (t.severity) {
                        case ThreatSeverity::CRITICAL: ++critCount; break;
                        case ThreatSeverity::HIGH: ++highCount; break;
                        case ThreatSeverity::MEDIUM: ++medCount; break;
                        case ThreatSeverity::LOW: ++lowCount; break;
                        default: break;
                    }
                }
            }

            if (r.accessError) {
                ++errorCount;
            } else if (r.isSuspicious) {
                ++suspiciousCount;
            } else {
                ++cleanCount;
            }
        }

        SqliteStmt resultStmt(db_, R"SQL(
            INSERT INTO scan_results (
                scan_id, summary_text, clean_files, suspicious_files,
                error_files, critical_count, high_count, medium_count,
                low_count, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(scan_id) DO UPDATE SET
                summary_text = excluded.summary_text,
                clean_files = excluded.clean_files,
                suspicious_files = excluded.suspicious_files,
                error_files = excluded.error_files,
                critical_count = excluded.critical_count,
                high_count = excluded.high_count,
                medium_count = excluded.medium_count,
                low_count = excluded.low_count,
                created_at = excluded.created_at;
        )SQL");

        resultStmt.bindInt64(1, scanId);
        resultStmt.bindText(2, summaryText);
        resultStmt.bindInt64(3, static_cast<int64_t>(cleanCount));
        resultStmt.bindInt64(4, static_cast<int64_t>(suspiciousCount));
        resultStmt.bindInt64(5, static_cast<int64_t>(errorCount));
        resultStmt.bindInt64(6, static_cast<int64_t>(critCount));
        resultStmt.bindInt64(7, static_cast<int64_t>(highCount));
        resultStmt.bindInt64(8, static_cast<int64_t>(medCount));
        resultStmt.bindInt64(9, static_cast<int64_t>(lowCount));
        resultStmt.bindText(10, nowTimestamp());

        if (resultStmt.step() != SQLITE_DONE) {
            throw std::runtime_error(sqlite3_errmsg(db_));
        }

        tx.commit();
        return true;
    } catch (const std::exception& ex) {
        setError(ex.what());
        return false;
    }
}

std::vector<FileScanResult> DatabaseManager::getScannedFilesByScan(int64_t scanId) const {
    OrderedLockGuard guard(dbMutex_, LockLevel::DATABASE);
    std::vector<FileScanResult> out;
    if (!db_) return out;

    try {
        SqliteStmt stmt(db_, R"SQL(
            SELECT id, file_path, file_name, extension, file_size, sha256_hash,
                   is_suspicious, max_severity, scan_duration_ms, worker_id,
                   access_error, error_message, scanned_at
            FROM scanned_files
            WHERE scan_id = ?
            ORDER BY id ASC;
        )SQL");
        stmt.bindInt64(1, scanId);

        SqliteStmt threatStmt(db_, R"SQL(
            SELECT rule_name, category, description, severity, matched_token
            FROM threats
            WHERE file_id = ?;
        )SQL");

        while (stmt.step() == SQLITE_ROW) {
            int64_t fileId = sqlite3_column_int64(stmt.get(), 0);
            FileScanResult r;
            r.filePath = SqliteStmt::colText(stmt.get(), 1);
            r.fileName = SqliteStmt::colText(stmt.get(), 2);
            r.extension = SqliteStmt::colText(stmt.get(), 3);
            r.fileSizeBytes = static_cast<uint64_t>(sqlite3_column_int64(stmt.get(), 4));
            r.sha256Hash = SqliteStmt::colText(stmt.get(), 5);
            r.isSuspicious = sqlite3_column_int(stmt.get(), 6) != 0;
            r.maxSeverity = severityFromString(SqliteStmt::colText(stmt.get(), 7));
            r.scanDurationMs = sqlite3_column_double(stmt.get(), 8);
            r.workerId = SqliteStmt::colText(stmt.get(), 9);
            r.accessError = sqlite3_column_int(stmt.get(), 10) != 0;
            r.errorMessage = SqliteStmt::colText(stmt.get(), 11);
            r.scannedAt = SqliteStmt::colText(stmt.get(), 12);

            threatStmt.reset();
            threatStmt.bindInt64(1, fileId);
            while (threatStmt.step() == SQLITE_ROW) {
                ThreatFinding tf;
                tf.ruleName = SqliteStmt::colText(threatStmt.get(), 0);
                tf.category = SqliteStmt::colText(threatStmt.get(), 1);
                tf.description = SqliteStmt::colText(threatStmt.get(), 2);
                tf.severity = severityFromString(SqliteStmt::colText(threatStmt.get(), 3));
                tf.matchedToken = SqliteStmt::colText(threatStmt.get(), 4);
                r.threats.push_back(std::move(tf));
            }
            out.push_back(std::move(r));
        }
    } catch (const std::exception& ex) {
        setError(ex.what());
    }
    return out;
}

std::vector<FileScanResult> DatabaseManager::getSuspiciousFiles(int64_t scanId) const {
    OrderedLockGuard guard(dbMutex_, LockLevel::DATABASE);
    std::vector<FileScanResult> out;
    if (!db_) return out;

    try {
        std::string sql = R"SQL(
            SELECT id, file_path, file_name, extension, file_size, sha256_hash,
                   is_suspicious, max_severity, scan_duration_ms, worker_id,
                   access_error, error_message, scanned_at
            FROM scanned_files
            WHERE is_suspicious = 1
        )SQL";
        if (scanId > 0) {
            sql += " AND scan_id = ? ";
        }
        sql += " ORDER BY id DESC;";

        SqliteStmt stmt(db_, sql);
        if (scanId > 0) {
            stmt.bindInt64(1, scanId);
        }

        SqliteStmt threatStmt(db_, R"SQL(
            SELECT rule_name, category, description, severity, matched_token
            FROM threats
            WHERE file_id = ?;
        )SQL");

        while (stmt.step() == SQLITE_ROW) {
            int64_t fileId = sqlite3_column_int64(stmt.get(), 0);
            FileScanResult r;
            r.filePath = SqliteStmt::colText(stmt.get(), 1);
            r.fileName = SqliteStmt::colText(stmt.get(), 2);
            r.extension = SqliteStmt::colText(stmt.get(), 3);
            r.fileSizeBytes = static_cast<uint64_t>(sqlite3_column_int64(stmt.get(), 4));
            r.sha256Hash = SqliteStmt::colText(stmt.get(), 5);
            r.isSuspicious = sqlite3_column_int(stmt.get(), 6) != 0;
            r.maxSeverity = severityFromString(SqliteStmt::colText(stmt.get(), 7));
            r.scanDurationMs = sqlite3_column_double(stmt.get(), 8);
            r.workerId = SqliteStmt::colText(stmt.get(), 9);
            r.accessError = sqlite3_column_int(stmt.get(), 10) != 0;
            r.errorMessage = SqliteStmt::colText(stmt.get(), 11);
            r.scannedAt = SqliteStmt::colText(stmt.get(), 12);

            threatStmt.reset();
            threatStmt.bindInt64(1, fileId);
            while (threatStmt.step() == SQLITE_ROW) {
                ThreatFinding tf;
                tf.ruleName = SqliteStmt::colText(threatStmt.get(), 0);
                tf.category = SqliteStmt::colText(threatStmt.get(), 1);
                tf.description = SqliteStmt::colText(threatStmt.get(), 2);
                tf.severity = severityFromString(SqliteStmt::colText(threatStmt.get(), 3));
                tf.matchedToken = SqliteStmt::colText(threatStmt.get(), 4);
                r.threats.push_back(std::move(tf));
            }
            out.push_back(std::move(r));
        }
    } catch (const std::exception& ex) {
        setError(ex.what());
    }
    return out;
}

std::vector<ThreatFinding> DatabaseManager::getThreatsByScan(int64_t scanId) const {
    OrderedLockGuard guard(dbMutex_, LockLevel::DATABASE);
    std::vector<ThreatFinding> out;
    if (!db_) return out;

    try {
        SqliteStmt stmt(db_, R"SQL(
            SELECT rule_name, category, description, severity, matched_token
            FROM threats
            WHERE scan_id = ?
            ORDER BY id ASC;
        )SQL");
        stmt.bindInt64(1, scanId);

        while (stmt.step() == SQLITE_ROW) {
            ThreatFinding tf;
            tf.ruleName = SqliteStmt::colText(stmt.get(), 0);
            tf.category = SqliteStmt::colText(stmt.get(), 1);
            tf.description = SqliteStmt::colText(stmt.get(), 2);
            tf.severity = severityFromString(SqliteStmt::colText(stmt.get(), 3));
            tf.matchedToken = SqliteStmt::colText(stmt.get(), 4);
            out.push_back(std::move(tf));
        }
    } catch (const std::exception& ex) {
        setError(ex.what());
    }
    return out;
}

bool DatabaseManager::getScanResultSummary(int64_t scanId, std::string& outSummary) const {
    OrderedLockGuard guard(dbMutex_, LockLevel::DATABASE);
    if (!db_) return false;

    try {
        SqliteStmt stmt(db_, "SELECT summary_text FROM scan_results WHERE scan_id = ?;");
        stmt.bindInt64(1, scanId);
        if (stmt.step() == SQLITE_ROW) {
            outSummary = SqliteStmt::colText(stmt.get(), 0);
            return true;
        }
    } catch (const std::exception& ex) {
        setError(ex.what());
    }
    return false;
}

bool DatabaseManager::upsertWorker(const WorkerInfo& worker) {
    OrderedLockGuard guard(dbMutex_, LockLevel::DATABASE);
    if (!db_) return false;

    try {
        SqliteStmt stmt(db_, R"SQL(
            INSERT INTO workers (
                worker_id, host, port, pid, mode, state,
                tasks_assigned, tasks_completed, tasks_failed, last_heartbeat
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(worker_id) DO UPDATE SET
                host = excluded.host,
                port = excluded.port,
                pid = excluded.pid,
                mode = excluded.mode,
                state = excluded.state,
                tasks_assigned = excluded.tasks_assigned,
                tasks_completed = excluded.tasks_completed,
                tasks_failed = excluded.tasks_failed,
                last_heartbeat = excluded.last_heartbeat;
        )SQL");

        stmt.bindText(1, worker.workerId);
        stmt.bindText(2, worker.host);
        stmt.bindInt(3, worker.port);
        stmt.bindInt64(4, static_cast<int64_t>(worker.pid));
        stmt.bindText(5, worker.mode);
        stmt.bindText(6, toString(worker.state));
        stmt.bindInt64(7, static_cast<int64_t>(worker.tasksAssigned));
        stmt.bindInt64(8, static_cast<int64_t>(worker.tasksCompleted));
        stmt.bindInt64(9, static_cast<int64_t>(worker.tasksFailed));
        stmt.bindText(10, worker.lastHeartbeat.empty() ? nowTimestamp() : worker.lastHeartbeat);

        if (stmt.step() != SQLITE_DONE) {
            setError(sqlite3_errmsg(db_));
            return false;
        }
        return true;
    } catch (const std::exception& ex) {
        setError(ex.what());
        return false;
    }
}

std::vector<WorkerInfo> DatabaseManager::getWorkers() const {
    OrderedLockGuard guard(dbMutex_, LockLevel::DATABASE);
    std::vector<WorkerInfo> out;
    if (!db_) return out;

    try {
        SqliteStmt stmt(db_, R"SQL(
            SELECT worker_id, host, port, pid, mode, state,
                   tasks_assigned, tasks_completed, tasks_failed, last_heartbeat
            FROM workers
            ORDER BY id DESC;
        )SQL");

        while (stmt.step() == SQLITE_ROW) {
            WorkerInfo w;
            w.workerId = SqliteStmt::colText(stmt.get(), 0);
            w.host = SqliteStmt::colText(stmt.get(), 1);
            w.port = sqlite3_column_int(stmt.get(), 2);
            w.pid = static_cast<uint64_t>(sqlite3_column_int64(stmt.get(), 3));
            w.mode = SqliteStmt::colText(stmt.get(), 4);
            w.state = workerStateFromString(SqliteStmt::colText(stmt.get(), 5));
            w.tasksAssigned = static_cast<uint64_t>(sqlite3_column_int64(stmt.get(), 6));
            w.tasksCompleted = static_cast<uint64_t>(sqlite3_column_int64(stmt.get(), 7));
            w.tasksFailed = static_cast<uint64_t>(sqlite3_column_int64(stmt.get(), 8));
            w.lastHeartbeat = SqliteStmt::colText(stmt.get(), 9);
            out.push_back(std::move(w));
        }
    } catch (const std::exception& ex) {
        setError(ex.what());
    }
    return out;
}

bool DatabaseManager::deleteWorker(const std::string& workerId) {
    OrderedLockGuard guard(dbMutex_, LockLevel::DATABASE);
    if (!db_) return false;

    try {
        SqliteStmt stmt(db_, "DELETE FROM workers WHERE worker_id = ?;");
        stmt.bindText(1, workerId);
        if (stmt.step() != SQLITE_DONE) {
            setError(sqlite3_errmsg(db_));
            return false;
        }
        return sqlite3_changes(db_) > 0;
    } catch (const std::exception& ex) {
        setError(ex.what());
        return false;
    }
}

bool DatabaseManager::savePerformance(const PerformanceMetrics& metrics) {
    OrderedLockGuard guard(dbMutex_, LockLevel::DATABASE);
    if (!db_) return false;

    try {
        SqliteStmt stmt(db_, R"SQL(
            INSERT INTO performance (
                scan_id, mode, total_files, suspicious_files, total_bytes,
                duration_ms, speedup, efficiency, throughput_files_sec,
                throughput_mb_sec, avg_cpu_percent, peak_memory_mb,
                worker_count, worker_utilization_percent, recorded_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(scan_id) DO UPDATE SET
                mode = excluded.mode,
                total_files = excluded.total_files,
                suspicious_files = excluded.suspicious_files,
                total_bytes = excluded.total_bytes,
                duration_ms = excluded.duration_ms,
                speedup = excluded.speedup,
                efficiency = excluded.efficiency,
                throughput_files_sec = excluded.throughput_files_sec,
                throughput_mb_sec = excluded.throughput_mb_sec,
                avg_cpu_percent = excluded.avg_cpu_percent,
                peak_memory_mb = excluded.peak_memory_mb,
                worker_count = excluded.worker_count,
                worker_utilization_percent = excluded.worker_utilization_percent,
                recorded_at = excluded.recorded_at;
        )SQL");

        stmt.bindInt64(1, metrics.scanId);
        stmt.bindText(2, toString(metrics.mode));
        stmt.bindInt64(3, static_cast<int64_t>(metrics.totalFiles));
        stmt.bindInt64(4, static_cast<int64_t>(metrics.suspiciousFiles));
        stmt.bindInt64(5, static_cast<int64_t>(metrics.totalBytes));
        stmt.bindDouble(6, metrics.durationMs);
        stmt.bindDouble(7, metrics.speedup);
        stmt.bindDouble(8, metrics.efficiency);
        stmt.bindDouble(9, metrics.throughputFilesPerSec);
        stmt.bindDouble(10, metrics.throughputMBPerSec);
        stmt.bindDouble(11, metrics.avgCpuPercent);
        stmt.bindDouble(12, metrics.peakMemoryMB);
        stmt.bindInt(13, static_cast<int>(metrics.workerCount));
        stmt.bindDouble(14, metrics.workerUtilizationPercent);
        stmt.bindText(15, metrics.recordedAt.empty() ? nowTimestamp() : metrics.recordedAt);

        if (stmt.step() != SQLITE_DONE) {
            setError(sqlite3_errmsg(db_));
            return false;
        }
        return true;
    } catch (const std::exception& ex) {
        setError(ex.what());
        return false;
    }
}

std::vector<PerformanceMetrics> DatabaseManager::getPerformanceHistory() const {
    OrderedLockGuard guard(dbMutex_, LockLevel::DATABASE);
    std::vector<PerformanceMetrics> out;
    if (!db_) return out;

    try {
        SqliteStmt stmt(db_, R"SQL(
            SELECT scan_id, mode, total_files, suspicious_files, total_bytes,
                   duration_ms, speedup, efficiency, throughput_files_sec,
                   throughput_mb_sec, avg_cpu_percent, peak_memory_mb,
                   worker_count, worker_utilization_percent, recorded_at
            FROM performance
            ORDER BY scan_id DESC;
        )SQL");

        while (stmt.step() == SQLITE_ROW) {
            PerformanceMetrics m;
            m.scanId = sqlite3_column_int64(stmt.get(), 0);
            m.mode = scanModeFromString(SqliteStmt::colText(stmt.get(), 1));
            m.totalFiles = static_cast<uint64_t>(sqlite3_column_int64(stmt.get(), 2));
            m.suspiciousFiles = static_cast<uint64_t>(sqlite3_column_int64(stmt.get(), 3));
            m.totalBytes = static_cast<uint64_t>(sqlite3_column_int64(stmt.get(), 4));
            m.durationMs = sqlite3_column_double(stmt.get(), 5);
            m.speedup = sqlite3_column_double(stmt.get(), 6);
            m.efficiency = sqlite3_column_double(stmt.get(), 7);
            m.throughputFilesPerSec = sqlite3_column_double(stmt.get(), 8);
            m.throughputMBPerSec = sqlite3_column_double(stmt.get(), 9);
            m.avgCpuPercent = sqlite3_column_double(stmt.get(), 10);
            m.peakMemoryMB = sqlite3_column_double(stmt.get(), 11);
            m.workerCount = static_cast<uint32_t>(sqlite3_column_int(stmt.get(), 12));
            m.workerUtilizationPercent = sqlite3_column_double(stmt.get(), 13);
            m.recordedAt = SqliteStmt::colText(stmt.get(), 14);
            out.push_back(std::move(m));
        }
    } catch (const std::exception& ex) {
        setError(ex.what());
    }
    return out;
}

bool DatabaseManager::getLatestSequentialDuration(const std::string& targetPath,
                                                  double& outDurationMs) const {
    OrderedLockGuard guard(dbMutex_, LockLevel::DATABASE);
    if (!db_) return false;

    try {
        SqliteStmt stmt(db_, R"SQL(
            SELECT duration_ms
            FROM scans
            WHERE mode = 'SEQUENTIAL' AND status = 'COMPLETED' AND target_path = ?
            ORDER BY id DESC
            LIMIT 1;
        )SQL");
        stmt.bindText(1, targetPath);
        if (stmt.step() == SQLITE_ROW) {
            outDurationMs = sqlite3_column_double(stmt.get(), 0);
            return outDurationMs > 0.0;
        }
    } catch (const std::exception& ex) {
        setError(ex.what());
    }
    return false;
}

} // namespace parascan
