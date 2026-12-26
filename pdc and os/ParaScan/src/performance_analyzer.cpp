#include "performance_analyzer.h"
#include "high_res_timer.h"

#include <algorithm>
#include <chrono>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <sstream>

namespace parascan {

namespace {

std::string timestampNow() {
    return currentTimestamp();
}

} // namespace

PerformanceMetrics PerformanceAnalyzer::computeMetrics(
    const ScanRecord& record,
    const ResourceSummary& resources,
    const std::vector<WorkerInfo>& workers,
    double sequentialBaselineMs) {

    PerformanceMetrics m;
    m.scanId = record.scanId;
    m.mode = record.mode;
    m.totalFiles = record.totalFiles;
    m.suspiciousFiles = record.suspiciousFiles;
    m.totalBytes = record.totalBytes;
    m.durationMs = std::max(0.001, record.durationMs);
    m.workerCount = std::max<uint32_t>(1, record.workerCount);
    m.avgCpuPercent = resources.avgCpuPercent;
    m.peakMemoryMB = resources.peakProcessMemoryMB;
    m.recordedAt = timestampNow();

    double seconds = m.durationMs / 1000.0;
    m.throughputFilesPerSec = static_cast<double>(m.totalFiles) / seconds;
    double mb = static_cast<double>(m.totalBytes) / (1024.0 * 1024.0);
    m.throughputMBPerSec = mb / seconds;

    if (record.mode == ScanMode::SEQUENTIAL) {
        m.speedup = 1.0;
        m.efficiency = 1.0;
        m.workerUtilizationPercent = 100.0;
    } else {
        if (sequentialBaselineMs > 0.0) {
            m.speedup = sequentialBaselineMs / m.durationMs;
            m.efficiency = m.speedup / static_cast<double>(m.workerCount);
        } else {
            m.speedup = 1.0;
            m.efficiency = 1.0 / static_cast<double>(m.workerCount);
        }

        if (!workers.empty()) {
            double totalActiveMs = 0.0;
            for (const auto& w : workers) {
                totalActiveMs += w.totalProcessingMs;
            }
            double totalCapacityMs = m.durationMs * static_cast<double>(m.workerCount);
            if (totalCapacityMs > 0.0) {
                m.workerUtilizationPercent =
                    std::clamp((totalActiveMs / totalCapacityMs) * 100.0, 0.0, 100.0);
            }
        } else {
            m.workerUtilizationPercent = std::clamp(m.efficiency * 100.0, 0.0, 100.0);
        }
    }

    return m;
}

std::string PerformanceAnalyzer::formatMetricsReport(const PerformanceMetrics& m) {
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(2);
    oss << "  Scan ID             : " << m.scanId << "\n"
        << "  Mode                : " << toString(m.mode) << "\n"
        << "  Workers / Threads   : " << m.workerCount << "\n"
        << "  Files Scanned       : " << m.totalFiles << " (Suspicious: " << m.suspiciousFiles << ")\n"
        << "  Total Data          : " << (static_cast<double>(m.totalBytes) / (1024.0 * 1024.0)) << " MB\n"
        << "  Duration            : " << m.durationMs << " ms\n"
        << "  Throughput          : " << m.throughputFilesPerSec << " files/s, "
        << m.throughputMBPerSec << " MB/s\n"
        << "  Speedup (S)         : " << m.speedup << "x\n"
        << "  Efficiency (E)      : " << (m.efficiency * 100.0) << " %\n"
        << "  Worker Utilization  : " << m.workerUtilizationPercent << " %\n"
        << "  Avg System CPU      : " << m.avgCpuPercent << " %\n"
        << "  Peak Process Memory : " << m.peakMemoryMB << " MB\n";
    return oss.str();
}

std::string PerformanceAnalyzer::formatComparisonReport(const ScanSummary& seqSummary,
                                                        const ScanSummary& parSummary) {
    double seqMs = std::max(0.001, seqSummary.record.durationMs);
    double parMs = std::max(0.001, parSummary.record.durationMs);
    double speedup = seqMs / parMs;
    uint32_t p = std::max<uint32_t>(1, parSummary.record.workerCount);
    double efficiency = speedup / static_cast<double>(p);
    double timeSavedPct = ((seqMs - parMs) / seqMs) * 100.0;

    std::ostringstream oss;
    oss << std::fixed << std::setprecision(2);
    oss << "\n=== SEQUENTIAL VS PARALLEL PERFORMANCE COMPARISON ===\n"
        << "  Target Path            : " << parSummary.record.targetPath << "\n"
        << "  Files Scanned          : " << parSummary.record.totalFiles << "\n"
        << "  Sequential Time (T_1)  : " << seqMs << " ms\n"
        << "  Parallel Time (T_p)    : " << parMs << " ms (Workers: " << p << ")\n"
        << "  Speedup (T_1 / T_p)    : " << speedup << "x\n"
        << "  Parallel Efficiency    : " << (efficiency * 100.0) << " %\n"
        << "  Time Reduction         : " << timeSavedPct << " %\n"
        << "  Sequential Throughput  : " << seqSummary.performance.throughputFilesPerSec << " files/s\n"
        << "  Parallel Throughput    : " << parSummary.performance.throughputFilesPerSec << " files/s\n"
        << "  Worker Utilization     : " << parSummary.performance.workerUtilizationPercent << " %\n"
        << "  Seq Avg CPU / Peak Mem : " << seqSummary.performance.avgCpuPercent << " % / "
        << seqSummary.performance.peakMemoryMB << " MB\n"
        << "  Par Avg CPU / Peak Mem : " << parSummary.performance.avgCpuPercent << " % / "
        << parSummary.performance.peakMemoryMB << " MB\n";
    return oss.str();
}

std::string PerformanceAnalyzer::formatHistoryComparison(
    const std::vector<PerformanceMetrics>& history) {
    if (history.empty()) {
        return "  No performance records found in SQLite database.\n";
    }

    std::ostringstream oss;
    oss << std::fixed << std::setprecision(2);
    oss << "  ID  | Mode        | Workers | Files | Duration(ms) | Speedup | Eff(%) | Util(%) | CPU(%)\n"
        << "  ----+-------------+---------+-------+--------------+---------+--------+---------+-------\n";
    for (const auto& m : history) {
        oss << "  " << std::setw(3) << m.scanId << " | "
            << std::setw(11) << std::left << toString(m.mode) << std::right << " | "
            << std::setw(7) << m.workerCount << " | "
            << std::setw(5) << m.totalFiles << " | "
            << std::setw(12) << m.durationMs << " | "
            << std::setw(6) << m.speedup << "x | "
            << std::setw(6) << (m.efficiency * 100.0) << " | "
            << std::setw(7) << m.workerUtilizationPercent << " | "
            << std::setw(6) << m.avgCpuPercent << "\n";
    }
    return oss.str();
}

bool PerformanceAnalyzer::exportBenchmarkCsv(const std::string& csvPath,
                                             const std::vector<PerformanceMetrics>& metrics) {
    try {
        std::filesystem::path p(csvPath);
        if (p.has_parent_path()) {
            std::error_code ec;
            std::filesystem::create_directories(p.parent_path(), ec);
        }
    } catch (...) {
        return false;
    }

    std::ofstream out(csvPath, std::ios::trunc);
    if (!out.is_open()) {
        return false;
    }

    out << "scan_id,mode,threads,files,suspicious_files,total_bytes,duration_ms,"
           "files_per_sec,mb_per_sec,speedup,efficiency_percent,worker_utilization_percent,"
           "avg_cpu_percent,peak_memory_mb,recorded_at\n";
    out << std::fixed << std::setprecision(2);
    for (const auto& m : metrics) {
        out << m.scanId << ","
            << toString(m.mode) << ","
            << m.workerCount << ","
            << m.totalFiles << ","
            << m.suspiciousFiles << ","
            << m.totalBytes << ","
            << m.durationMs << ","
            << m.throughputFilesPerSec << ","
            << m.throughputMBPerSec << ","
            << m.speedup << ","
            << (m.efficiency * 100.0) << ","
            << m.workerUtilizationPercent << ","
            << m.avgCpuPercent << ","
            << m.peakMemoryMB << ","
            << m.recordedAt << "\n";
    }
    return out.good();
}

} // namespace parascan
