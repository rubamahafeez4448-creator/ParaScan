#pragma once

#include "models.h"
#include <string>
#include <vector>

namespace parascan {

// Computes speedup, parallel efficiency, throughput, and worker utilization,
// and formats readable sequential vs parallel/distributed comparison reports.
class PerformanceAnalyzer {
public:
    static PerformanceMetrics computeMetrics(const ScanRecord& record,
                                             const ResourceSummary& resources,
                                             const std::vector<WorkerInfo>& workers,
                                             double sequentialBaselineMs = 0.0);

    static std::string formatMetricsReport(const PerformanceMetrics& metrics);
    static std::string formatComparisonReport(const ScanSummary& seqSummary,
                                              const ScanSummary& parSummary);
    static std::string formatHistoryComparison(const std::vector<PerformanceMetrics>& history);
    static bool exportBenchmarkCsv(const std::string& csvPath,
                                   const std::vector<PerformanceMetrics>& metrics);
};

} // namespace parascan
