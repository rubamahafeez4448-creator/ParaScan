#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include "high_res_timer.h"

#include <chrono>
#include <ctime>
#include <iomanip>
#include <sstream>

namespace parascan {

HighResTimer::HighResTimer() {
    LARGE_INTEGER freq{};
    QueryPerformanceFrequency(&freq);
    frequency_ = freq.QuadPart > 0 ? freq.QuadPart : 1;
    reset();
}

void HighResTimer::reset() {
    LARGE_INTEGER now{};
    QueryPerformanceCounter(&now);
    startTicks_ = now.QuadPart;
}

double HighResTimer::elapsedMs() const {
    LARGE_INTEGER now{};
    QueryPerformanceCounter(&now);
    return (static_cast<double>(now.QuadPart - startTicks_) * 1000.0) /
           static_cast<double>(frequency_);
}

std::string currentTimestamp() {
    auto now = std::chrono::system_clock::now();
    std::time_t t = std::chrono::system_clock::to_time_t(now);
    std::tm tmBuf{};
#ifdef _WIN32
    localtime_s(&tmBuf, &t);
#else
    localtime_r(&t, &tmBuf);
#endif
    std::ostringstream oss;
    oss << std::put_time(&tmBuf, "%Y-%m-%d %H:%M:%S");
    return oss.str();
}

} // namespace parascan
