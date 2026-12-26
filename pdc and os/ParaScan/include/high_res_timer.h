#pragma once

#include <cstdint>
#include <string>

namespace parascan {

// High-resolution monotonic timer backed by Windows QueryPerformanceCounter
// for sub-millisecond timing accuracy on both MSVC and MinGW toolchains.
class HighResTimer {
public:
    HighResTimer();
    void reset();
    double elapsedMs() const;

private:
    int64_t startTicks_ = 0;
    int64_t frequency_ = 1;
};

// Returns current local wall-clock timestamp formatted as "YYYY-MM-DD HH:MM:SS".
std::string currentTimestamp();

} // namespace parascan
