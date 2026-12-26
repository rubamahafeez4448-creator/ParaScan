#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

namespace parascan {

// Standard FIPS 180-4 SHA-256 implementation using streaming buffers.
class Sha256 {
public:
    Sha256();

    void update(const uint8_t* data, size_t length);
    void update(const std::string& data);
    std::string digestHex();

    static std::string hashString(const std::string& input);
    static std::string hashFile(const std::string& filePath, uint64_t maxBytes = 0);

private:
    void transform(const uint8_t block[64]);
    void pad();

    uint32_t state_[8];
    uint64_t bitCount_;
    std::array<uint8_t, 64> buffer_;
    size_t bufferLen_;
};

} // namespace parascan
