#pragma once

#include <cstddef>
#include <cstdint>

namespace fuckkeylogger {

// We only need SHA-256, so keeping this small avoids another library dependency.
class SHA256 {
 public:
  SHA256() noexcept;

  void update(const void* data, std::size_t size) noexcept;
  void finish(uint8_t digest[32]) noexcept;

 private:
  void transform(const uint8_t block[64]) noexcept;

  uint32_t state_[8] {};
  uint64_t total_bytes_ { 0 };
  uint8_t buffer_[64] {};
  std::size_t buffered_ { 0 };
};

} // namespace fuckkeylogger
