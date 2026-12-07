#include "SHA256.h"

#include <cstring>

namespace fuckkeylogger {
namespace {

constexpr uint32_t kRoundConstants[64] {
  0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
  0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
  0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
  0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
  0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
  0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
  0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
  0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
  0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
  0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
  0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
  0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
  0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
  0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
  0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
  0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

constexpr uint32_t rotate_right(uint32_t value, unsigned bits) noexcept
{
  return (value >> bits) | (value << (32u - bits));
}

constexpr uint32_t load_be32(const uint8_t* bytes) noexcept
{
  return (static_cast<uint32_t>(bytes[0]) << 24)
      | (static_cast<uint32_t>(bytes[1]) << 16)
      | (static_cast<uint32_t>(bytes[2]) << 8)
      | static_cast<uint32_t>(bytes[3]);
}

void store_be32(uint8_t* bytes, uint32_t value) noexcept
{
  bytes[0] = static_cast<uint8_t>(value >> 24);
  bytes[1] = static_cast<uint8_t>(value >> 16);
  bytes[2] = static_cast<uint8_t>(value >> 8);
  bytes[3] = static_cast<uint8_t>(value);
}

} // namespace

SHA256::SHA256() noexcept
{
  state_[0] = 0x6a09e667u;
  state_[1] = 0xbb67ae85u;
  state_[2] = 0x3c6ef372u;
  state_[3] = 0xa54ff53au;
  state_[4] = 0x510e527fu;
  state_[5] = 0x9b05688cu;
  state_[6] = 0x1f83d9abu;
  state_[7] = 0x5be0cd19u;
}

void SHA256::transform(const uint8_t block[64]) noexcept
{
  uint32_t words[64];
  for (std::size_t i = 0; i < 16; ++i) words[i] = load_be32(block + i * 4);
  for (std::size_t i = 16; i < 64; ++i) {
    const uint32_t s0 = rotate_right(words[i - 15], 7)
        ^ rotate_right(words[i - 15], 18) ^ (words[i - 15] >> 3);
    const uint32_t s1 = rotate_right(words[i - 2], 17)
        ^ rotate_right(words[i - 2], 19) ^ (words[i - 2] >> 10);
    words[i] = words[i - 16] + s0 + words[i - 7] + s1;
  }

  uint32_t a = state_[0];
  uint32_t b = state_[1];
  uint32_t c = state_[2];
  uint32_t d = state_[3];
  uint32_t e = state_[4];
  uint32_t f = state_[5];
  uint32_t g = state_[6];
  uint32_t h = state_[7];

  for (std::size_t i = 0; i < 64; ++i) {
    const uint32_t sum1 = rotate_right(e, 6) ^ rotate_right(e, 11) ^ rotate_right(e, 25);
    const uint32_t choose = (e & f) ^ (~e & g);
    const uint32_t temp1 = h + sum1 + choose + kRoundConstants[i] + words[i];
    const uint32_t sum0 = rotate_right(a, 2) ^ rotate_right(a, 13) ^ rotate_right(a, 22);
    const uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
    const uint32_t temp2 = sum0 + majority;

    h = g;
    g = f;
    f = e;
    e = d + temp1;
    d = c;
    c = b;
    b = a;
    a = temp1 + temp2;
  }

  state_[0] += a;
  state_[1] += b;
  state_[2] += c;
  state_[3] += d;
  state_[4] += e;
  state_[5] += f;
  state_[6] += g;
  state_[7] += h;
}

void SHA256::update(const void* data, std::size_t size) noexcept
{
  if (data == nullptr || size == 0) return;
  const auto* bytes = static_cast<const uint8_t*>(data);
  total_bytes_ += size;

  if (buffered_ != 0) {
    const std::size_t needed = 64 - buffered_;
    const std::size_t copied = size < needed ? size : needed;
    std::memcpy(buffer_ + buffered_, bytes, copied);
    buffered_ += copied;
    bytes += copied;
    size -= copied;
    if (buffered_ == 64) {
      transform(buffer_);
      buffered_ = 0;
    }
  }

  while (size >= 64) {
    transform(bytes);
    bytes += 64;
    size -= 64;
  }

  if (size != 0) {
    std::memcpy(buffer_, bytes, size);
    buffered_ = size;
  }
}

void SHA256::finish(uint8_t digest[32]) noexcept
{
  if (digest == nullptr) return;
  const uint64_t bit_length = total_bytes_ * 8u;
  buffer_[buffered_++] = 0x80u;

  if (buffered_ > 56) {
    std::memset(buffer_ + buffered_, 0, 64 - buffered_);
    transform(buffer_);
    buffered_ = 0;
  }
  std::memset(buffer_ + buffered_, 0, 56 - buffered_);
  for (std::size_t i = 0; i < 8; ++i) {
    buffer_[63 - i] = static_cast<uint8_t>(bit_length >> (i * 8));
  }
  transform(buffer_);

  for (std::size_t i = 0; i < 8; ++i) store_be32(digest + i * 4, state_[i]);
}

} // namespace fuckkeylogger
