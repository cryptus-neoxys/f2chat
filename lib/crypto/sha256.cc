// lib/crypto/sha256.cc
#include "lib/crypto/sha256.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <fstream>
#include <random>
#include <string>
#include <vector>

namespace f2chat {
namespace {

constexpr std::array<uint32_t, 64> kSha256K = {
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
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

inline uint32_t Rotr32(uint32_t x, uint32_t n) {
  return (x >> n) | (x << (32 - n));
}

}  // namespace

std::array<uint8_t, 32> Sha256(const uint8_t* data, size_t len) {
  std::array<uint32_t, 8> state = {
      0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
      0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
  };

  const size_t effective_len = (data != nullptr) ? len : 0;
  const uint64_t bit_len = static_cast<uint64_t>(effective_len) * 8ULL;

  std::vector<uint8_t> padded;
  padded.reserve(effective_len + 64);
  if (data != nullptr && effective_len > 0) {
    padded.insert(padded.end(), data, data + effective_len);
  }
  padded.push_back(0x80u);
  while ((padded.size() % 64) != 56) {
    padded.push_back(0x00u);
  }
  for (int shift = 56; shift >= 0; shift -= 8) {
    padded.push_back(static_cast<uint8_t>((bit_len >> shift) & 0xffu));
  }

  for (size_t offset = 0; offset < padded.size(); offset += 64) {
    std::array<uint32_t, 64> w{};
    for (size_t i = 0; i < 16; ++i) {
      const size_t idx = offset + i * 4;
      w[i] = (static_cast<uint32_t>(padded[idx]) << 24) |
             (static_cast<uint32_t>(padded[idx + 1]) << 16) |
             (static_cast<uint32_t>(padded[idx + 2]) << 8) |
             static_cast<uint32_t>(padded[idx + 3]);
    }
    for (size_t i = 16; i < 64; ++i) {
      const uint32_t s0 =
          Rotr32(w[i - 15], 7) ^ Rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
      const uint32_t s1 =
          Rotr32(w[i - 2], 17) ^ Rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = state[0];
    uint32_t b = state[1];
    uint32_t c = state[2];
    uint32_t d = state[3];
    uint32_t e = state[4];
    uint32_t f = state[5];
    uint32_t g = state[6];
    uint32_t h = state[7];

    for (size_t i = 0; i < 64; ++i) {
      const uint32_t s1 = Rotr32(e, 6) ^ Rotr32(e, 11) ^ Rotr32(e, 25);
      const uint32_t ch = (e & f) ^ ((~e) & g);
      const uint32_t temp1 = h + s1 + ch + kSha256K[i] + w[i];
      const uint32_t s0 = Rotr32(a, 2) ^ Rotr32(a, 13) ^ Rotr32(a, 22);
      const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
      const uint32_t temp2 = s0 + maj;

      h = g;
      g = f;
      f = e;
      e = d + temp1;
      d = c;
      c = b;
      b = a;
      a = temp1 + temp2;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
  }

  std::array<uint8_t, 32> digest{};
  for (size_t i = 0; i < 8; ++i) {
    digest[i * 4] = static_cast<uint8_t>((state[i] >> 24) & 0xffu);
    digest[i * 4 + 1] = static_cast<uint8_t>((state[i] >> 16) & 0xffu);
    digest[i * 4 + 2] = static_cast<uint8_t>((state[i] >> 8) & 0xffu);
    digest[i * 4 + 3] = static_cast<uint8_t>(state[i] & 0xffu);
  }
  return digest;
}

std::array<uint8_t, 32> Sha256(const std::string& data) {
  return Sha256(reinterpret_cast<const uint8_t*>(data.data()), data.size());
}

std::array<uint8_t, 32> HmacSha256(const std::string& key,
                                   const std::string& message) {
  constexpr size_t kBlockSize = 64;
  std::array<uint8_t, kBlockSize> key_block{};
  if (key.size() > kBlockSize) {
    const auto hashed_key = Sha256(key);
    std::copy(hashed_key.begin(), hashed_key.end(), key_block.begin());
  } else {
    for (size_t i = 0; i < key.size(); ++i) {
      key_block[i] = static_cast<uint8_t>(key[i]);
    }
  }

  std::vector<uint8_t> inner_input;
  inner_input.reserve(kBlockSize + message.size());
  for (size_t i = 0; i < kBlockSize; ++i) {
    inner_input.push_back(static_cast<uint8_t>(key_block[i] ^ 0x36u));
  }
  inner_input.insert(inner_input.end(),
                     reinterpret_cast<const uint8_t*>(message.data()),
                     reinterpret_cast<const uint8_t*>(message.data()) +
                         message.size());
  const auto inner_hash = Sha256(inner_input.data(), inner_input.size());

  std::vector<uint8_t> outer_input;
  outer_input.reserve(kBlockSize + inner_hash.size());
  for (size_t i = 0; i < kBlockSize; ++i) {
    outer_input.push_back(static_cast<uint8_t>(key_block[i] ^ 0x5cu));
  }
  outer_input.insert(outer_input.end(), inner_hash.begin(), inner_hash.end());
  return Sha256(outer_input.data(), outer_input.size());
}

uint64_t ReadBigEndian64(const uint8_t* bytes) {
  uint64_t value = 0;
  for (int i = 0; i < 8; ++i) {
    value = (value << 8) | static_cast<uint64_t>(bytes[i]);
  }
  return value;
}

void SecureZero(void* ptr, size_t len) {
  if (ptr == nullptr || len == 0) return;
  volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
  for (size_t i = 0; i < len; ++i) {
    p[i] = 0;
  }
}

bool ConstantTimeEqual(const uint8_t* a, const uint8_t* b, size_t len) {
  if (len == 0) return true;
  if (a == nullptr || b == nullptr) return false;
  uint8_t diff = 0;
  for (size_t i = 0; i < len; ++i) {
    diff |= static_cast<uint8_t>(a[i] ^ b[i]);
  }
  return diff == 0;
}

void FillRandomBytes(uint8_t* out, size_t len) {
  if (out == nullptr || len == 0) return;
  std::ifstream urandom("/dev/urandom", std::ios::in | std::ios::binary);
  if (urandom.is_open()) {
    urandom.read(reinterpret_cast<char*>(out),
                 static_cast<std::streamsize>(len));
    if (urandom.gcount() == static_cast<std::streamsize>(len)) {
      std::random_device rd;
      for (size_t i = 0; i < len; i += 4) {
        const uint32_t mix = rd();
        for (size_t b = 0; b < 4 && (i + b) < len; ++b) {
          out[i + b] ^= static_cast<uint8_t>((mix >> (8 * b)) & 0xFFu);
        }
      }
      return;
    }
  }
  std::random_device rd;
  for (size_t i = 0; i < len; i += 4) {
    const uint32_t w = rd();
    for (size_t b = 0; b < 4 && (i + b) < len; ++b) {
      out[i + b] = static_cast<uint8_t>((w >> (8 * b)) & 0xFFu);
    }
  }
}

std::vector<uint8_t> Pbkdf2HmacSha256(const std::string& password,
                                      const std::vector<uint8_t>& salt,
                                      uint32_t iterations,
                                      size_t dk_len) {
  if (dk_len == 0 || iterations == 0) {
    return {};
  }
  constexpr size_t kHlen = 32;
  const size_t num_blocks = (dk_len + kHlen - 1) / kHlen;
  std::vector<uint8_t> dk;
  dk.reserve(num_blocks * kHlen);

  for (size_t block_idx = 1; block_idx <= num_blocks; ++block_idx) {
    std::string salt_block(reinterpret_cast<const char*>(salt.data()),
                           salt.size());
    salt_block.push_back(static_cast<char>((block_idx >> 24) & 0xFFu));
    salt_block.push_back(static_cast<char>((block_idx >> 16) & 0xFFu));
    salt_block.push_back(static_cast<char>((block_idx >> 8) & 0xFFu));
    salt_block.push_back(static_cast<char>(block_idx & 0xFFu));

    std::array<uint8_t, 32> u = HmacSha256(password, salt_block);
    std::array<uint8_t, 32> t = u;

    for (uint32_t iter = 1; iter < iterations; ++iter) {
      std::string u_str(reinterpret_cast<const char*>(u.data()), u.size());
      u = HmacSha256(password, u_str);
      for (size_t k = 0; k < kHlen; ++k) {
        t[k] ^= u[k];
      }
      SecureZero(u_str.data(), u_str.size());
    }

    dk.insert(dk.end(), t.begin(), t.end());
    SecureZero(u.data(), u.size());
    SecureZero(t.data(), t.size());
  }

  dk.resize(dk_len);
  return dk;
}

}  // namespace f2chat
