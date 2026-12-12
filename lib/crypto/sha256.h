// lib/crypto/sha256.h
//
// Standalone FIPS 180-4 SHA-256 and RFC 2104 HMAC-SHA256 primitives.

#ifndef F2CHAT_LIB_CRYPTO_SHA256_H_
#define F2CHAT_LIB_CRYPTO_SHA256_H_

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace f2chat {

// Computes FIPS 180-4 SHA-256 over |len| bytes at |data|.
std::array<uint8_t, 32> Sha256(const uint8_t* data, size_t len);

// Computes FIPS 180-4 SHA-256 over |data|.
std::array<uint8_t, 32> Sha256(const std::string& data);

// Computes RFC 2104 HMAC-SHA256(key, message).
std::array<uint8_t, 32> HmacSha256(const std::string& key,
                                   const std::string& message);

// Reads an unsigned 64-bit big-endian integer from 8 bytes.
uint64_t ReadBigEndian64(const uint8_t* bytes);

// Overwrites |len| bytes at |ptr| using volatile stores to prevent optimization.
void SecureZero(void* ptr, size_t len);

// Constant-time equality comparison over |len| bytes.
bool ConstantTimeEqual(const uint8_t* a, const uint8_t* b, size_t len);

// Fills |out| with |len| cryptographically random bytes from OS/device entropy.
void FillRandomBytes(uint8_t* out, size_t len);

// RFC 8018 PBKDF2-HMAC-SHA256 key derivation.
std::vector<uint8_t> Pbkdf2HmacSha256(const std::string& password,
                                      const std::vector<uint8_t>& salt,
                                      uint32_t iterations,
                                      size_t dk_len);

}  // namespace f2chat

#endif  // F2CHAT_LIB_CRYPTO_SHA256_H_
