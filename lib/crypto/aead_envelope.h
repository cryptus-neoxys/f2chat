// lib/crypto/aead_envelope.h
//
// Authenticated encryption envelopes (Encrypt-then-MAC over SHA-256 CTR +
// HMAC-SHA256) for compact hybrid E2EE payloads and ephemeral FHE key wrapping.

#ifndef F2CHAT_LIB_CRYPTO_AEAD_ENVELOPE_H_
#define F2CHAT_LIB_CRYPTO_AEAD_ENVELOPE_H_

#include <cstdint>
#include <string>

#include "absl/status/statusor.h"

namespace f2chat {

// Authenticated symmetric envelope helper.
//
// Wire format:
//   [4B magic "F2E1"][16B random nonce][ciphertext][32B HMAC-SHA256]
//
// Key separation:
//   k_enc = HMAC-SHA256(key, "f2chat-aead-enc-v1:" || nonce || aad)
//   k_mac = HMAC-SHA256(key, "f2chat-aead-mac-v1:" || nonce || aad)
//   tag   = HMAC-SHA256(k_mac, "f2chat-aead-tag-v1" || len32(aad) || aad || nonce || ct)
class AeadEnvelope {
 public:
  static constexpr size_t kMagicSize = 4;
  static constexpr size_t kNonceSize = 16;
  static constexpr size_t kTagSize = 32;
  static constexpr size_t kOverheadBytes = kMagicSize + kNonceSize + kTagSize;

  // Derives a 32-byte per-epoch key from a shared contact seed.
  static absl::StatusOr<std::string> DeriveEpochKey(
      const std::string& shared_seed,
      int64_t epoch);

  // Seals `plaintext` under `key` with optional associated data `aad`.
  static absl::StatusOr<std::string> Seal(
      const std::string& key,
      const std::string& plaintext,
      const std::string& aad = "");

  // Verifies tag in constant time and decrypts `envelope`.
  static absl::StatusOr<std::string> Open(
      const std::string& key,
      const std::string& envelope,
      const std::string& aad = "");

  // Creates an opaque dummy envelope of `plaintext_size + kOverheadBytes`
  // bytes indistinguishable in size/format from sealed real envelopes.
  static absl::StatusOr<std::string> CreateDummyEnvelope(size_t plaintext_size);

  // Frames a (header_capsule, payload) pair cleanly with 4-byte length prefix
  // (e.g., E2EE-sealed ephemeral sk_eph + serialized Enc_{pk_eph}(R)).
  static absl::StatusOr<std::string> PackFrame(const std::string& header,
                                               const std::string& payload);
  static absl::Status UnpackFrame(const std::string& framed,
                                  std::string* out_header,
                                  std::string* out_payload);
};

}  // namespace f2chat

#endif  // F2CHAT_LIB_CRYPTO_AEAD_ENVELOPE_H_
