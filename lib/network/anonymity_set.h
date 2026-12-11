// lib/network/anonymity_set.h
//
// k-Anonymity overlay and cover traffic generation for metadata privacy.
//
// Assigns rotating polynomial identities into deterministic anonymity buckets
// via SHA-256, verifies k-overlap across active users, and generates IND-CPA
// cover traffic ciphertexts indistinguishable from real encrypted messages.

#ifndef F2CHAT_LIB_NETWORK_ANONYMITY_SET_H_
#define F2CHAT_LIB_NETWORK_ANONYMITY_SET_H_

#include <cstdint>
#include <vector>

#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "lib/crypto/encrypted_polynomial.h"
#include "lib/crypto/fhe_context.h"
#include "lib/crypto/polynomial.h"

namespace f2chat {

// Manages k-anonymity bucket assignment, k-overlap verification, and
// IND-CPA cover traffic generation.
//
// Thread Safety: Stateless utility class (all methods are thread-safe).
class AnonymitySet {
 public:
  // Deterministically maps |identity| into [0, num_buckets - 1] by hashing
  // its coefficients with SHA-256 and reducing the leading 64-bit digest
  // modulo |num_buckets|.
  //
  // Returns InvalidArgumentError if num_buckets <= 0.
  static absl::StatusOr<int64_t> ComputeBucket(const Polynomial& identity,
                                               int64_t num_buckets);

  // Verifies the k-overlap property (Definition 3.3 of metadata_privacy_proof):
  // returns true iff num_buckets > 0, min_k >= 1, user_identities is non-empty,
  // and every populated anonymity bucket contains at least |min_k| distinct
  // identities (duplicate Polynomial entries are deduplicated).
  static bool VerifyKOverlap(const std::vector<Polynomial>& user_identities,
                             int64_t num_buckets,
                             int min_k);

  // Generates |count| IND-CPA ciphertexts encrypting zero/dummy polynomials
  // under |public_key| so cover traffic is computationally indistinguishable
  // from real encrypted messages.
  //
  // Returns InvalidArgumentError if bucket < 0, count < 0, public_key is
  // null, or fhe_ctx is uninitialized, or propagates encryption failures from
  // EncryptedPolynomial.
  static absl::StatusOr<std::vector<EncryptedPolynomial>> GenerateCoverTraffic(
      int64_t bucket,
      int count,
      const PublicKey& public_key,
      const FHEContext& fhe_ctx);
};

}  // namespace f2chat

#endif  // F2CHAT_LIB_NETWORK_ANONYMITY_SET_H_
