// lib/network/encrypted_mailbox.h
//
// Server-side encrypted mailbox storage and blind mailbox ID projection.
//
// Stores serialized FHE ciphertexts in numbered buckets without ever holding
// any private key or decrypting any ciphertext.

#ifndef F2CHAT_LIB_NETWORK_ENCRYPTED_MAILBOX_H_
#define F2CHAT_LIB_NETWORK_ENCRYPTED_MAILBOX_H_

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "absl/synchronization/mutex.h"
#include "lib/crypto/encrypted_polynomial.h"
#include "lib/crypto/fhe_context.h"

namespace f2chat {

// Single stored mailbox entry holding a serialized ciphertext and epoch tag.
struct MailboxEntry {
  std::string serialized_ciphertext;
  int64_t epoch = 0;
};

// Server-side bucketed storage for routed encrypted messages.
//
// Never holds PrivateKey or calls Decrypt().
//
// Thread Safety: Thread-safe across concurrent Store, StoreSerialized,
// GetBucketEntries, ClearBucket, num_buckets, and TotalEntries calls.
class EncryptedMailboxStorage {
 public:
  // Creates storage with `num_buckets` empty buckets.
  // Returns InvalidArgumentError if `num_buckets <= 0`.
  static absl::StatusOr<EncryptedMailboxStorage> Create(int64_t num_buckets);

  EncryptedMailboxStorage(EncryptedMailboxStorage&&) = default;
  EncryptedMailboxStorage& operator=(EncryptedMailboxStorage&&) = default;
  EncryptedMailboxStorage(const EncryptedMailboxStorage&) = delete;
  EncryptedMailboxStorage& operator=(const EncryptedMailboxStorage&) = delete;

  // Serializes `routed_message` under `fhe_ctx` and stores it in `bucket_id`.
  absl::Status Store(int64_t bucket_id,
                     const EncryptedPolynomial& routed_message,
                     const FHEContext& fhe_ctx,
                     int64_t epoch = 0);

  // Stores an already-serialized ciphertext in `bucket_id`.
  absl::Status StoreSerialized(int64_t bucket_id,
                               std::string serialized_ct,
                               int64_t epoch = 0);

  // Returns all entries currently stored in `bucket_id`.
  absl::StatusOr<std::vector<MailboxEntry>> GetBucketEntries(
      int64_t bucket_id) const;

  // Clears all entries in `bucket_id` (no-op if out of range).
  void ClearBucket(int64_t bucket_id);

  int64_t num_buckets() const { return static_cast<int64_t>(buckets_.size()); }

  size_t TotalEntries() const;

 private:
  explicit EncryptedMailboxStorage(int64_t num_buckets);

  absl::Status ValidateBucketId(int64_t bucket_id) const;

  mutable std::unique_ptr<absl::Mutex> mu_;
  std::vector<std::vector<MailboxEntry>> buckets_;
};

// Homomorphic mailbox projection helpers.
//
// Thread Safety: Stateless utility class (all methods are thread-safe).
class EncryptedMailbox {
 public:
  // Computes a deterministic Depth-0 homomorphic mailbox projection tag using
  // character-0 DFT projection (strictly server-safe, never decrypts).
  //
  // Note: OpenFHE BGV EvalRotate shifts across the full ring dimension rather
  // than wrapping modulo RingParams::kDegree, so slots
  // [0, RingParams::kDegree - RingParams::kNumCharacters) match plaintext
  // Polynomial::ProjectToCharacter(0) identically, while the trailing
  // RingParams::kNumCharacters slots may differ from cyclic kDegree wraparound.
  static absl::StatusOr<EncryptedPolynomial> ComputeMailboxID_FHE(
      const EncryptedPolynomial& enc_dest_poly,
      const FHEContext& fhe_ctx);
};

}  // namespace f2chat

#endif  // F2CHAT_LIB_NETWORK_ENCRYPTED_MAILBOX_H_
