// lib/network/epoch_batcher.h
//
// Synchronized epoch delivery batcher for k-anonymous, timing-aligned storage.
//
// Queues pending routed messages per bucket and flushes all buckets atomically
// at an epoch boundary, padding every bucket to a uniform batch cardinality
// with cover traffic and shuffling entries via CSPRNG randomness so arrival
// order and burst timing within an epoch are hidden.

#ifndef F2CHAT_LIB_NETWORK_EPOCH_BATCHER_H_
#define F2CHAT_LIB_NETWORK_EPOCH_BATCHER_H_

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
#include "lib/network/encrypted_mailbox.h"

namespace f2chat {

// Summary returned after flushing an epoch batch into EncryptedMailboxStorage.
struct EpochFlushStats {
  int64_t epoch = 0;
  size_t entries_per_bucket = 0;
  size_t real_entries_flushed = 0;
  size_t cover_entries_added = 0;
};

// Thread-safe epoch delivery batcher.
class EpochDeliveryBatcher {
 public:
  // Creates a batcher covering `num_buckets` with at least
  // `min_entries_per_bucket` entries emitted to every bucket per flush.
  static absl::StatusOr<EpochDeliveryBatcher> Create(
      int64_t num_buckets,
      size_t min_entries_per_bucket = 1);

  EpochDeliveryBatcher(EpochDeliveryBatcher&&) = default;
  EpochDeliveryBatcher& operator=(EpochDeliveryBatcher&&) = default;
  EpochDeliveryBatcher(const EpochDeliveryBatcher&) = delete;
  EpochDeliveryBatcher& operator=(const EpochDeliveryBatcher&) = delete;

  // Enqueues an already-serialized payload for `bucket_id`.
  absl::Status EnqueueSerialized(int64_t bucket_id, std::string payload);

  // Serializes `routed_message` under `routing_ctx` and enqueues it.
  absl::Status EnqueueFHE(int64_t bucket_id,
                          const EncryptedPolynomial& routed_message,
                          const FHEContext& routing_ctx);

  // Flushes all queued entries at `epoch`, padding every bucket to uniform
  // count max(min_entries_per_bucket, max_real_in_any_bucket) using FHE
  // cover ciphertexts encrypted under `cover_pk`, then shuffles per bucket.
  absl::StatusOr<EpochFlushStats> FlushEpochFHE(
      int64_t epoch,
      EncryptedMailboxStorage& storage,
      const PublicKey& cover_pk,
      const FHEContext& routing_ctx);

  // Flushes all queued entries at `epoch`, padding every bucket to uniform
  // count using compact AEAD dummy envelopes of `dummy_plaintext_size` bytes.
  absl::StatusOr<EpochFlushStats> FlushEpochCompact(
      int64_t epoch,
      EncryptedMailboxStorage& storage,
      size_t dummy_plaintext_size = 64);

  size_t PendingCount() const;

 private:
  EpochDeliveryBatcher(int64_t num_buckets, size_t min_entries_per_bucket);

  mutable std::unique_ptr<absl::Mutex> mu_;
  int64_t num_buckets_ = 0;
  size_t min_entries_per_bucket_ = 1;
  std::vector<std::vector<std::string>> pending_;
};

}  // namespace f2chat

#endif  // F2CHAT_LIB_NETWORK_EPOCH_BATCHER_H_
