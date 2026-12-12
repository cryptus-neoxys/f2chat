// lib/network/epoch_batcher.cc

#include "lib/network/epoch_batcher.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include "absl/status/status.h"
#include "absl/strings/str_format.h"
#include "lib/crypto/aead_envelope.h"
#include "lib/crypto/sha256.h"
#include "lib/network/anonymity_set.h"

namespace f2chat {
namespace {

void CsprngShuffle(std::vector<std::string>& items) {
  if (items.size() <= 1) return;
  for (size_t i = items.size() - 1; i > 0; --i) {
    uint64_t rand_val = 0;
    FillRandomBytes(reinterpret_cast<uint8_t*>(&rand_val), sizeof(rand_val));
    const size_t j = static_cast<size_t>(rand_val % (i + 1));
    std::swap(items[i], items[j]);
  }
}

}  // namespace

absl::StatusOr<EpochDeliveryBatcher> EpochDeliveryBatcher::Create(
    int64_t num_buckets,
    size_t min_entries_per_bucket) {
  if (num_buckets <= 0) {
    return absl::InvalidArgumentError(absl::StrFormat(
        "num_buckets must be positive, got %d", num_buckets));
  }
  return EpochDeliveryBatcher(num_buckets, min_entries_per_bucket);
}

EpochDeliveryBatcher::EpochDeliveryBatcher(int64_t num_buckets,
                                           size_t min_entries_per_bucket)
    : mu_(std::make_unique<absl::Mutex>()),
      num_buckets_(num_buckets),
      min_entries_per_bucket_(min_entries_per_bucket),
      pending_(static_cast<size_t>(num_buckets)) {}

absl::Status EpochDeliveryBatcher::EnqueueSerialized(int64_t bucket_id,
                                                     std::string payload) {
  if (bucket_id < 0 || bucket_id >= num_buckets_) {
    return absl::OutOfRangeError(absl::StrFormat(
        "bucket_id %d out of range [0, %d)", bucket_id, num_buckets_));
  }
  if (payload.empty()) {
    return absl::InvalidArgumentError("Queued payload cannot be empty");
  }
  absl::MutexLock lock(mu_.get());
  pending_[static_cast<size_t>(bucket_id)].push_back(std::move(payload));
  return absl::OkStatus();
}

absl::Status EpochDeliveryBatcher::EnqueueFHE(
    int64_t bucket_id,
    const EncryptedPolynomial& routed_message,
    const FHEContext& routing_ctx) {
  auto ser_or = routed_message.Serialize(routing_ctx);
  if (!ser_or.ok()) {
    return ser_or.status();
  }
  return EnqueueSerialized(bucket_id, std::move(ser_or).value());
}

absl::StatusOr<EpochFlushStats> EpochDeliveryBatcher::FlushEpochFHE(
    int64_t epoch,
    EncryptedMailboxStorage& storage,
    const PublicKey& cover_pk,
    const FHEContext& routing_ctx) {
  if (storage.num_buckets() != num_buckets_) {
    return absl::InvalidArgumentError(absl::StrFormat(
        "Storage bucket count %d does not match batcher %d",
        storage.num_buckets(), num_buckets_));
  }
  if (!cover_pk || !routing_ctx.crypto_context()) {
    return absl::InvalidArgumentError(
        "Valid cover PublicKey and FHEContext are required");
  }

  std::vector<std::vector<std::string>> drained;
  {
    absl::MutexLock lock(mu_.get());
    drained.swap(pending_);
    pending_.resize(static_cast<size_t>(num_buckets_));
  }

  size_t target_per_bucket = min_entries_per_bucket_;
  size_t real_count = 0;
  for (const auto& bucket_vec : drained) {
    target_per_bucket = std::max(target_per_bucket, bucket_vec.size());
    real_count += bucket_vec.size();
  }

  size_t cover_added = 0;
  for (int64_t b = 0; b < num_buckets_; ++b) {
    auto& batch = drained[static_cast<size_t>(b)];
    const size_t needed = target_per_bucket - batch.size();
    if (needed > 0) {
      auto cover_or = AnonymitySet::GenerateCoverTraffic(
          b, static_cast<int>(needed), cover_pk, routing_ctx);
      if (!cover_or.ok()) {
        return cover_or.status();
      }
      for (const auto& ct : *cover_or) {
        auto ser_or = ct.Serialize(routing_ctx);
        if (!ser_or.ok()) {
          return ser_or.status();
        }
        batch.push_back(std::move(ser_or).value());
        ++cover_added;
      }
    }
    CsprngShuffle(batch);
    for (auto& blob : batch) {
      absl::Status st = storage.StoreSerialized(b, std::move(blob), epoch);
      if (!st.ok()) return st;
    }
  }

  return EpochFlushStats{epoch, target_per_bucket, real_count, cover_added};
}

absl::StatusOr<EpochFlushStats> EpochDeliveryBatcher::FlushEpochCompact(
    int64_t epoch,
    EncryptedMailboxStorage& storage,
    size_t dummy_plaintext_size) {
  if (storage.num_buckets() != num_buckets_) {
    return absl::InvalidArgumentError(absl::StrFormat(
        "Storage bucket count %d does not match batcher %d",
        storage.num_buckets(), num_buckets_));
  }

  std::vector<std::vector<std::string>> drained;
  {
    absl::MutexLock lock(mu_.get());
    drained.swap(pending_);
    pending_.resize(static_cast<size_t>(num_buckets_));
  }

  size_t target_per_bucket = min_entries_per_bucket_;
  size_t real_count = 0;
  for (const auto& bucket_vec : drained) {
    target_per_bucket = std::max(target_per_bucket, bucket_vec.size());
    real_count += bucket_vec.size();
  }

  size_t cover_added = 0;
  for (int64_t b = 0; b < num_buckets_; ++b) {
    auto& batch = drained[static_cast<size_t>(b)];
    while (batch.size() < target_per_bucket) {
      auto dummy_or = AeadEnvelope::CreateDummyEnvelope(dummy_plaintext_size);
      if (!dummy_or.ok()) {
        return dummy_or.status();
      }
      batch.push_back(std::move(dummy_or).value());
      ++cover_added;
    }
    CsprngShuffle(batch);
    for (auto& blob : batch) {
      absl::Status st = storage.StoreSerialized(b, std::move(blob), epoch);
      if (!st.ok()) return st;
    }
  }

  return EpochFlushStats{epoch, target_per_bucket, real_count, cover_added};
}

size_t EpochDeliveryBatcher::PendingCount() const {
  absl::MutexLock lock(mu_.get());
  size_t total = 0;
  for (const auto& vec : pending_) {
    total += vec.size();
  }
  return total;
}

}  // namespace f2chat
