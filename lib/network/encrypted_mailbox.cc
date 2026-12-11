// lib/network/encrypted_mailbox.cc
//
// Implementation of EncryptedMailboxStorage and EncryptedMailbox.

#include "lib/network/encrypted_mailbox.h"

#include <utility>

#include "absl/strings/str_format.h"

namespace f2chat {

EncryptedMailboxStorage::EncryptedMailboxStorage(int64_t num_buckets)
    : mu_(std::make_unique<absl::Mutex>()),
      buckets_(static_cast<size_t>(num_buckets)) {}

absl::StatusOr<EncryptedMailboxStorage> EncryptedMailboxStorage::Create(
    int64_t num_buckets) {
  if (num_buckets <= 0) {
    return absl::InvalidArgumentError(absl::StrFormat(
        "num_buckets must be positive, got %d", num_buckets));
  }
  return EncryptedMailboxStorage(num_buckets);
}

absl::Status EncryptedMailboxStorage::ValidateBucketId(
    int64_t bucket_id) const {
  if (bucket_id < 0 || bucket_id >= num_buckets()) {
    return absl::InvalidArgumentError(absl::StrFormat(
        "bucket_id %d out of range [0, %d)", bucket_id, num_buckets()));
  }
  return absl::OkStatus();
}

absl::Status EncryptedMailboxStorage::Store(
    int64_t bucket_id,
    const EncryptedPolynomial& routed_message,
    const FHEContext& fhe_ctx,
    int64_t epoch) {
  absl::Status status = ValidateBucketId(bucket_id);
  if (!status.ok()) {
    return status;
  }

  auto serialized_or = routed_message.Serialize(fhe_ctx);
  if (!serialized_or.ok()) {
    return serialized_or.status();
  }

  return StoreSerialized(bucket_id, std::move(serialized_or).value(), epoch);
}

absl::Status EncryptedMailboxStorage::StoreSerialized(int64_t bucket_id,
                                                      std::string serialized_ct,
                                                      int64_t epoch) {
  absl::Status status = ValidateBucketId(bucket_id);
  if (!status.ok()) {
    return status;
  }

  absl::MutexLock lock(mu_.get());
  buckets_[static_cast<size_t>(bucket_id)].push_back(
      MailboxEntry{std::move(serialized_ct), epoch});
  return absl::OkStatus();
}

absl::StatusOr<std::vector<MailboxEntry>>
EncryptedMailboxStorage::GetBucketEntries(int64_t bucket_id) const {
  absl::Status status = ValidateBucketId(bucket_id);
  if (!status.ok()) {
    return status;
  }

  absl::MutexLock lock(mu_.get());
  return buckets_[static_cast<size_t>(bucket_id)];
}

void EncryptedMailboxStorage::ClearBucket(int64_t bucket_id) {
  absl::MutexLock lock(mu_.get());
  if (bucket_id >= 0 && bucket_id < num_buckets()) {
    buckets_[static_cast<size_t>(bucket_id)].clear();
  }
}

size_t EncryptedMailboxStorage::TotalEntries() const {
  absl::MutexLock lock(mu_.get());
  size_t total = 0;
  for (const auto& bucket : buckets_) {
    total += bucket.size();
  }
  return total;
}

absl::StatusOr<EncryptedPolynomial> EncryptedMailbox::ComputeMailboxID_FHE(
    const EncryptedPolynomial& enc_dest_poly,
    const FHEContext& fhe_ctx) {
  return enc_dest_poly.ProjectToCharacter(0, fhe_ctx);
}

}  // namespace f2chat
