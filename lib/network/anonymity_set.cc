// lib/network/anonymity_set.cc
#include "lib/network/anonymity_set.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <set>
#include <unordered_map>
#include <utility>
#include <vector>

#include "lib/crypto/sha256.h"

namespace f2chat {

absl::StatusOr<int64_t> AnonymitySet::ComputeBucket(
    const Polynomial& identity, int64_t num_buckets) {
  if (num_buckets <= 0) {
    return absl::InvalidArgumentError("num_buckets must be positive");
  }

  const std::vector<int64_t>& coeffs = identity.coefficients();
  std::vector<uint8_t> serialized;
  serialized.reserve(8 + coeffs.size() * 8);

  const uint64_t count = static_cast<uint64_t>(coeffs.size());
  for (int shift = 56; shift >= 0; shift -= 8) {
    serialized.push_back(static_cast<uint8_t>((count >> shift) & 0xffu));
  }
  for (int64_t coeff : coeffs) {
    const uint64_t u = static_cast<uint64_t>(coeff);
    for (int shift = 56; shift >= 0; shift -= 8) {
      serialized.push_back(static_cast<uint8_t>((u >> shift) & 0xffu));
    }
  }

  const std::array<uint8_t, 32> digest =
      Sha256(serialized.data(), serialized.size());
  const uint64_t digest64 = ReadBigEndian64(digest.data());
  return static_cast<int64_t>(digest64 % static_cast<uint64_t>(num_buckets));
}

bool AnonymitySet::VerifyKOverlap(
    const std::vector<Polynomial>& user_identities,
    int64_t num_buckets,
    int min_k) {
  if (num_buckets <= 0 || min_k < 1 || user_identities.empty()) {
    return false;
  }

  std::set<std::vector<int64_t>> unique_identities;
  std::unordered_map<int64_t, int> bucket_counts;
  for (const Polynomial& identity : user_identities) {
    if (!unique_identities.insert(identity.coefficients()).second) {
      continue;
    }
    auto bucket_or = ComputeBucket(identity, num_buckets);
    if (!bucket_or.ok()) {
      return false;
    }
    ++bucket_counts[*bucket_or];
  }

  for (const auto& [bucket, count] : bucket_counts) {
    (void)bucket;
    if (count < min_k) {
      return false;
    }
  }
  return true;
}

absl::StatusOr<std::vector<EncryptedPolynomial>>
AnonymitySet::GenerateCoverTraffic(int64_t bucket,
                                   int count,
                                   const PublicKey& public_key,
                                   const FHEContext& fhe_ctx) {
  if (bucket < 0) {
    return absl::InvalidArgumentError("bucket must be non-negative");
  }
  if (count < 0) {
    return absl::InvalidArgumentError("count must be non-negative");
  }
  if (!fhe_ctx.crypto_context()) {
    return absl::InvalidArgumentError("FHEContext crypto_context is null");
  }
  if (!public_key) {
    return absl::InvalidArgumentError("public_key is null");
  }

  std::vector<EncryptedPolynomial> cover_ciphertexts;
  cover_ciphertexts.reserve(static_cast<size_t>(count));

  const Polynomial dummy_poly;
  for (int i = 0; i < count; ++i) {
    auto encrypted_or =
        EncryptedPolynomial::Encrypt(dummy_poly, public_key, fhe_ctx);
    if (!encrypted_or.ok()) {
      return encrypted_or.status();
    }
    cover_ciphertexts.push_back(std::move(encrypted_or).value());
  }

  return cover_ciphertexts;
}

}  // namespace f2chat
