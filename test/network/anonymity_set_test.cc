// test/network/anonymity_set_test.cc
//
// Unit tests for k-anonymity bucket assignment, k-overlap verification,
// and IND-CPA cover traffic generation.

#include "lib/network/anonymity_set.h"

#include <cstdint>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

#include "absl/status/status.h"
#include "lib/crypto/encrypted_polynomial.h"
#include "lib/crypto/fhe_context.h"
#include "lib/crypto/polynomial.h"
#include "lib/crypto/polynomial_params.h"
#include <gtest/gtest.h>

namespace f2chat {
namespace {

Polynomial MakeIdentity(int64_t seed) {
  std::vector<int64_t> coeffs(RingParams::kDegree);
  for (int i = 0; i < RingParams::kDegree; ++i) {
    coeffs[i] = (seed * 977 + i * 131 + 17) % RingParams::kModulus;
  }
  return Polynomial(coeffs);
}

TEST(AnonymitySetTest, ComputeBucketDeterministicAndInRange) {
  const Polynomial id = MakeIdentity(1);

  for (int64_t num_buckets : {1LL, 4LL, 16LL, 64LL}) {
    auto b1 = AnonymitySet::ComputeBucket(id, num_buckets);
    auto b2 = AnonymitySet::ComputeBucket(id, num_buckets);
    ASSERT_TRUE(b1.ok()) << b1.status();
    ASSERT_TRUE(b2.ok()) << b2.status();
    EXPECT_EQ(*b1, *b2);
    EXPECT_GE(*b1, 0);
    EXPECT_LT(*b1, num_buckets);
  }

  std::set<int64_t> seen_buckets;
  for (int64_t i = 0; i < 64; ++i) {
    auto bucket_or = AnonymitySet::ComputeBucket(MakeIdentity(i + 10), 4);
    ASSERT_TRUE(bucket_or.ok()) << bucket_or.status();
    EXPECT_GE(*bucket_or, 0);
    EXPECT_LT(*bucket_or, 4);
    seen_buckets.insert(*bucket_or);
  }
  EXPECT_EQ(seen_buckets.size(), 4U);
}

TEST(AnonymitySetTest, ComputeBucketRejectsNonPositiveNumBuckets) {
  const Polynomial id = MakeIdentity(7);

  for (int64_t bad_buckets : {0LL, -1LL, -100LL}) {
    auto res = AnonymitySet::ComputeBucket(id, bad_buckets);
    EXPECT_FALSE(res.ok());
    EXPECT_EQ(res.status().code(), absl::StatusCode::kInvalidArgument);
  }
}

TEST(AnonymitySetTest, VerifyKOverlapEnforcesMinimumBucketCardinality) {
  // Invalid inputs must return false.
  EXPECT_FALSE(AnonymitySet::VerifyKOverlap({}, 4, 1));
  EXPECT_FALSE(AnonymitySet::VerifyKOverlap({MakeIdentity(1)}, 0, 1));
  EXPECT_FALSE(AnonymitySet::VerifyKOverlap({MakeIdentity(1)}, -2, 1));
  EXPECT_FALSE(AnonymitySet::VerifyKOverlap({MakeIdentity(1)}, 4, 0));

  // Deterministically collect exactly 3 identities for buckets 0 and 1,
  // and 1 lone identity for bucket 2 (num_buckets = 4).
  constexpr int64_t kNumBuckets = 4;
  std::unordered_map<int64_t, std::vector<Polynomial>> by_bucket;
  for (int64_t seed = 1;
       by_bucket[0].size() < 3 || by_bucket[1].size() < 3 ||
       by_bucket[2].empty();
       ++seed) {
    Polynomial id = MakeIdentity(seed);
    auto b_or = AnonymitySet::ComputeBucket(id, kNumBuckets);
    ASSERT_TRUE(b_or.ok());
    if (*b_or == 0 && by_bucket[0].size() < 3) {
      by_bucket[0].push_back(id);
    } else if (*b_or == 1 && by_bucket[1].size() < 3) {
      by_bucket[1].push_back(id);
    } else if (*b_or == 2 && by_bucket[2].empty()) {
      by_bucket[2].push_back(id);
    }
  }

  // Every populated bucket (0 and 1) has 3 identities -> true for k <= 3,
  // false for k = 4.
  std::vector<Polynomial> balanced;
  balanced.insert(balanced.end(), by_bucket[0].begin(), by_bucket[0].end());
  balanced.insert(balanced.end(), by_bucket[1].begin(), by_bucket[1].end());
  EXPECT_TRUE(AnonymitySet::VerifyKOverlap(balanced, kNumBuckets, 1));
  EXPECT_TRUE(AnonymitySet::VerifyKOverlap(balanced, kNumBuckets, 3));
  EXPECT_FALSE(AnonymitySet::VerifyKOverlap(balanced, kNumBuckets, 4));

  // Adding a lone user in bucket 2 breaks k >= 2 overlap.
  std::vector<Polynomial> unbalanced = balanced;
  unbalanced.push_back(by_bucket[2][0]);
  EXPECT_TRUE(AnonymitySet::VerifyKOverlap(unbalanced, kNumBuckets, 1));
  EXPECT_FALSE(AnonymitySet::VerifyKOverlap(unbalanced, kNumBuckets, 2));

  // Identical Polynomial identities must be deduplicated before counting.
  const Polynomial dup_id = by_bucket[0][0];
  EXPECT_TRUE(
      AnonymitySet::VerifyKOverlap({dup_id, dup_id, dup_id}, kNumBuckets, 1));
  EXPECT_FALSE(
      AnonymitySet::VerifyKOverlap({dup_id, dup_id, dup_id}, kNumBuckets, 2));
  EXPECT_FALSE(
      AnonymitySet::VerifyKOverlap({dup_id, dup_id, dup_id}, kNumBuckets, 3));
  EXPECT_TRUE(AnonymitySet::VerifyKOverlap(
      {by_bucket[0][0], by_bucket[0][0], by_bucket[0][1]}, kNumBuckets, 2));
  EXPECT_FALSE(AnonymitySet::VerifyKOverlap(
      {by_bucket[0][0], by_bucket[0][0], by_bucket[0][1]}, kNumBuckets, 3));
}

TEST(AnonymitySetTest, GenerateCoverTrafficProducesDistinctZeroCiphertexts) {
  auto ctx_or = FHEContext::Create();
  ASSERT_TRUE(ctx_or.ok()) << ctx_or.status();
  const FHEContext& ctx = *ctx_or;

  auto keys_or = ctx.GenerateKeyPair();
  ASSERT_TRUE(keys_or.ok()) << keys_or.status();
  const FHEKeyPair& keys = *keys_or;

  // Error checks.
  EXPECT_EQ(
      AnonymitySet::GenerateCoverTraffic(-1, 2, keys.public_key, ctx)
          .status()
          .code(),
      absl::StatusCode::kInvalidArgument);
  EXPECT_EQ(
      AnonymitySet::GenerateCoverTraffic(0, -1, keys.public_key, ctx)
          .status()
          .code(),
      absl::StatusCode::kInvalidArgument);
  EXPECT_EQ(
      AnonymitySet::GenerateCoverTraffic(0, 0, PublicKey{}, ctx)
          .status()
          .code(),
      absl::StatusCode::kInvalidArgument);
  EXPECT_EQ(
      AnonymitySet::GenerateCoverTraffic(0, 2, PublicKey{}, ctx)
          .status()
          .code(),
      absl::StatusCode::kInvalidArgument);

  auto empty_or =
      AnonymitySet::GenerateCoverTraffic(0, 0, keys.public_key, ctx);
  ASSERT_TRUE(empty_or.ok()) << empty_or.status();
  EXPECT_TRUE(empty_or->empty());

  constexpr int kCoverCount = 4;
  auto cover_or = AnonymitySet::GenerateCoverTraffic(
      2, kCoverCount, keys.public_key, ctx);
  ASSERT_TRUE(cover_or.ok()) << cover_or.status();
  ASSERT_EQ(static_cast<int>(cover_or->size()), kCoverCount);

  const Polynomial zero_poly;
  std::set<std::string> unique_serialized;
  for (const EncryptedPolynomial& ct : *cover_or) {
    auto ser_or = ct.Serialize(ctx);
    ASSERT_TRUE(ser_or.ok()) << ser_or.status();
    EXPECT_FALSE(ser_or->empty());
    unique_serialized.insert(*ser_or);

    auto dec_or = ct.Decrypt(keys.private_key, ctx);
    ASSERT_TRUE(dec_or.ok()) << dec_or.status();
    EXPECT_EQ(*dec_or, zero_poly);
  }
  EXPECT_EQ(static_cast<int>(unique_serialized.size()), kCoverCount);
}

}  // namespace
}  // namespace f2chat
