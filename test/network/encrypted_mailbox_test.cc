// test/network/encrypted_mailbox_test.cc
//
// Unit tests for EncryptedMailboxStorage and EncryptedMailbox::ComputeMailboxID_FHE.

#include "lib/network/encrypted_mailbox.h"

#include <cstdint>
#include <string>
#include <vector>

#include "absl/status/status.h"
#include "lib/crypto/encrypted_polynomial.h"
#include "lib/crypto/fhe_context.h"
#include "lib/crypto/polynomial.h"
#include "lib/crypto/polynomial_params.h"
#include <gtest/gtest.h>

namespace f2chat {
namespace {

Polynomial MakeTestPoly(int64_t seed) {
  std::vector<int64_t> coeffs(RingParams::kDegree);
  for (int i = 0; i < RingParams::kDegree; ++i) {
    coeffs[i] = (seed * 509 + i * 313 + 29) % RingParams::kModulus;
  }
  return Polynomial(coeffs);
}

TEST(EncryptedMailboxTest, CreateValidatesNumBuckets) {
  EXPECT_EQ(EncryptedMailboxStorage::Create(0).status().code(),
            absl::StatusCode::kInvalidArgument);
  EXPECT_EQ(EncryptedMailboxStorage::Create(-5).status().code(),
            absl::StatusCode::kInvalidArgument);

  auto storage_or = EncryptedMailboxStorage::Create(8);
  ASSERT_TRUE(storage_or.ok()) << storage_or.status();
  EXPECT_EQ(storage_or->num_buckets(), 8);
  EXPECT_EQ(storage_or->TotalEntries(), 0U);
}

TEST(EncryptedMailboxTest, StoreGetClearAndRangeValidation) {
  auto ctx_or = FHEContext::Create();
  ASSERT_TRUE(ctx_or.ok()) << ctx_or.status();
  const FHEContext& ctx = *ctx_or;

  auto keys_or = ctx.GenerateKeyPair();
  ASSERT_TRUE(keys_or.ok()) << keys_or.status();
  const FHEKeyPair& keys = *keys_or;

  auto storage_or = EncryptedMailboxStorage::Create(4);
  ASSERT_TRUE(storage_or.ok()) << storage_or.status();
  EncryptedMailboxStorage& storage = *storage_or;

  const Polynomial p1 = MakeTestPoly(1);
  const Polynomial p2 = MakeTestPoly(2);
  auto enc1 = EncryptedPolynomial::Encrypt(p1, keys.public_key, ctx);
  auto enc2 = EncryptedPolynomial::Encrypt(p2, keys.public_key, ctx);
  ASSERT_TRUE(enc1.ok() && enc2.ok());

  // Out-of-range errors.
  EXPECT_EQ(storage.Store(-1, *enc1, ctx, 10).code(),
            absl::StatusCode::kInvalidArgument);
  EXPECT_EQ(storage.Store(4, *enc1, ctx, 10).code(),
            absl::StatusCode::kInvalidArgument);
  EXPECT_EQ(storage.StoreSerialized(-1, "abc", 10).code(),
            absl::StatusCode::kInvalidArgument);
  EXPECT_EQ(storage.StoreSerialized(4, "abc", 10).code(),
            absl::StatusCode::kInvalidArgument);
  EXPECT_EQ(storage.GetBucketEntries(-1).status().code(),
            absl::StatusCode::kInvalidArgument);
  EXPECT_EQ(storage.GetBucketEntries(4).status().code(),
            absl::StatusCode::kInvalidArgument);

  // Store via Store() and StoreSerialized().
  ASSERT_TRUE(storage.Store(2, *enc1, ctx, 42).ok());
  auto ser2_or = enc2->Serialize(ctx);
  ASSERT_TRUE(ser2_or.ok());
  ASSERT_TRUE(storage.StoreSerialized(2, *ser2_or, 43).ok());
  ASSERT_TRUE(storage.StoreSerialized(1, "opaque-serialized-payload", 99).ok());
  EXPECT_EQ(storage.TotalEntries(), 3U);

  auto empty_bucket_or = storage.GetBucketEntries(0);
  ASSERT_TRUE(empty_bucket_or.ok());
  EXPECT_TRUE(empty_bucket_or->empty());

  auto b2_or = storage.GetBucketEntries(2);
  ASSERT_TRUE(b2_or.ok());
  ASSERT_EQ(b2_or->size(), 2U);
  EXPECT_EQ((*b2_or)[0].epoch, 42);
  EXPECT_EQ((*b2_or)[1].epoch, 43);

  auto ct1_back =
      EncryptedPolynomial::Deserialize((*b2_or)[0].serialized_ciphertext, ctx);
  auto ct2_back =
      EncryptedPolynomial::Deserialize((*b2_or)[1].serialized_ciphertext, ctx);
  ASSERT_TRUE(ct1_back.ok() && ct2_back.ok());

  auto dec1 = ct1_back->Decrypt(keys.private_key, ctx);
  auto dec2 = ct2_back->Decrypt(keys.private_key, ctx);
  ASSERT_TRUE(dec1.ok() && dec2.ok());
  EXPECT_EQ(*dec1, p1);
  EXPECT_EQ(*dec2, p2);

  // ClearBucket on out-of-range indices is a safe no-op.
  storage.ClearBucket(-1);
  storage.ClearBucket(4);
  EXPECT_EQ(storage.TotalEntries(), 3U);

  // Clear bucket 2 only; bucket 1 remains intact.
  storage.ClearBucket(2);
  EXPECT_EQ(storage.TotalEntries(), 1U);
  auto b2_after = storage.GetBucketEntries(2);
  ASSERT_TRUE(b2_after.ok());
  EXPECT_TRUE(b2_after->empty());

  auto b1_after = storage.GetBucketEntries(1);
  ASSERT_TRUE(b1_after.ok());
  ASSERT_EQ(b1_after->size(), 1U);
  EXPECT_EQ((*b1_after)[0].serialized_ciphertext, "opaque-serialized-payload");
  EXPECT_EQ((*b1_after)[0].epoch, 99);
}

TEST(EncryptedMailboxTest, ComputeMailboxIDFHEMatchesPlaintextProjectionZero) {
  auto ctx_or = FHEContext::Create();
  ASSERT_TRUE(ctx_or.ok()) << ctx_or.status();
  const FHEContext& ctx = *ctx_or;

  auto keys_or = ctx.GenerateKeyPair();
  ASSERT_TRUE(keys_or.ok()) << keys_or.status();
  const FHEKeyPair& keys = *keys_or;

  const Polynomial dest_poly = MakeTestPoly(123);
  auto expected_proj_or = dest_poly.ProjectToCharacter(0);
  ASSERT_TRUE(expected_proj_or.ok()) << expected_proj_or.status();

  auto enc_dest_or =
      EncryptedPolynomial::Encrypt(dest_poly, keys.public_key, ctx);
  ASSERT_TRUE(enc_dest_or.ok()) << enc_dest_or.status();

  // Server computes mailbox projection without PrivateKey.
  auto fhe_tag_or = EncryptedMailbox::ComputeMailboxID_FHE(*enc_dest_or, ctx);
  ASSERT_TRUE(fhe_tag_or.ok()) << fhe_tag_or.status();

  auto dec_tag_or = fhe_tag_or->Decrypt(keys.private_key, ctx);
  ASSERT_TRUE(dec_tag_or.ok()) << dec_tag_or.status();

  // OpenFHE BGV EvalRotate shifts across the full ring dimension rather than
  // wrapping modulo kDegree, so slots [0, kDegree - kNumCharacters) match
  // Polynomial::ProjectToCharacter(0) identically without wrap-around.
  const auto& dec_coeffs = dec_tag_or->coefficients();
  const auto& pt_coeffs = expected_proj_or->coefficients();
  ASSERT_EQ(dec_coeffs.size(), pt_coeffs.size());
  const int non_wrap_limit = RingParams::kDegree - RingParams::kNumCharacters;
  for (int s = 0; s < non_wrap_limit; ++s) {
    EXPECT_EQ(dec_coeffs[s], pt_coeffs[s])
        << "ComputeMailboxID_FHE mismatch at slot " << s;
  }

  // Also verify ComputeMailboxID_FHE matches enc_dest.ProjectToCharacter(0)
  // across all slots.
  auto direct_fhe_proj = enc_dest_or->ProjectToCharacter(0, ctx);
  ASSERT_TRUE(direct_fhe_proj.ok());
  auto dec_direct = direct_fhe_proj->Decrypt(keys.private_key, ctx);
  ASSERT_TRUE(dec_direct.ok());
  EXPECT_EQ(*dec_tag_or, *dec_direct);
}

}  // namespace
}  // namespace f2chat
