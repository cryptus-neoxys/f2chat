// test/integration/privacy_analysis_test.cc
//
// Integration tests verifying metadata-privacy guarantees:
// 1. IND-CPA indistinguishability of FHE ciphertexts.
// 2. Cross-epoch unlinkability of RotatingPolynomialIdentity.
// 3. PIR query indistinguishability across different target buckets.
// 4. k-Anonymity bucket overlap (VerifyKOverlap) & cover traffic.

#include <cmath>
#include <cstdint>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

#include "lib/crypto/encrypted_polynomial.h"
#include "lib/crypto/fhe_context.h"
#include "lib/crypto/polynomial.h"
#include "lib/crypto/polynomial_identity.h"
#include "lib/crypto/polynomial_params.h"
#include "lib/network/anonymity_set.h"
#include "lib/network/pir_client.h"
#include <gtest/gtest.h>

namespace f2chat {
namespace {

double ComputePearsonCorrelation(const std::vector<int64_t>& a,
                                 const std::vector<int64_t>& b) {
  if (a.size() != b.size() || a.empty()) {
    return 0.0;
  }
  const double n = static_cast<double>(a.size());
  double sum_a = 0.0;
  double sum_b = 0.0;
  for (size_t i = 0; i < a.size(); ++i) {
    sum_a += static_cast<double>(a[i]);
    sum_b += static_cast<double>(b[i]);
  }
  const double mean_a = sum_a / n;
  const double mean_b = sum_b / n;

  double num = 0.0;
  double var_a = 0.0;
  double var_b = 0.0;
  for (size_t i = 0; i < a.size(); ++i) {
    const double da = static_cast<double>(a[i]) - mean_a;
    const double db = static_cast<double>(b[i]) - mean_b;
    num += da * db;
    var_a += da * da;
    var_b += db * db;
  }
  const double denom = std::sqrt(var_a * var_b);
  if (denom == 0.0) {
    return 0.0;
  }
  return num / denom;
}

TEST(PrivacyAnalysisTest, INDCPAIndistinguishabilityOfRepeatedEncryptions) {
  auto ctx_or = FHEContext::Create();
  ASSERT_TRUE(ctx_or.ok()) << ctx_or.status();
  const FHEContext& ctx = *ctx_or;
  auto keys_or = ctx.GenerateKeyPair();
  ASSERT_TRUE(keys_or.ok()) << keys_or.status();
  const FHEKeyPair& keys = *keys_or;

  auto bob_id_or = RotatingPolynomialIdentity::Create("bob-privacy-seed");
  ASSERT_TRUE(bob_id_or.ok());
  const Polynomial p_bob = bob_id_or->GetIdentityForEpoch(77);
  const Polynomial msg = Polynomial::Encode({72, 101, 108, 108, 111}).value();

  // Encrypting the same P_bob twice yields distinct serialized ciphertexts.
  auto bob_ct1 = EncryptedPolynomial::Encrypt(p_bob, keys.public_key, ctx);
  auto bob_ct2 = EncryptedPolynomial::Encrypt(p_bob, keys.public_key, ctx);
  ASSERT_TRUE(bob_ct1.ok() && bob_ct2.ok());

  auto bob_ser1 = bob_ct1->Serialize(ctx);
  auto bob_ser2 = bob_ct2->Serialize(ctx);
  ASSERT_TRUE(bob_ser1.ok() && bob_ser2.ok());
  EXPECT_NE(*bob_ser1, *bob_ser2);

  // Encrypting the same message twice yields distinct serialized ciphertexts.
  auto msg_ct1 = EncryptedPolynomial::Encrypt(msg, keys.public_key, ctx);
  auto msg_ct2 = EncryptedPolynomial::Encrypt(msg, keys.public_key, ctx);
  ASSERT_TRUE(msg_ct1.ok() && msg_ct2.ok());

  auto msg_ser1 = msg_ct1->Serialize(ctx);
  auto msg_ser2 = msg_ct2->Serialize(ctx);
  ASSERT_TRUE(msg_ser1.ok() && msg_ser2.ok());
  EXPECT_NE(*msg_ser1, *msg_ser2);

  // All ciphertexts decrypt to their respective exact plaintexts.
  EXPECT_EQ(bob_ct1->Decrypt(keys.private_key, ctx).value(), p_bob);
  EXPECT_EQ(bob_ct2->Decrypt(keys.private_key, ctx).value(), p_bob);
  EXPECT_EQ(msg_ct1->Decrypt(keys.private_key, ctx).value(), msg);
  EXPECT_EQ(msg_ct2->Decrypt(keys.private_key, ctx).value(), msg);
}

TEST(PrivacyAnalysisTest, CrossEpochAndRatchetUnlinkability) {
  auto id_or = RotatingPolynomialIdentity::Create("cross-epoch-privacy-seed");
  ASSERT_TRUE(id_or.ok());
  const auto& id = *id_or;

  std::vector<int64_t> epoch_a;
  std::vector<int64_t> epoch_b;
  epoch_a.reserve(16 * RingParams::kDegree);
  epoch_b.reserve(16 * RingParams::kDegree);

  for (int64_t e = 500; e < 516; ++e) {
    const Polynomial p1 = id.GetIdentityForEpoch(e);
    const Polynomial p2 = id.GetIdentityForEpoch(e + 1);
    EXPECT_NE(p1, p2);

    const double pair_r =
        ComputePearsonCorrelation(p1.coefficients(), p2.coefficients());
    EXPECT_LT(std::abs(pair_r), 0.35);

    const auto& c1 = p1.coefficients();
    const auto& c2 = p2.coefficients();
    epoch_a.insert(epoch_a.end(), c1.begin(), c1.end());
    epoch_b.insert(epoch_b.end(), c2.begin(), c2.end());
  }
  EXPECT_LT(std::abs(ComputePearsonCorrelation(epoch_a, epoch_b)), 0.15);

  // Forward ratcheting also breaks cross-epoch linkage.
  auto ratcheted_or = id.Ratchet();
  ASSERT_TRUE(ratcheted_or.ok());
  std::vector<int64_t> pre_ratchet;
  std::vector<int64_t> post_ratchet;
  for (int64_t e = 0; e < 8; ++e) {
    const Polynomial p_pre = id.GetIdentityForEpoch(e);
    const Polynomial p_post = ratcheted_or->GetIdentityForEpoch(e);
    EXPECT_NE(p_pre, p_post);
    pre_ratchet.insert(pre_ratchet.end(), p_pre.coefficients().begin(),
                       p_pre.coefficients().end());
    post_ratchet.insert(post_ratchet.end(), p_post.coefficients().begin(),
                        p_post.coefficients().end());
  }
  EXPECT_LT(std::abs(ComputePearsonCorrelation(pre_ratchet, post_ratchet)),
            0.2);
}

TEST(PrivacyAnalysisTest, PIRQuerySelectorsAreIndistinguishableAcrossBuckets) {
  auto pir_ctx_or = FHEContext::CreateWithDepth(1);
  ASSERT_TRUE(pir_ctx_or.ok()) << pir_ctx_or.status();
  const FHEContext& pir_ctx = *pir_ctx_or;

  auto pir_keys_or = pir_ctx.GenerateKeyPair();
  ASSERT_TRUE(pir_keys_or.ok()) << pir_keys_or.status();
  const FHEKeyPair& pir_keys = *pir_keys_or;

  constexpr int64_t kNumBuckets = 4;
  auto q0_or =
      PIRClient::GenerateQuery(0, kNumBuckets, pir_keys.public_key, pir_ctx);
  auto q1_or =
      PIRClient::GenerateQuery(1, kNumBuckets, pir_keys.public_key, pir_ctx);
  ASSERT_TRUE(q0_or.ok() && q1_or.ok());

  EXPECT_EQ(q0_or->num_buckets, q1_or->num_buckets);
  ASSERT_EQ(q0_or->selectors.size(), static_cast<size_t>(kNumBuckets));
  ASSERT_EQ(q1_or->selectors.size(), static_cast<size_t>(kNumBuckets));

  std::set<std::string> all_serialized_selectors;
  size_t expected_size = 0;
  for (int64_t b = 0; b < kNumBuckets; ++b) {
    auto s0_or = q0_or->selectors[static_cast<size_t>(b)].Serialize(pir_ctx);
    auto s1_or = q1_or->selectors[static_cast<size_t>(b)].Serialize(pir_ctx);
    ASSERT_TRUE(s0_or.ok() && s1_or.ok());

    EXPECT_FALSE(s0_or->empty());
    EXPECT_NE(*s0_or, *s1_or);
    if (b == 0) {
      expected_size = s0_or->size();
    }
    // Identical OpenFHE ciphertext structure/byte length across 0 and 1 selectors.
    EXPECT_NEAR(static_cast<double>(s0_or->size()),
                static_cast<double>(expected_size), 64.0);
    EXPECT_NEAR(static_cast<double>(s1_or->size()),
                static_cast<double>(expected_size), 64.0);

    all_serialized_selectors.insert(*s0_or);
    all_serialized_selectors.insert(*s1_or);
  }
  EXPECT_EQ(all_serialized_selectors.size(),
            static_cast<size_t>(2 * kNumBuckets));
}

TEST(PrivacyAnalysisTest, KAnonymityOverlapAndCoverTrafficIndistinguishability) {
  constexpr int64_t kNumBuckets = 4;
  constexpr int kMinK = 3;

  // Select rotating identities covering 2 buckets with kMinK users each,
  // plus 1 outlier identity in another bucket.
  std::unordered_map<int64_t, std::vector<Polynomial>> buckets;
  for (int i = 0;
       buckets[0].size() < kMinK || buckets[1].size() < kMinK ||
       buckets[2].empty();
       ++i) {
    auto id_or =
        RotatingPolynomialIdentity::Create("user-seed-" + std::to_string(i));
    ASSERT_TRUE(id_or.ok());
    const Polynomial poly = id_or->GetIdentityForEpoch(10);
    auto b_or = AnonymitySet::ComputeBucket(poly, kNumBuckets);
    ASSERT_TRUE(b_or.ok());
    if (*b_or == 0 && buckets[0].size() < kMinK) {
      buckets[0].push_back(poly);
    } else if (*b_or == 1 && buckets[1].size() < kMinK) {
      buckets[1].push_back(poly);
    } else if (*b_or == 2 && buckets[2].empty()) {
      buckets[2].push_back(poly);
    }
  }

  std::vector<Polynomial> k_anon_cohort;
  k_anon_cohort.insert(k_anon_cohort.end(), buckets[0].begin(), buckets[0].end());
  k_anon_cohort.insert(k_anon_cohort.end(), buckets[1].begin(), buckets[1].end());
  EXPECT_TRUE(AnonymitySet::VerifyKOverlap(k_anon_cohort, kNumBuckets, kMinK));
  EXPECT_FALSE(
      AnonymitySet::VerifyKOverlap(k_anon_cohort, kNumBuckets, kMinK + 1));

  k_anon_cohort.push_back(buckets[2][0]);
  EXPECT_FALSE(AnonymitySet::VerifyKOverlap(k_anon_cohort, kNumBuckets, 2));

  // Verify cover traffic is IND-CPA randomized and structurally indistinguishable
  // from a real encrypted message.
  auto ctx_or = FHEContext::Create();
  ASSERT_TRUE(ctx_or.ok());
  const FHEContext& ctx = *ctx_or;
  auto keys_or = ctx.GenerateKeyPair();
  ASSERT_TRUE(keys_or.ok());
  const FHEKeyPair& keys = *keys_or;

  const Polynomial real_msg = Polynomial::Encode({72, 101, 108, 108, 111}).value();
  auto real_ct_or = EncryptedPolynomial::Encrypt(real_msg, keys.public_key, ctx);
  ASSERT_TRUE(real_ct_or.ok());
  auto real_ser_or = real_ct_or->Serialize(ctx);
  ASSERT_TRUE(real_ser_or.ok());

  auto cover_or = AnonymitySet::GenerateCoverTraffic(0, 4, keys.public_key, ctx);
  ASSERT_TRUE(cover_or.ok());
  ASSERT_EQ(cover_or->size(), 4U);

  std::set<std::string> ciphertexts;
  ciphertexts.insert(*real_ser_or);
  const Polynomial zero_poly;
  for (const EncryptedPolynomial& cover_ct : *cover_or) {
    auto cover_ser_or = cover_ct.Serialize(ctx);
    ASSERT_TRUE(cover_ser_or.ok());
    EXPECT_NEAR(static_cast<double>(cover_ser_or->size()),
                static_cast<double>(real_ser_or->size()), 64.0);
    ciphertexts.insert(*cover_ser_or);

    auto dec_or = cover_ct.Decrypt(keys.private_key, ctx);
    ASSERT_TRUE(dec_or.ok());
    EXPECT_EQ(*dec_or, zero_poly);
  }
  EXPECT_EQ(ciphertexts.size(), 5U);
}

}  // namespace
}  // namespace f2chat
