// test/network/patch_test.cc
#include "lib/network/patch.h"

#include <cstdint>
#include <memory>
#include <vector>

#include "absl/status/status.h"
#include "lib/crypto/encrypted_polynomial.h"
#include "lib/crypto/fhe_context.h"
#include "lib/crypto/polynomial.h"
#include "lib/crypto/routing_polynomial.h"
#include <gtest/gtest.h>

namespace f2chat {
namespace {

Polynomial MakeTestPoly(int seed) {
  std::vector<int64_t> coeffs(RingParams::kDegree);
  for (int i = 0; i < RingParams::kDegree; ++i) {
    coeffs[i] = (seed * 97 + i * 211 + 11) % RingParams::kModulus;
  }
  return Polynomial(coeffs);
}

class PatchTest : public ::testing::Test {
 protected:
  void SetUp() override {
    auto ctx0_or = FHEContext::Create();
    ASSERT_TRUE(ctx0_or.ok()) << ctx0_or.status();
    ctx_d0_ = std::make_unique<FHEContext>(std::move(ctx0_or.value()));

    auto keys0_or = ctx_d0_->GenerateKeyPair();
    ASSERT_TRUE(keys0_or.ok()) << keys0_or.status();
    keys_d0_ = std::move(keys0_or.value());
  }

  std::unique_ptr<FHEContext> ctx_d0_;
  FHEKeyPair keys_d0_;
};

TEST_F(PatchTest, CreateAndAccessors) {
  RoutingWeights id_weights =
      RoutingPolynomial::CreateIdentityWeights(3, RingParams::kNumCharacters);
  Patch patch = Patch::Create("us-east", id_weights);

  EXPECT_EQ(patch.patch_id(), "us-east");
  EXPECT_EQ(patch.weights().num_positions(), 3);
  EXPECT_EQ(patch.weights().num_characters(), RingParams::kNumCharacters);
  for (int p = 0; p < 3; ++p) {
    for (int j = 0; j < RingParams::kNumCharacters; ++j) {
      EXPECT_DOUBLE_EQ(patch.weights().weights[p][j], 1.0);
    }
  }
}

TEST_F(PatchTest, ApplyLocalRoutingAndUpdateWeights) {
  RoutingWeights id_weights =
      RoutingPolynomial::CreateIdentityWeights(2, RingParams::kNumCharacters);
  Patch patch = Patch::Create("eu-west", id_weights);

  Polynomial input = MakeTestPoly(4);
  EXPECT_EQ(patch.ApplyLocalRouting(input), input);

  // Update to position-dependent custom weights.
  RoutingWeights custom;
  custom.weights.assign(2, std::vector<double>(RingParams::kNumCharacters, 0.0));
  for (int p = 0; p < 2; ++p) {
    for (int j = 0; j < RingParams::kNumCharacters; ++j) {
      custom.weights[p][j] = static_cast<double>((p + 1) * (j + 1));
    }
  }
  patch.UpdateWeights(custom);
  EXPECT_EQ(patch.weights().num_positions(), 2);
  EXPECT_DOUBLE_EQ(patch.weights().weights[1][2], 6.0);

  Polynomial expected = RoutingPolynomial::ApplyRoutingWeights(input, custom);
  EXPECT_EQ(patch.ApplyLocalRouting(input), expected);
  EXPECT_NE(patch.ApplyLocalRouting(input), input);
}

TEST_F(PatchTest, ProjectToCharactersMatchesPolynomialAndReconstructs) {
  RoutingWeights id_weights =
      RoutingPolynomial::CreateIdentityWeights(1, RingParams::kNumCharacters);
  Patch patch = Patch::Create("ap-south", id_weights);

  Polynomial poly = MakeTestPoly(9);
  auto projs = patch.ProjectToCharacters(poly);
  auto direct_projs = poly.ProjectToAllCharacters();

  ASSERT_EQ(projs.size(), static_cast<size_t>(RingParams::kNumCharacters));
  EXPECT_EQ(projs, direct_projs);

  Polynomial sum;
  for (const auto& proj : projs) {
    sum = sum.Add(proj);
  }
  EXPECT_EQ(sum, poly);
}

TEST_F(PatchTest, ApplyLocalRoutingFHEUniformDepth0) {
  RoutingWeights uniform;
  uniform.weights.assign(
      2, std::vector<double>(RingParams::kNumCharacters, 0.0));
  for (int p = 0; p < 2; ++p) {
    for (int j = 0; j < RingParams::kNumCharacters; ++j) {
      uniform.weights[p][j] = static_cast<double>((j % 3) + 1);
    }
  }
  Patch patch = Patch::Create("uniform-patch", uniform);

  Polynomial input = MakeTestPoly(15);
  Polynomial pt_routed = patch.ApplyLocalRouting(input);

  auto enc_input =
      EncryptedPolynomial::Encrypt(input, keys_d0_.public_key, *ctx_d0_);
  ASSERT_TRUE(enc_input.ok());

  auto enc_routed = patch.ApplyLocalRoutingFHE(*enc_input, *ctx_d0_);
  ASSERT_TRUE(enc_routed.ok()) << enc_routed.status();

  auto dec_routed = enc_routed->Decrypt(keys_d0_.private_key, *ctx_d0_);
  ASSERT_TRUE(dec_routed.ok());

  const auto dec_coeffs = dec_routed->Decode();
  const auto pt_coeffs = pt_routed.Decode();
  const int non_wrap_limit = RingParams::kDegree - RingParams::kNumCharacters;
  for (int s = 0; s < non_wrap_limit; ++s) {
    EXPECT_EQ(dec_coeffs[s], pt_coeffs[s])
        << "ApplyLocalRoutingFHE uniform mismatch at slot " << s;
  }
}

TEST_F(PatchTest, ApplyLocalRoutingFHEPositionDependentDepth1) {
  RoutingWeights pos_weights;
  pos_weights.weights.assign(
      2, std::vector<double>(RingParams::kNumCharacters, 0.0));
  for (int p = 0; p < 2; ++p) {
    for (int j = 0; j < RingParams::kNumCharacters; ++j) {
      pos_weights.weights[p][j] = static_cast<double>((p + 1) * (j + 2));
    }
  }
  Patch patch = Patch::Create("pos-patch", pos_weights);
  Polynomial input = MakeTestPoly(22);
  Polynomial pt_routed = patch.ApplyLocalRouting(input);

  // Depth-0 must reject position-dependent FHE routing.
  auto enc_d0 =
      EncryptedPolynomial::Encrypt(input, keys_d0_.public_key, *ctx_d0_);
  ASSERT_TRUE(enc_d0.ok());
  auto fail_d0 = patch.ApplyLocalRoutingFHE(*enc_d0, *ctx_d0_);
  EXPECT_FALSE(fail_d0.ok());
  EXPECT_EQ(fail_d0.status().code(), absl::StatusCode::kInvalidArgument);

  // Depth-1 succeeds and matches plaintext ApplyLocalRouting.
  auto ctx1_or = FHEContext::CreateWithDepth(1);
  ASSERT_TRUE(ctx1_or.ok()) << ctx1_or.status();
  const auto& ctx1 = ctx1_or.value();
  auto keys1_or = ctx1.GenerateKeyPair();
  ASSERT_TRUE(keys1_or.ok());
  const auto& keys1 = keys1_or.value();

  auto enc_d1 = EncryptedPolynomial::Encrypt(input, keys1.public_key, ctx1);
  ASSERT_TRUE(enc_d1.ok());

  auto enc_routed = patch.ApplyLocalRoutingFHE(*enc_d1, ctx1);
  ASSERT_TRUE(enc_routed.ok()) << enc_routed.status();

  auto dec_routed = enc_routed->Decrypt(keys1.private_key, ctx1);
  ASSERT_TRUE(dec_routed.ok());

  const auto dec_coeffs = dec_routed->Decode();
  const auto pt_coeffs = pt_routed.Decode();
  const int non_wrap_limit = RingParams::kDegree - RingParams::kNumCharacters;
  for (int s = 0; s < non_wrap_limit; ++s) {
    EXPECT_EQ(dec_coeffs[s], pt_coeffs[s])
        << "ApplyLocalRoutingFHE Depth-1 mismatch at slot " << s;
  }
}

TEST_F(PatchTest, ProjectToCharactersFHEMatchesPlaintext) {
  Patch patch = Patch::Create(
      "proj-patch",
      RoutingPolynomial::CreateIdentityWeights(1, RingParams::kNumCharacters));
  Polynomial input = MakeTestPoly(33);

  auto enc_input =
      EncryptedPolynomial::Encrypt(input, keys_d0_.public_key, *ctx_d0_);
  ASSERT_TRUE(enc_input.ok());

  auto enc_projs_or = patch.ProjectToCharactersFHE(*enc_input, *ctx_d0_);
  ASSERT_TRUE(enc_projs_or.ok()) << enc_projs_or.status();
  const auto& enc_projs = enc_projs_or.value();
  ASSERT_EQ(enc_projs.size(), static_cast<size_t>(RingParams::kNumCharacters));

  const auto pt_projs = patch.ProjectToCharacters(input);
  ASSERT_EQ(pt_projs.size(), static_cast<size_t>(RingParams::kNumCharacters));

  const int non_wrap_limit = RingParams::kDegree - RingParams::kNumCharacters;
  std::vector<int64_t> sum_slots(RingParams::kDegree, 0);

  for (int j = 0; j < RingParams::kNumCharacters; ++j) {
    auto dec = enc_projs[j].Decrypt(keys_d0_.private_key, *ctx_d0_);
    ASSERT_TRUE(dec.ok());
    const auto dec_c = dec->Decode();
    const auto pt_c = pt_projs[j].Decode();

    for (int s = 0; s < non_wrap_limit; ++s) {
      EXPECT_EQ(dec_c[s], pt_c[s])
          << "ProjectToCharactersFHE mismatch at j=" << j << ", s=" << s;
    }
    for (int s = 0; s < RingParams::kDegree; ++s) {
      sum_slots[s] = (sum_slots[s] + dec_c[s]) % RingParams::kModulus;
    }
  }

  EXPECT_EQ(Polynomial(sum_slots), input);
}

}  // namespace
}  // namespace f2chat
