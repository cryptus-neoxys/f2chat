// test/network/sheaf_router_test.cc
#include "lib/network/sheaf_router.h"

#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <string>
#include <vector>

#include "absl/status/status.h"
#include "lib/crypto/encrypted_polynomial.h"
#include "lib/crypto/fhe_context.h"
#include "lib/crypto/polynomial.h"
#include "lib/crypto/polynomial_identity.h"
#include "lib/crypto/routing_polynomial.h"
#include "lib/network/gluing.h"
#include "lib/network/patch.h"
#include <gtest/gtest.h>

namespace f2chat {
namespace {

int64_t ModMul(int64_t a, int64_t b, int64_t m) {
  return static_cast<int64_t>((static_cast<__int128>(a) * b) % m);
}

int64_t ModPow(int64_t base, int64_t exp, int64_t m) {
  int64_t res = 1;
  base = ((base % m) + m) % m;
  while (exp > 0) {
    if (exp & 1) res = ModMul(res, base, m);
    base = ModMul(base, base, m);
    exp >>= 1;
  }
  return res;
}

// Constructs a periodic polynomial from character-space coefficients c[0..k-1]
// so that its character projections equal c[j] * omega^(-j*s) mod p without
// centered-residue wraparound in SheafRouter's real-valued least-squares.
Polynomial MakeCharacterPoly(const std::vector<int64_t>& char_coeffs) {
  constexpr int64_t p = RingParams::kModulus;
  constexpr int k = RingParams::kNumCharacters;
  const int64_t omega = ModPow(3, (p - 1) / k, p);
  const int64_t omega_inv = ModPow(omega, p - 2, p);

  std::vector<int64_t> coeffs(RingParams::kDegree, 0);
  for (int s = 0; s < RingParams::kDegree; ++s) {
    const int k_idx = s % k;
    int64_t val = 0;
    for (int j = 0; j < k && j < static_cast<int>(char_coeffs.size()); ++j) {
      int64_t factor = ModPow(omega_inv, static_cast<int64_t>(j) * k_idx, p);
      val = (val + ModMul(((char_coeffs[j] % p) + p) % p, factor, p)) % p;
    }
    coeffs[s] = val;
  }
  return Polynomial(coeffs);
}

Polynomial MakeArbitraryPoly(int seed) {
  std::vector<int64_t> coeffs(RingParams::kDegree);
  for (int i = 0; i < RingParams::kDegree; ++i) {
    coeffs[i] = ((seed + 1) * (i * 131 + 17) + (i * 7)) % RingParams::kModulus;
  }
  return Polynomial(coeffs);
}

std::vector<RoutingExample> MakeFullRankIdentityExamples() {
  constexpr int k = RingParams::kNumCharacters;
  std::vector<RoutingExample> examples;
  examples.reserve(k);
  for (int t = 0; t < k; ++t) {
    std::vector<int64_t> c_src(k, 0);
    std::vector<int64_t> c_dst(k, 0);
    std::vector<int64_t> c_msg(k, 0);
    c_src[t] = 1;
    c_dst[(t + 1) % k] = 1;
    c_msg[(t + 2) % k] = 1;

    Polynomial src = MakeCharacterPoly(c_src);
    Polynomial dst = MakeCharacterPoly(c_dst);
    Polynomial msg = MakeCharacterPoly(c_msg);
    Polynomial expected = RoutingPolynomial::EncodeRoute(src, dst, msg);
    examples.push_back({src, dst, msg, expected});
  }
  return examples;
}

TEST(SheafRouterTest, CreateValidationErrors) {
  RoutingProblem empty_problem;
  auto empty_res = SheafRouter::Create(empty_problem);
  EXPECT_FALSE(empty_res.ok());
  EXPECT_EQ(empty_res.status().code(), absl::StatusCode::kInvalidArgument);

  RoutingProblem null_patch_problem;
  null_patch_problem.patches.push_back(nullptr);
  auto null_res = SheafRouter::Create(null_patch_problem);
  EXPECT_FALSE(null_res.ok());
  EXPECT_EQ(null_res.status().code(), absl::StatusCode::kInvalidArgument);
}

TEST(SheafRouterTest, RouteBeforeLearnFails) {
  auto patch = std::make_shared<Patch>(Patch::Create(
      "p0", RoutingPolynomial::CreateIdentityWeights(1, RingParams::kNumCharacters)));
  RoutingProblem problem;
  problem.patches = {patch};

  auto router_or = SheafRouter::Create(problem);
  ASSERT_TRUE(router_or.ok());

  Polynomial msg = MakeArbitraryPoly(1);
  Polynomial src = MakeArbitraryPoly(2);
  Polynomial dst = MakeArbitraryPoly(3);
  EXPECT_EQ(router_or->Route(msg, src, dst).status().code(),
            absl::StatusCode::kFailedPrecondition);

  auto ctx_or = FHEContext::Create();
  ASSERT_TRUE(ctx_or.ok());
  auto keys_or = ctx_or->GenerateKeyPair();
  ASSERT_TRUE(keys_or.ok());

  auto enc_msg = EncryptedPolynomial::Encrypt(msg, keys_or->public_key, *ctx_or);
  auto enc_src = EncryptedPolynomial::Encrypt(src, keys_or->public_key, *ctx_or);
  auto enc_dst = EncryptedPolynomial::Encrypt(dst, keys_or->public_key, *ctx_or);
  ASSERT_TRUE(enc_msg.ok() && enc_src.ok() && enc_dst.ok());

  EXPECT_EQ(router_or->RouteFHE(*enc_msg, *enc_src, *enc_dst, *ctx_or)
                .status()
                .code(),
            absl::StatusCode::kFailedPrecondition);
}

TEST(SheafRouterTest, LearnRoutingSinglePatchIdentity) {
  auto patch = std::make_shared<Patch>(Patch::Create(
      "single-patch",
      RoutingPolynomial::CreateIdentityWeights(1, RingParams::kNumCharacters)));

  RoutingProblem problem;
  problem.patches = {patch};
  problem.examples = MakeFullRankIdentityExamples();

  auto router_or = SheafRouter::Create(problem);
  ASSERT_TRUE(router_or.ok());
  auto& router = router_or.value();

  auto result_or = router.LearnRouting();
  ASSERT_TRUE(result_or.ok()) << result_or.status();
  const auto& result = result_or.value();

  EXPECT_TRUE(result.success);
  EXPECT_LT(result.obstruction, 1e-6);
  EXPECT_LT(router.VerifyConsistency(result), 1e-6);
  ASSERT_EQ(result.patch_weights.size(), 1U);

  Polynomial msg = MakeArbitraryPoly(10);
  Polynomial src = MakeArbitraryPoly(11);
  Polynomial dst = MakeArbitraryPoly(12);
  auto routed_or = router.Route(msg, src, dst);
  ASSERT_TRUE(routed_or.ok()) << routed_or.status();

  auto extracted_or = RoutingPolynomial::ExtractMessage(*routed_or, dst);
  ASSERT_TRUE(extracted_or.ok());
  EXPECT_EQ(*extracted_or, msg);
}

TEST(SheafRouterTest, LearnRoutingMultiPatchWithContinuityAndPeriodicity) {
  auto p1 = std::make_shared<Patch>(Patch::Create(
      "us-east",
      RoutingPolynomial::CreateIdentityWeights(1, RingParams::kNumCharacters)));
  auto p2 = std::make_shared<Patch>(Patch::Create(
      "eu-west",
      RoutingPolynomial::CreateIdentityWeights(1, RingParams::kNumCharacters)));
  auto p3 = std::make_shared<Patch>(Patch::Create(
      "ap-south",
      RoutingPolynomial::CreateIdentityWeights(1, RingParams::kNumCharacters)));

  Polynomial boundary1 = MakeCharacterPoly({1, 1, 1, 1, 1, 1, 1, 1});
  Polynomial boundary2 = MakeCharacterPoly({1, 1, 0, 0, 0, 0, 0, 0});
  Polynomial boundary3 = MakeCharacterPoly({1, 0, 1, 0, 0, 0, 0, 0});

  RoutingProblem problem;
  problem.patches = {p1, p2, p3};
  problem.gluings = {
      GluingConstraintBuilder::CreateContinuity("us-east", "eu-west", boundary1),
      GluingConstraintBuilder::CreateContinuity("eu-west", "ap-south", boundary2),
      GluingConstraintBuilder::CreatePeriodicity(
          {"us-east", "eu-west", "ap-south"}, boundary3),
  };
  problem.examples = MakeFullRankIdentityExamples();

  auto router_or = SheafRouter::Create(problem);
  ASSERT_TRUE(router_or.ok());
  auto& router = router_or.value();

  auto result_or = router.LearnRouting();
  ASSERT_TRUE(result_or.ok()) << result_or.status();
  const auto& result = result_or.value();

  EXPECT_TRUE(result.success);
  EXPECT_LT(result.obstruction, 1e-6);
  EXPECT_LT(router.VerifyConsistency(result), 1e-6);
  ASSERT_EQ(result.patch_weights.size(), 3U);

  Polynomial msg = MakeArbitraryPoly(40);
  Polynomial src = MakeArbitraryPoly(41);
  Polynomial dst = MakeArbitraryPoly(42);
  auto routed_or = router.Route(msg, src, dst);
  ASSERT_TRUE(routed_or.ok()) << routed_or.status();

  auto extracted_or = RoutingPolynomial::ExtractMessage(*routed_or, dst);
  ASSERT_TRUE(extracted_or.ok());
  EXPECT_EQ(*extracted_or, msg);
}

TEST(SheafRouterTest, DetectsNonZeroObstructionOnContradictoryExamples) {
  auto patch = std::make_shared<Patch>(Patch::Create(
      "contradictory",
      RoutingPolynomial::CreateIdentityWeights(1, RingParams::kNumCharacters)));

  Polynomial src = MakeCharacterPoly({1, 0, 0, 0, 0, 0, 0, 0});
  Polynomial dst = MakeCharacterPoly({0, 1, 0, 0, 0, 0, 0, 0});
  Polynomial msg = MakeCharacterPoly({0, 0, 1, 0, 0, 0, 0, 0});
  Polynomial out1 = RoutingPolynomial::EncodeRoute(src, dst, msg);
  Polynomial out2 = out1.MultiplyScalar(3);

  RoutingProblem problem;
  problem.patches = {patch};
  problem.examples = {
      {src, dst, msg, out1},
      {src, dst, msg, out2},
  };

  auto router_or = SheafRouter::Create(problem);
  ASSERT_TRUE(router_or.ok());

  auto result_or = router_or->LearnRouting();
  ASSERT_TRUE(result_or.ok()) << result_or.status();
  EXPECT_FALSE(result_or->success);
  EXPECT_GT(result_or->obstruction, 1.0);
  EXPECT_GT(router_or->VerifyConsistency(*result_or), 1.0);
}

TEST(SheafRouterTest, DetectsNonZeroObstructionOnContradictoryGluings) {
  auto p1 = std::make_shared<Patch>(Patch::Create(
      "p1",
      RoutingPolynomial::CreateIdentityWeights(1, RingParams::kNumCharacters)));
  auto p2 = std::make_shared<Patch>(Patch::Create(
      "p2",
      RoutingPolynomial::CreateIdentityWeights(1, RingParams::kNumCharacters)));

  // Example demands phi(boundary) = 2 * boundary, while continuity gluing
  // demands phi_p1(boundary) = boundary and phi_p1(boundary) = phi_p2(boundary).
  Polynomial zero_poly;
  Polynomial boundary = MakeCharacterPoly({1, 0, 1, 0, 0, 0, 0, 0});

  RoutingProblem problem;
  problem.patches = {p1, p2};
  problem.examples = {
      {zero_poly, zero_poly, boundary, boundary.MultiplyScalar(2)},
  };
  problem.gluings = {
      GluingConstraintBuilder::CreateContinuity("p1", "p2", boundary),
  };

  auto router_or = SheafRouter::Create(problem);
  ASSERT_TRUE(router_or.ok());

  auto result_or = router_or->LearnRouting();
  ASSERT_TRUE(result_or.ok()) << result_or.status();
  EXPECT_FALSE(result_or->success);
  EXPECT_GT(result_or->obstruction, 1.0);

  // Unknown patch in gluing constraint must fail with InvalidArgumentError.
  RoutingProblem unknown_patch_problem;
  unknown_patch_problem.patches = {p1};
  unknown_patch_problem.gluings = {
      GluingConstraintBuilder::CreateContinuity("p1", "nonexistent", boundary),
  };
  auto bad_router = SheafRouter::Create(unknown_patch_problem);
  ASSERT_TRUE(bad_router.ok());
  EXPECT_EQ(bad_router->LearnRouting().status().code(),
            absl::StatusCode::kInvalidArgument);
}

TEST(SheafRouterTest, RouteFHEMatchesPlaintextWithZeroServerDecryption) {
  auto p1 = std::make_shared<Patch>(Patch::Create(
      "us-east",
      RoutingPolynomial::CreateIdentityWeights(1, RingParams::kNumCharacters)));
  auto p2 = std::make_shared<Patch>(Patch::Create(
      "eu-west",
      RoutingPolynomial::CreateIdentityWeights(1, RingParams::kNumCharacters)));
  auto p3 = std::make_shared<Patch>(Patch::Create(
      "ap-south",
      RoutingPolynomial::CreateIdentityWeights(1, RingParams::kNumCharacters)));

  Polynomial boundary1 = MakeCharacterPoly({1, 1, 1, 1, 1, 1, 1, 1});
  Polynomial boundary2 = MakeCharacterPoly({1, 0, 1, 0, 0, 0, 0, 0});

  RoutingProblem problem;
  problem.patches = {p1, p2, p3};
  problem.gluings = {
      GluingConstraintBuilder::CreateContinuity("us-east", "eu-west", boundary1),
      GluingConstraintBuilder::CreatePeriodicity(
          {"us-east", "eu-west", "ap-south"}, boundary2),
  };
  problem.examples = MakeFullRankIdentityExamples();

  auto router_or = SheafRouter::Create(problem);
  ASSERT_TRUE(router_or.ok());
  auto& router = router_or.value();

  auto learn_or = router.LearnRouting();
  ASSERT_TRUE(learn_or.ok()) << learn_or.status();
  ASSERT_TRUE(learn_or->success);
  ASSERT_LT(learn_or->obstruction, 1e-6);

  Polynomial msg = MakeArbitraryPoly(50);
  Polynomial src = MakeArbitraryPoly(51);
  Polynomial dst = MakeArbitraryPoly(52);

  auto pt_routed_or = router.Route(msg, src, dst);
  ASSERT_TRUE(pt_routed_or.ok()) << pt_routed_or.status();

  // Client generates keys and encrypts; server (SheafRouter::RouteFHE) receives
  // only ciphertexts and public FHEContext — zero PrivateKey access on server.
  auto ctx_or = FHEContext::Create();
  ASSERT_TRUE(ctx_or.ok()) << ctx_or.status();
  const auto& fhe_ctx = ctx_or.value();

  auto keys_or = fhe_ctx.GenerateKeyPair();
  ASSERT_TRUE(keys_or.ok()) << keys_or.status();
  const auto& keys = keys_or.value();

  auto enc_msg = EncryptedPolynomial::Encrypt(msg, keys.public_key, fhe_ctx);
  auto enc_src = EncryptedPolynomial::Encrypt(src, keys.public_key, fhe_ctx);
  auto enc_dst = EncryptedPolynomial::Encrypt(dst, keys.public_key, fhe_ctx);
  ASSERT_TRUE(enc_msg.ok() && enc_src.ok() && enc_dst.ok());

  auto enc_routed_or = router.RouteFHE(*enc_msg, *enc_src, *enc_dst, fhe_ctx);
  ASSERT_TRUE(enc_routed_or.ok()) << enc_routed_or.status();

  // Client decrypts and verifies exact match with plaintext Route() result.
  auto dec_routed_or = enc_routed_or->Decrypt(keys.private_key, fhe_ctx);
  ASSERT_TRUE(dec_routed_or.ok()) << dec_routed_or.status();
  EXPECT_EQ(*dec_routed_or, *pt_routed_or);

  // Client homomorphically extracts message and verifies exact recovery.
  auto enc_extracted = RoutingPolynomial::HomomorphicExtractMessage(
      *enc_routed_or, *enc_dst, fhe_ctx);
  ASSERT_TRUE(enc_extracted.ok());
  auto dec_extracted = enc_extracted->Decrypt(keys.private_key, fhe_ctx);
  ASSERT_TRUE(dec_extracted.ok());
  EXPECT_EQ(*dec_extracted, msg);
}

TEST(SheafRouterTest, RouteAndRouteFHEFailWhenLearningFailed) {
  auto patch = std::make_shared<Patch>(Patch::Create(
      "contradictory",
      RoutingPolynomial::CreateIdentityWeights(1, RingParams::kNumCharacters)));

  Polynomial src = MakeCharacterPoly({1, 0, 0, 0, 0, 0, 0, 0});
  Polynomial dst = MakeCharacterPoly({0, 1, 0, 0, 0, 0, 0, 0});
  Polynomial msg = MakeCharacterPoly({0, 0, 1, 0, 0, 0, 0, 0});
  Polynomial out1 = RoutingPolynomial::EncodeRoute(src, dst, msg);
  Polynomial out2 = out1.MultiplyScalar(3);

  RoutingProblem problem;
  problem.patches = {patch};
  problem.examples = {
      {src, dst, msg, out1},
      {src, dst, msg, out2},
  };

  auto router_or = SheafRouter::Create(problem);
  ASSERT_TRUE(router_or.ok());
  auto learn_or = router_or->LearnRouting();
  ASSERT_TRUE(learn_or.ok()) << learn_or.status();
  ASSERT_FALSE(learn_or->success);

  // Route and RouteFHE must reject calls when learning did not succeed.
  auto pt_route = router_or->Route(msg, src, dst);
  EXPECT_FALSE(pt_route.ok());
  EXPECT_EQ(pt_route.status().code(), absl::StatusCode::kFailedPrecondition);

  auto ctx_or = FHEContext::Create();
  ASSERT_TRUE(ctx_or.ok());
  auto keys_or = ctx_or->GenerateKeyPair();
  ASSERT_TRUE(keys_or.ok());
  auto enc_msg = EncryptedPolynomial::Encrypt(msg, keys_or->public_key, *ctx_or);
  auto enc_src = EncryptedPolynomial::Encrypt(src, keys_or->public_key, *ctx_or);
  auto enc_dst = EncryptedPolynomial::Encrypt(dst, keys_or->public_key, *ctx_or);
  ASSERT_TRUE(enc_msg.ok() && enc_src.ok() && enc_dst.ok());

  auto fhe_route = router_or->RouteFHE(*enc_msg, *enc_src, *enc_dst, *ctx_or);
  EXPECT_FALSE(fhe_route.ok());
  EXPECT_EQ(fhe_route.status().code(), absl::StatusCode::kFailedPrecondition);
}

TEST(SheafRouterTest, RouteFHENonIdentityCharacterWeightedDepth0) {
  constexpr int k = RingParams::kNumCharacters;
  RoutingWeights target_weights;
  target_weights.weights.assign(1, std::vector<double>(k, 0.0));
  for (int j = 0; j < k; ++j) {
    target_weights.weights[0][j] =
        (j % 2 == 0) ? static_cast<double>(j + 2) : -static_cast<double>(j + 1);
  }

  std::vector<RoutingExample> examples;
  examples.reserve(k);
  for (int t = 0; t < k; ++t) {
    std::vector<int64_t> c_zero(k, 0);
    std::vector<int64_t> c_dst(k, 0);
    std::vector<int64_t> c_msg(k, 0);
    c_dst[t] = 1;
    c_msg[t] = 2;
    Polynomial src = MakeCharacterPoly(c_zero);
    Polynomial dst = MakeCharacterPoly(c_dst);
    Polynomial msg = MakeCharacterPoly(c_msg);
    Polynomial routed = RoutingPolynomial::EncodeRoute(src, dst, msg);
    Polynomial expected =
        RoutingPolynomial::ApplyRoutingWeights(routed, target_weights);
    examples.push_back({src, dst, msg, expected});
  }

  auto patch = std::make_shared<Patch>(Patch::Create(
      "char-weighted",
      RoutingPolynomial::CreateIdentityWeights(1, k)));
  RoutingProblem problem;
  problem.patches = {patch};
  problem.examples = examples;

  auto router_or = SheafRouter::Create(problem);
  ASSERT_TRUE(router_or.ok());
  auto learn_or = router_or->LearnRouting();
  ASSERT_TRUE(learn_or.ok()) << learn_or.status();
  EXPECT_TRUE(learn_or->success);
  EXPECT_LT(learn_or->obstruction, 1e-6);
  ASSERT_EQ(learn_or->patch_weights.size(), 1U);
  for (int j = 0; j < k; ++j) {
    EXPECT_NEAR(learn_or->patch_weights[0].weights[0][j],
                target_weights.weights[0][j], 1e-6);
  }

  const Polynomial msg = MakeArbitraryPoly(61);
  const Polynomial src = MakeArbitraryPoly(62);
  const Polynomial dst = MakeArbitraryPoly(63);
  auto pt_routed_or = router_or->Route(msg, src, dst);
  ASSERT_TRUE(pt_routed_or.ok()) << pt_routed_or.status();
  EXPECT_EQ(*pt_routed_or,
            RoutingPolynomial::ApplyRoutingWeights(
                RoutingPolynomial::EncodeRoute(src, dst, msg), target_weights));

  auto ctx_or = FHEContext::Create();
  ASSERT_TRUE(ctx_or.ok());
  auto keys_or = ctx_or->GenerateKeyPair();
  ASSERT_TRUE(keys_or.ok());
  auto enc_msg = EncryptedPolynomial::Encrypt(msg, keys_or->public_key, *ctx_or);
  auto enc_src = EncryptedPolynomial::Encrypt(src, keys_or->public_key, *ctx_or);
  auto enc_dst = EncryptedPolynomial::Encrypt(dst, keys_or->public_key, *ctx_or);
  ASSERT_TRUE(enc_msg.ok() && enc_src.ok() && enc_dst.ok());

  auto enc_routed_or =
      router_or->RouteFHE(*enc_msg, *enc_src, *enc_dst, *ctx_or);
  ASSERT_TRUE(enc_routed_or.ok()) << enc_routed_or.status();

  auto dec_or = enc_routed_or->Decrypt(keys_or->private_key, *ctx_or);
  ASSERT_TRUE(dec_or.ok());
  EXPECT_EQ(*dec_or, *pt_routed_or);
}

TEST(SheafRouterTest, RouteFHEDepth1PositionDependentLearning) {
  constexpr int k = RingParams::kNumCharacters;
  constexpr int kNumPositions = 2;
  RoutingWeights target_weights;
  target_weights.weights.assign(kNumPositions, std::vector<double>(k, 0.0));
  for (int j = 0; j < k; ++j) {
    target_weights.weights[0][j] = static_cast<double>(j + 1);
    target_weights.weights[1][j] = static_cast<double>(2 * j + 3);
  }

  std::vector<RoutingExample> examples;
  examples.reserve(k);
  for (int t = 0; t < k; ++t) {
    std::vector<int64_t> c_zero(k, 0);
    std::vector<int64_t> c_dst(k, 0);
    std::vector<int64_t> c_msg(k, 0);
    c_dst[t] = 1;
    c_msg[t] = 1;
    Polynomial src = MakeCharacterPoly(c_zero);
    Polynomial dst = MakeCharacterPoly(c_dst);
    Polynomial msg = MakeCharacterPoly(c_msg);
    Polynomial routed = RoutingPolynomial::EncodeRoute(src, dst, msg);
    Polynomial expected =
        RoutingPolynomial::ApplyRoutingWeights(routed, target_weights);
    examples.push_back({src, dst, msg, expected});
  }

  auto patch = std::make_shared<Patch>(Patch::Create(
      "pos-dependent",
      RoutingPolynomial::CreateIdentityWeights(kNumPositions, k)));
  RoutingProblem problem;
  problem.patches = {patch};
  problem.examples = examples;

  auto router_or = SheafRouter::Create(problem);
  ASSERT_TRUE(router_or.ok());
  auto learn_or = router_or->LearnRouting();
  ASSERT_TRUE(learn_or.ok()) << learn_or.status();
  EXPECT_TRUE(learn_or->success);
  EXPECT_LT(learn_or->obstruction, 1e-6);
  ASSERT_EQ(learn_or->patch_weights.size(), 1U);
  for (int p = 0; p < kNumPositions; ++p) {
    for (int j = 0; j < k; ++j) {
      EXPECT_NEAR(learn_or->patch_weights[0].weights[p][j],
                  target_weights.weights[p][j], 1e-6);
    }
  }

  const Polynomial msg = MakeArbitraryPoly(71);
  const Polynomial src = MakeArbitraryPoly(72);
  const Polynomial dst = MakeArbitraryPoly(73);
  auto pt_routed_or = router_or->Route(msg, src, dst);
  ASSERT_TRUE(pt_routed_or.ok()) << pt_routed_or.status();
  EXPECT_EQ(*pt_routed_or,
            RoutingPolynomial::ApplyRoutingWeights(
                RoutingPolynomial::EncodeRoute(src, dst, msg), target_weights));

  // Depth-0 context must reject position-dependent RouteFHE.
  auto ctx0_or = FHEContext::Create();
  ASSERT_TRUE(ctx0_or.ok());
  auto keys0_or = ctx0_or->GenerateKeyPair();
  ASSERT_TRUE(keys0_or.ok());
  auto enc0_msg = EncryptedPolynomial::Encrypt(msg, keys0_or->public_key, *ctx0_or);
  auto enc0_src = EncryptedPolynomial::Encrypt(src, keys0_or->public_key, *ctx0_or);
  auto enc0_dst = EncryptedPolynomial::Encrypt(dst, keys0_or->public_key, *ctx0_or);
  ASSERT_TRUE(enc0_msg.ok() && enc0_src.ok() && enc0_dst.ok());
  EXPECT_EQ(router_or->RouteFHE(*enc0_msg, *enc0_src, *enc0_dst, *ctx0_or)
                .status()
                .code(),
            absl::StatusCode::kInvalidArgument);

  // Depth-1 context must succeed and match plaintext Route.
  auto ctx1_or = FHEContext::CreateWithDepth(1);
  ASSERT_TRUE(ctx1_or.ok()) << ctx1_or.status();
  auto keys1_or = ctx1_or->GenerateKeyPair();
  ASSERT_TRUE(keys1_or.ok());
  auto enc1_msg = EncryptedPolynomial::Encrypt(msg, keys1_or->public_key, *ctx1_or);
  auto enc1_src = EncryptedPolynomial::Encrypt(src, keys1_or->public_key, *ctx1_or);
  auto enc1_dst = EncryptedPolynomial::Encrypt(dst, keys1_or->public_key, *ctx1_or);
  ASSERT_TRUE(enc1_msg.ok() && enc1_src.ok() && enc1_dst.ok());

  auto enc_routed_or =
      router_or->RouteFHE(*enc1_msg, *enc1_src, *enc1_dst, *ctx1_or);
  ASSERT_TRUE(enc_routed_or.ok()) << enc_routed_or.status();

  auto dec_or = enc_routed_or->Decrypt(keys1_or->private_key, *ctx1_or);
  ASSERT_TRUE(dec_or.ok());
  EXPECT_EQ(*dec_or, *pt_routed_or);
}

TEST(SheafRouterTest, LearnRoutingArbitraryRotatingIdentitiesWithModPWraparound) {
  constexpr int64_t p = RingParams::kModulus;
  constexpr int k = RingParams::kNumCharacters;
  auto patch = std::make_shared<Patch>(Patch::Create(
      "modp-wrap", RoutingPolynomial::CreateIdentityWeights(1, k)));

  std::vector<RoutingExample> examples;
  bool observed_wraparound = false;
  for (int t = 0; t < 16; ++t) {
    auto id_src = RotatingPolynomialIdentity::Create(
        "wrap-src-" + std::to_string(t));
    auto id_dst = RotatingPolynomialIdentity::Create(
        "wrap-dst-" + std::to_string(t));
    auto id_msg = RotatingPolynomialIdentity::Create(
        "wrap-msg-" + std::to_string(t));
    ASSERT_TRUE(id_src.ok() && id_dst.ok() && id_msg.ok());

    const Polynomial src = id_src->GetIdentityForEpoch(100 + t);
    const Polynomial dst = id_dst->GetIdentityForEpoch(200 + t);
    const Polynomial msg = id_msg->GetIdentityForEpoch(300 + t);
    const Polynomial expected = RoutingPolynomial::EncodeRoute(src, dst, msg);

    const auto projs = expected.ProjectToAllCharacters();
    for (int s = 0; s < RingParams::kDegree && !observed_wraparound; ++s) {
      int64_t centered_sum = 0;
      for (int j = 0; j < k; ++j) {
        int64_t v = projs[j].coefficients()[s];
        if (v > p / 2) v -= p;
        centered_sum += v;
      }
      if (std::abs(centered_sum) > p / 2) {
        observed_wraparound = true;
      }
    }
    examples.push_back({src, dst, msg, expected});
  }
  ASSERT_TRUE(observed_wraparound);

  RoutingProblem problem;
  problem.patches = {patch};
  problem.examples = examples;

  auto router_or = SheafRouter::Create(problem);
  ASSERT_TRUE(router_or.ok());
  auto learn_or = router_or->LearnRouting();
  ASSERT_TRUE(learn_or.ok()) << learn_or.status();
  EXPECT_TRUE(learn_or->success);
  EXPECT_LT(learn_or->obstruction, 1e-6);
  EXPECT_LT(router_or->VerifyConsistency(*learn_or), 1e-6);

  auto test_id = RotatingPolynomialIdentity::Create("wrap-eval-seed");
  ASSERT_TRUE(test_id.ok());
  const Polynomial src = test_id->GetIdentityForEpoch(1);
  const Polynomial dst = test_id->GetIdentityForEpoch(2);
  const Polynomial msg = test_id->GetIdentityForEpoch(3);
  auto routed_or = router_or->Route(msg, src, dst);
  ASSERT_TRUE(routed_or.ok()) << routed_or.status();
  auto extracted_or = RoutingPolynomial::ExtractMessage(*routed_or, dst);
  ASSERT_TRUE(extracted_or.ok());
  EXPECT_EQ(*extracted_or, msg);
}

TEST(SheafRouterTest, RouteFHERejectsDepth1WithMultipleNonUniformPatches) {
  constexpr int k = RingParams::kNumCharacters;
  constexpr int kNumPositions = 2;

  // Idempotent non-uniform operator (T^2 = T):
  // - Keeps character 0 unchanged across both positions (w[0][0] = w[1][0] = 1)
  // - Maps the alternating character k/2 ([1, -1, 1, -1, ...]) -> character 0
  //   (w[0][k/2] = 1, w[1][k/2] = -1)
  // - Zeroes all other characters.
  // Because T(x) lies in span(chi_0) and T(chi_0) = chi_0, sequential
  // application across 2 patches satisfies T(T(x)) == T(x) with zero obstruction
  // while remaining position-dependent on both patches.
  RoutingWeights target_weights;
  target_weights.weights.assign(kNumPositions, std::vector<double>(k, 0.0));
  target_weights.weights[0][0] = 1.0;
  target_weights.weights[1][0] = 1.0;
  target_weights.weights[0][k / 2] = 1.0;
  target_weights.weights[1][k / 2] = -1.0;

  std::vector<RoutingExample> examples;
  examples.reserve(k);
  for (int t = 0; t < k; ++t) {
    std::vector<int64_t> c_zero(k, 0);
    std::vector<int64_t> c_dst(k, 0);
    std::vector<int64_t> c_msg(k, 0);
    c_dst[t] = 1;
    c_msg[t] = 1;
    Polynomial src = MakeCharacterPoly(c_zero);
    Polynomial dst = MakeCharacterPoly(c_dst);
    Polynomial msg = MakeCharacterPoly(c_msg);
    Polynomial routed = RoutingPolynomial::EncodeRoute(src, dst, msg);
    Polynomial expected =
        RoutingPolynomial::ApplyRoutingWeights(routed, target_weights);
    examples.push_back({src, dst, msg, expected});
  }

  auto p0 = std::make_shared<Patch>(Patch::Create(
      "nonuniform-0",
      RoutingPolynomial::CreateIdentityWeights(kNumPositions, k)));
  auto p1 = std::make_shared<Patch>(Patch::Create(
      "nonuniform-1",
      RoutingPolynomial::CreateIdentityWeights(kNumPositions, k)));

  // Boundary uses only character 0 where w[0][0] == w[1][0] == 1, so gluing
  // holds consistently across both non-uniform patches.
  const Polynomial boundary = MakeCharacterPoly({1, 0, 0, 0, 0, 0, 0, 0});

  RoutingProblem problem;
  problem.patches = {p0, p1};
  problem.gluings = {
      GluingConstraintBuilder::CreateContinuity("nonuniform-0", "nonuniform-1",
                                                boundary),
  };
  problem.examples = examples;

  auto router_or = SheafRouter::Create(problem);
  ASSERT_TRUE(router_or.ok());
  auto learn_or = router_or->LearnRouting();
  ASSERT_TRUE(learn_or.ok()) << learn_or.status();
  ASSERT_TRUE(learn_or->success);
  ASSERT_LT(learn_or->obstruction, 1e-6);

  auto ctx1_or = FHEContext::CreateWithDepth(1);
  ASSERT_TRUE(ctx1_or.ok()) << ctx1_or.status();
  auto keys1_or = ctx1_or->GenerateKeyPair();
  ASSERT_TRUE(keys1_or.ok());

  const Polynomial msg = MakeArbitraryPoly(81);
  const Polynomial src = MakeArbitraryPoly(82);
  const Polynomial dst = MakeArbitraryPoly(83);
  auto enc_msg = EncryptedPolynomial::Encrypt(msg, keys1_or->public_key, *ctx1_or);
  auto enc_src = EncryptedPolynomial::Encrypt(src, keys1_or->public_key, *ctx1_or);
  auto enc_dst = EncryptedPolynomial::Encrypt(dst, keys1_or->public_key, *ctx1_or);
  ASSERT_TRUE(enc_msg.ok() && enc_src.ok() && enc_dst.ok());

  auto res = router_or->RouteFHE(*enc_msg, *enc_src, *enc_dst, *ctx1_or);
  EXPECT_FALSE(res.ok());
  EXPECT_EQ(res.status().code(), absl::StatusCode::kInvalidArgument);
}

TEST(SheafRouterTest, LearnRoutingPerPatchSectionsAndCohomologyRanks) {
  constexpr int k = RingParams::kNumCharacters;
  auto p0 = std::make_shared<Patch>(Patch::Create(
      "section-a", RoutingPolynomial::CreateIdentityWeights(1, k)));
  auto p1 = std::make_shared<Patch>(Patch::Create(
      "section-b", RoutingPolynomial::CreateIdentityWeights(1, k)));

  const Polynomial boundary = MakeCharacterPoly({1, 0, 0, 0, 0, 0, 0, 0});
  RoutingProblem problem;
  problem.patches = {p0, p1};
  problem.gluings = {
      GluingConstraintBuilder::CreateContinuity("section-a", "section-b",
                                                boundary),
  };
  // Per-patch local section examples compatible with boundary gluing.
  const Polynomial src = MakeArbitraryPoly(11);
  const Polynomial dst = MakeArbitraryPoly(12);
  const Polynomial msg = MakeArbitraryPoly(13);
  const Polynomial encoded = RoutingPolynomial::EncodeRoute(src, dst, msg);
  problem.patch_examples["section-a"] = {{src, dst, msg, encoded}};
  problem.patch_examples["section-b"] = {{src, dst, msg, encoded}};

  auto router_or = SheafRouter::Create(problem);
  ASSERT_TRUE(router_or.ok()) << router_or.status();
  auto learn_or = router_or->LearnRouting();
  ASSERT_TRUE(learn_or.ok()) << learn_or.status();
  EXPECT_TRUE(learn_or->success);
  EXPECT_EQ(learn_or->h1_obstruction_rank, 0);
  EXPECT_GE(learn_or->h0_dimension, 0);
  EXPECT_LT(learn_or->obstruction, 1e-6);
}

TEST(SheafRouterTest, LearnChainRoutingMultiHopFactorizationAndFHE) {
  constexpr int k = RingParams::kNumCharacters;
  auto p0 = std::make_shared<Patch>(Patch::Create(
      "hop-0", RoutingPolynomial::CreateIdentityWeights(1, k)));
  auto p1 = std::make_shared<Patch>(Patch::Create(
      "hop-1", RoutingPolynomial::CreateIdentityWeights(1, k)));

  // Boundary pins character 0 on hop-0 and hop-1 to preserve continuity,
  // while character 2 is unpinned and scaled by 5 across the chain.
  const Polynomial boundary = MakeCharacterPoly({1, 0, 0, 0, 0, 0, 0, 0});
  RoutingProblem problem;
  problem.patches = {p0, p1};
  problem.gluings = {
      GluingConstraintBuilder::CreateContinuity("hop-0", "hop-1", boundary),
  };

  RoutingWeights target_op;
  target_op.weights.assign(1, std::vector<double>(k, 1.0));
  target_op.weights[0][2] = 5.0;  // Non-identity, non-idempotent target!

  // Only train via chain_examples spanning full character basis.
  std::vector<RoutingExample> chain_examples;
  for (int t = 0; t < k; ++t) {
    std::vector<int64_t> c_zero(k, 0);
    std::vector<int64_t> c_msg(k, 0);
    c_msg[t] = 1;
    Polynomial src = MakeCharacterPoly(c_zero);
    Polynomial dst = MakeCharacterPoly(c_zero);
    Polynomial msg = MakeCharacterPoly(c_msg);
    Polynomial routed = RoutingPolynomial::EncodeRoute(src, dst, msg);
    Polynomial expected =
        RoutingPolynomial::ApplyRoutingWeights(routed, target_op);
    chain_examples.push_back({src, dst, msg, expected});
  }

  auto router_or = SheafRouter::Create(problem);
  ASSERT_TRUE(router_or.ok()) << router_or.status();
  auto chain_res_or = router_or->LearnChainRouting(chain_examples);
  ASSERT_TRUE(chain_res_or.ok()) << chain_res_or.status();
  EXPECT_TRUE(chain_res_or->success);
  EXPECT_EQ(chain_res_or->h1_obstruction_rank, 0);
  EXPECT_LT(chain_res_or->obstruction, 1e-6);

  // Verify plaintext and Depth-0 FHE chain routing match on ALL kDegree slots!
  const Polynomial test_msg = MakeArbitraryPoly(91);
  const Polynomial test_src = MakeArbitraryPoly(92);
  const Polynomial test_dst = MakeArbitraryPoly(93);
  auto pt_routed = router_or->Route(test_msg, test_src, test_dst);
  ASSERT_TRUE(pt_routed.ok()) << pt_routed.status();

  auto ctx_or = FHEContext::Create();
  ASSERT_TRUE(ctx_or.ok());
  auto keys_or = ctx_or->GenerateKeyPair();
  ASSERT_TRUE(keys_or.ok());
  auto enc_msg =
      EncryptedPolynomial::Encrypt(test_msg, keys_or->public_key, *ctx_or);
  auto enc_src =
      EncryptedPolynomial::Encrypt(test_src, keys_or->public_key, *ctx_or);
  auto enc_dst =
      EncryptedPolynomial::Encrypt(test_dst, keys_or->public_key, *ctx_or);
  ASSERT_TRUE(enc_msg.ok() && enc_src.ok() && enc_dst.ok());

  auto enc_routed =
      router_or->RouteFHE(*enc_msg, *enc_src, *enc_dst, *ctx_or);
  ASSERT_TRUE(enc_routed.ok()) << enc_routed.status();
  auto dec_routed = enc_routed->Decrypt(keys_or->private_key, *ctx_or);
  ASSERT_TRUE(dec_routed.ok());
  EXPECT_EQ(*dec_routed, *pt_routed);
}

}  // namespace
}  // namespace f2chat
