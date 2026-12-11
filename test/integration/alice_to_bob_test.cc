// test/integration/alice_to_bob_test.cc
//
// Integration test: Alice → Bob plaintext algebraic + sheaf routing.
//
// Demonstrates the full plaintext algebraic & sheaf routing system:
// 1. Alice and Bob generate unlinkable polynomial IDs
// 2. Server learns consistent sheaf routing weights over multi-patch topology
// 3. Server routes Alice's message through patches via SheafRouter::Route
// 4. Bob extracts exact message ("Hello") using his polynomial ID
// (For full BGV FHE blind routing + PIR, see alice_to_bob_fhe_test.cc.)

#include "lib/crypto/polynomial_identity.h"
#include "lib/crypto/polynomial_params.h"
#include "lib/crypto/routing_polynomial.h"
#include "lib/network/gluing.h"
#include "lib/network/patch.h"
#include "lib/network/sheaf_router.h"

#include <cstdint>
#include <iostream>
#include <memory>
#include <vector>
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
      const int64_t factor =
          ModPow(omega_inv, static_cast<int64_t>(j) * k_idx, p);
      val = (val + ModMul(((char_coeffs[j] % p) + p) % p, factor, p)) % p;
    }
    coeffs[s] = val;
  }
  return Polynomial(coeffs);
}

std::vector<RoutingExample> MakeConsistentIdentityExamples() {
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

TEST(AliceToBobIntegrationTest, FullRoutingFlowThroughLearnedPatches) {
  std::cout << "\n=== Alice → Bob Plaintext Sheaf Routing Test ===\n\n";

  // Step 1: Identity Generation
  auto alice_identity =
      PolynomialIdentity::Create("alice@example.com", "alice_pw").value();
  auto bob_identity =
      PolynomialIdentity::Create("bob@example.com", "bob_pw").value();

  const Polynomial alice_poly = alice_identity.polynomial_id();
  const Polynomial bob_poly = bob_identity.polynomial_id();
  EXPECT_NE(alice_poly, bob_poly);

  // Step 2: Device-local contact mapping
  ASSERT_TRUE(alice_identity.AddContact("Bob", bob_poly).ok());
  auto bob_lookup = alice_identity.LookupContactPolynomial("Bob");
  ASSERT_TRUE(bob_lookup.ok());
  EXPECT_EQ(*bob_lookup, bob_poly);

  // Step 3: Build multi-patch SheafRouter with continuity gluing
  auto p1 = std::make_shared<Patch>(Patch::Create(
      "us-east",
      RoutingPolynomial::CreateIdentityWeights(1, RingParams::kNumCharacters)));
  auto p2 = std::make_shared<Patch>(Patch::Create(
      "eu-west",
      RoutingPolynomial::CreateIdentityWeights(1, RingParams::kNumCharacters)));

  const Polynomial boundary = MakeCharacterPoly({1, 1, 1, 1, 1, 1, 1, 1});
  RoutingProblem problem;
  problem.patches = {p1, p2};
  problem.gluings = {
      GluingConstraintBuilder::CreateContinuity("us-east", "eu-west", boundary),
  };
  problem.examples = MakeConsistentIdentityExamples();

  auto router_or = SheafRouter::Create(problem);
  ASSERT_TRUE(router_or.ok()) << router_or.status();
  SheafRouter& router = *router_or;

  auto learn_or = router.LearnRouting();
  ASSERT_TRUE(learn_or.ok()) << learn_or.status();
  EXPECT_TRUE(learn_or->success);
  EXPECT_LT(learn_or->obstruction, 1e-6);
  EXPECT_LT(router.VerifyConsistency(*learn_or), 1e-6);

  // Step 4: Route "Hello" through learned patches
  auto message_or = Polynomial::Encode({72, 101, 108, 108, 111});
  ASSERT_TRUE(message_or.ok()) << message_or.status();
  const Polynomial& message = *message_or;

  auto routed_or = router.Route(message, alice_poly, bob_poly);
  ASSERT_TRUE(routed_or.ok()) << routed_or.status();

  // Step 5: Bob extracts message
  auto extracted_or =
      RoutingPolynomial::ExtractMessage(*routed_or, bob_poly);
  ASSERT_TRUE(extracted_or.ok()) << extracted_or.status();
  EXPECT_EQ(*extracted_or, message);

  const auto coeffs = extracted_or->Decode();
  ASSERT_EQ(static_cast<int>(coeffs.size()), RingParams::kDegree);
  EXPECT_EQ(coeffs[0], 72);   // 'H'
  EXPECT_EQ(coeffs[1], 101);  // 'e'
  EXPECT_EQ(coeffs[2], 108);  // 'l'
  EXPECT_EQ(coeffs[3], 108);  // 'l'
  EXPECT_EQ(coeffs[4], 111);  // 'o'
  for (size_t i = 5; i < coeffs.size(); ++i) {
    EXPECT_EQ(coeffs[i], 0);
  }
}

TEST(AliceToBobIntegrationTest, SheafRouterMultiPatchContinuityAndRecovery) {
  std::cout << "\n=== Sheaf Router Multi-Patch Integration Test ===\n\n";

  auto p1 = std::make_shared<Patch>(Patch::Create(
      "patch-west",
      RoutingPolynomial::CreateIdentityWeights(1, RingParams::kNumCharacters)));
  auto p2 = std::make_shared<Patch>(Patch::Create(
      "patch-central",
      RoutingPolynomial::CreateIdentityWeights(1, RingParams::kNumCharacters)));
  auto p3 = std::make_shared<Patch>(Patch::Create(
      "patch-east",
      RoutingPolynomial::CreateIdentityWeights(1, RingParams::kNumCharacters)));

  const Polynomial b12 = MakeCharacterPoly({1, 1, 0, 1, 0, 0, 0, 0});
  const Polynomial b23 = MakeCharacterPoly({0, 1, 1, 0, 1, 0, 0, 0});

  RoutingProblem problem;
  problem.patches = {p1, p2, p3};
  problem.gluings = {
      GluingConstraintBuilder::CreateContinuity("patch-west", "patch-central", b12),
      GluingConstraintBuilder::CreateContinuity("patch-central", "patch-east", b23),
  };
  problem.examples = MakeConsistentIdentityExamples();

  auto router_or = SheafRouter::Create(problem);
  ASSERT_TRUE(router_or.ok()) << router_or.status();
  SheafRouter& router = *router_or;

  auto result_or = router.LearnRouting();
  ASSERT_TRUE(result_or.ok()) << result_or.status();
  const RoutingResult& result = *result_or;

  EXPECT_TRUE(result.success);
  EXPECT_LT(result.obstruction, 1e-6);
  EXPECT_LT(router.VerifyConsistency(result), 1e-6);
  ASSERT_EQ(result.patch_weights.size(), 3U);

  const Polynomial src({11, 22, 33, 44});
  const Polynomial dst({55, 66, 77, 88});
  const Polynomial msg = Polynomial::Encode({72, 101, 108, 108, 111}).value();

  auto routed_or = router.Route(msg, src, dst);
  ASSERT_TRUE(routed_or.ok()) << routed_or.status();

  auto extracted_or = RoutingPolynomial::ExtractMessage(*routed_or, dst);
  ASSERT_TRUE(extracted_or.ok()) << extracted_or.status();
  EXPECT_EQ(*extracted_or, msg);
}

}  // namespace
}  // namespace f2chat
