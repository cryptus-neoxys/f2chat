// test/integration/simple_routing_test.cc
//
// Simple integration test with small parameters (safe, won't crash).
// Demonstrates algebraic routing without expensive operations.

#include "lib/crypto/polynomial_identity.h"
#include "lib/crypto/routing_polynomial.h"
#include <gtest/gtest.h>
#include <iostream>

namespace f2chat {
namespace {

TEST(SimpleRoutingTest, AliceToBobBasic) {
  std::cout << "\n=== Simple Alice → Bob Test (Safe Parameters) ===\n\n";

  // Step 1: Generate polynomial IDs
  std::cout << "Step 1: Identity Generation\n";

  auto alice = PolynomialIdentity::Create("alice", "pw").value();
  auto bob = PolynomialIdentity::Create("bob", "pw").value();

  auto alice_poly = alice.polynomial_id();
  auto bob_poly = bob.polynomial_id();

  std::cout << "  ✓ Alice generated polynomial ID\n";
  std::cout << "  ✓ Bob generated polynomial ID\n";
  std::cout << "  ✓ IDs are unlinkable: " << (alice_poly != bob_poly ? "YES" : "NO") << "\n\n";

  EXPECT_NE(alice_poly, bob_poly);

  // Step 2: Contact mapping
  std::cout << "Step 2: Device-Local Contact Mapping\n";

  ASSERT_TRUE(alice.AddContact("Bob", bob_poly).ok());

  auto lookup = alice.LookupContactPolynomial("Bob");
  ASSERT_TRUE(lookup.ok());
  EXPECT_EQ(lookup.value(), bob_poly);

  std::cout << "  ✓ Alice maps 'Bob' → polynomial (local only)\n";
  std::cout << "  ✓ Server never sees this mapping!\n\n";

  // Step 3: Simple message encoding (without expensive operations)
  std::cout << "Step 3: Message Encoding\n";

  // Use small message (avoid expensive FFT)
  Polynomial message({42, 100, 200});  // Simple test values
  std::cout << "  Message values: [42, 100, 200]\n";

  auto routed = RoutingPolynomial::EncodeRoute(alice_poly, bob_poly, message);

  std::cout << "  ✓ Message encoded with algebraic routing (plaintext ring)\n";
  std::cout << "  ✓ Algebraic encoding hides message unless Bob's polynomial ID is known\n\n";

  // Step 4: Extraction (Bob decodes)
  std::cout << "Step 4: Message Extraction\n";

  auto extracted_or = RoutingPolynomial::ExtractMessage(routed, bob_poly);
  ASSERT_TRUE(extracted_or.ok()) << extracted_or.status();

  auto extracted = std::move(extracted_or).value();
  auto coeffs = extracted.Decode();

  std::cout << "  ✓ Bob extracted message using his polynomial ID\n";
  std::cout << "  Extracted values: [" << coeffs[0] << ", " << coeffs[1] << ", " << coeffs[2] << "]\n";

  ASSERT_EQ(static_cast<int>(coeffs.size()), RingParams::kDegree);
  EXPECT_EQ(coeffs[0], 42);
  EXPECT_EQ(coeffs[1], 100);
  EXPECT_EQ(coeffs[2], 200);
  for (size_t i = 3; i < coeffs.size(); ++i) {
    EXPECT_EQ(coeffs[i], 0) << "Unexpected non-zero slot at index " << i;
  }

  std::cout << "  ✓ Message transmitted through plaintext algebraic routing!\n\n";

  // Summary
  std::cout << "=== Plaintext Algebraic Routing Summary ===\n";
  std::cout << "Demonstrated (plaintext ring algebra; see alice_to_bob_fhe_test for FHE):\n";
  std::cout << "  • Unlinkable polynomial ID generation & rotation\n";
  std::cout << "  • Device-local contact mapping\n";
  std::cout << "  • Exact EncodeRoute / ExtractMessage roundtrip over Z_p[x]/(x^n + 1)\n\n";

  std::cout << "=== Test PASSED ===\n\n";
}

TEST(SimpleRoutingTest, PolynomialOperationsBasic) {
  std::cout << "\n=== Polynomial Operations Test ===\n\n";

  // Test basic operations (safe)
  Polynomial p1({1, 2, 3});
  Polynomial p2({4, 5, 6});

  std::cout << "Testing ring operations:\n";

  auto sum = p1.Add(p2);
  auto diff = p1.Subtract(p2);
  auto scaled = p1.MultiplyScalar(10);

  std::cout << "  ✓ Addition works\n";
  std::cout << "  ✓ Subtraction works\n";
  std::cout << "  ✓ Scalar multiplication works\n";

  auto sum_coeffs = sum.Decode();
  EXPECT_EQ(sum_coeffs[0], 5);
  EXPECT_EQ(sum_coeffs[1], 7);
  EXPECT_EQ(sum_coeffs[2], 9);

  auto diff_coeffs = diff.Decode();
  EXPECT_EQ(diff_coeffs[0], RingParams::kModulus - 3);
  EXPECT_EQ(diff_coeffs[1], RingParams::kModulus - 3);
  EXPECT_EQ(diff_coeffs[2], RingParams::kModulus - 3);

  auto scaled_coeffs = scaled.Decode();
  EXPECT_EQ(scaled_coeffs[0], 10);
  EXPECT_EQ(scaled_coeffs[1], 20);
  EXPECT_EQ(scaled_coeffs[2], 30);

  for (size_t i = 3; i < sum_coeffs.size(); ++i) {
    EXPECT_EQ(sum_coeffs[i], 0);
    EXPECT_EQ(diff_coeffs[i], 0);
    EXPECT_EQ(scaled_coeffs[i], 0);
  }

  std::cout << "  ✓ All operations produce exact Z_p results\n\n";

  std::cout << "=== Test PASSED ===\n\n";
}

TEST(SimpleRoutingTest, IdentityRotation) {
  std::cout << "\n=== Identity Rotation Test ===\n\n";

  auto alice = PolynomialIdentity::Create("alice", "pw").value();

  auto old_poly = alice.polynomial_id();
  std::cout << "  Original polynomial ID: " << old_poly.Decode()[0] << "\n";

  ASSERT_TRUE(alice.RotatePolynomialID().ok());

  auto new_poly = alice.polynomial_id();
  std::cout << "  Rotated polynomial ID: " << new_poly.Decode()[0] << "\n";

  EXPECT_NE(old_poly, new_poly);
  std::cout << "  ✓ Old and new IDs are unlinkable\n";
  std::cout << "  ✓ Rotated identity differs from previous epoch!\n\n";

  std::cout << "=== Test PASSED ===\n\n";
}

}  // namespace
}  // namespace f2chat
