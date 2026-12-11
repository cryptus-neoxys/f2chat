// test/network/gluing_test.cc
#include "lib/network/gluing.h"

#include <cstdint>
#include <string>
#include <vector>

#include "lib/crypto/polynomial.h"
#include <gtest/gtest.h>

namespace f2chat {
namespace {

TEST(GluingTest, CreateContinuityPopulatesFieldsAndChain) {
  Polynomial boundary({10, 20, 30, 40});
  GluingConstraint c =
      GluingConstraintBuilder::CreateContinuity("us-east", "eu-west", boundary);

  EXPECT_EQ(c.type, GluingConstraint::Type::kContinuity);
  EXPECT_EQ(c.patch_1_id, "us-east");
  EXPECT_EQ(c.patch_2_id, "eu-west");
  ASSERT_EQ(c.patch_chain.size(), 2U);
  EXPECT_EQ(c.patch_chain[0], "us-east");
  EXPECT_EQ(c.patch_chain[1], "eu-west");
  EXPECT_EQ(c.boundary_poly, boundary);
}

TEST(GluingTest, CreatePeriodicityPreservesMultiPatchChain) {
  Polynomial start({1, 2, 3, 4, 5});
  std::vector<std::string> chain = {"p1", "p2", "p3", "p4"};
  GluingConstraint c = GluingConstraintBuilder::CreatePeriodicity(chain, start);

  EXPECT_EQ(c.type, GluingConstraint::Type::kPeriodicity);
  EXPECT_EQ(c.patch_1_id, "p1");
  EXPECT_EQ(c.patch_2_id, "p4");
  EXPECT_EQ(c.patch_chain, chain);
  EXPECT_EQ(c.boundary_poly, start);

  // Empty patch list produces empty chain cleanly.
  GluingConstraint empty_c =
      GluingConstraintBuilder::CreatePeriodicity({}, start);
  EXPECT_EQ(empty_c.type, GluingConstraint::Type::kPeriodicity);
  EXPECT_TRUE(empty_c.patch_chain.empty());
  EXPECT_TRUE(empty_c.patch_1_id.empty());
  EXPECT_TRUE(empty_c.patch_2_id.empty());
}

TEST(GluingTest, VerifyExactAndToleranceBounds) {
  Polynomial boundary({100, 200, 300});
  GluingConstraint c =
      GluingConstraintBuilder::CreateContinuity("a", "b", boundary);

  EXPECT_TRUE(c.Verify(boundary, 1e-6));

  // Difference of 2 at slot 0 -> L2 error = 2.0.
  Polynomial close({102, 200, 300});
  EXPECT_TRUE(c.Verify(close, 2.5));
  EXPECT_FALSE(c.Verify(close, 2.0));
  EXPECT_FALSE(c.Verify(close, 1.5));
}

TEST(GluingTest, VerifyModularWraparoundDistance) {
  // 65536 (kModulus - 1) vs 0 has modular distance 1 in Z_65537, not 65536.
  Polynomial boundary({RingParams::kModulus - 1, 0, 0});
  GluingConstraint c =
      GluingConstraintBuilder::CreateContinuity("p1", "p2", boundary);

  Polynomial wrapped({0, 0, 0});
  EXPECT_TRUE(c.Verify(wrapped, 1.5));
  EXPECT_FALSE(c.Verify(wrapped, 0.5));

  // Symmetric direction: boundary at 0, routed at 65536.
  GluingConstraint c_sym =
      GluingConstraintBuilder::CreateContinuity("p1", "p2", Polynomial({0}));
  EXPECT_TRUE(c_sym.Verify(Polynomial({RingParams::kModulus - 1}), 1.5));
  EXPECT_FALSE(c_sym.Verify(Polynomial({RingParams::kModulus - 1}), 0.5));

  // Two slots each off by 1 across the modulus boundary: L2 = sqrt(2) ≈ 1.4142.
  Polynomial two_wrap_boundary(
      {RingParams::kModulus - 1, 0, 5});
  Polynomial two_wrap_routed(
      {0, RingParams::kModulus - 1, 5});
  GluingConstraint c_two =
      GluingConstraintBuilder::CreateContinuity("p1", "p2", two_wrap_boundary);
  EXPECT_TRUE(c_two.Verify(two_wrap_routed, 1.5));
  EXPECT_FALSE(c_two.Verify(two_wrap_routed, 1.4));
}

}  // namespace
}  // namespace f2chat
