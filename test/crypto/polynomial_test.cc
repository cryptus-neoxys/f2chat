// test/crypto/polynomial_test.cc
#include "lib/crypto/polynomial.h"

#include <cstdint>
#include <vector>

#include "absl/status/status.h"
#include <gtest/gtest.h>

namespace f2chat {
namespace {

TEST(PolynomialTest, DefaultConstructor) {
  Polynomial p;
  auto coeffs = p.Decode();

  EXPECT_EQ(coeffs.size(), RingParams::kDegree);

  for (auto coeff : coeffs) {
    EXPECT_EQ(coeff, 0);
  }
}

TEST(PolynomialTest, ConstructFromCoefficients) {
  std::vector<int64_t> coeffs = {1, 2, 3, 4, 5};
  Polynomial p(coeffs);

  auto decoded = p.Decode();
  EXPECT_EQ(decoded[0], 1);
  EXPECT_EQ(decoded[1], 2);
  EXPECT_EQ(decoded[2], 3);
  EXPECT_EQ(decoded[3], 4);
  EXPECT_EQ(decoded[4], 5);
}

TEST(PolynomialTest, AddCommutative) {
  Polynomial p1({1, 2, 3});
  Polynomial p2({4, 5, 6});

  auto sum1 = p1.Add(p2);
  auto sum2 = p2.Add(p1);

  EXPECT_EQ(sum1, sum2);

  auto coeffs = sum1.Decode();
  EXPECT_EQ(coeffs[0], 5);
  EXPECT_EQ(coeffs[1], 7);
  EXPECT_EQ(coeffs[2], 9);
}

TEST(PolynomialTest, SubtractCorrect) {
  Polynomial p1({10, 20, 30});
  Polynomial p2({3, 5, 7});

  auto diff = p1.Subtract(p2);
  auto coeffs = diff.Decode();

  EXPECT_EQ(coeffs[0], 7);
  EXPECT_EQ(coeffs[1], 15);
  EXPECT_EQ(coeffs[2], 23);
}

TEST(PolynomialTest, MultiplyScalar) {
  Polynomial p({1, 2, 3});
  auto scaled = p.MultiplyScalar(5);

  auto coeffs = scaled.Decode();
  EXPECT_EQ(coeffs[0], 5);
  EXPECT_EQ(coeffs[1], 10);
  EXPECT_EQ(coeffs[2], 15);
}

TEST(PolynomialTest, MultiplyBasicAndAlgebraicLaws) {
  // (1 + 2x) * (3 + 4x) = 3 + 10x + 8x^2
  Polynomial a({1, 2});
  Polynomial b({3, 4});
  Polynomial c({5, 0, 7});

  auto ab = a.Multiply(b);
  auto coeffs = ab.Decode();
  EXPECT_EQ(coeffs[0], 3);
  EXPECT_EQ(coeffs[1], 10);
  EXPECT_EQ(coeffs[2], 8);
  for (size_t i = 3; i < coeffs.size(); ++i) {
    EXPECT_EQ(coeffs[i], 0);
  }

  // Commutativity, identity, zero, distributivity.
  EXPECT_EQ(ab, b.Multiply(a));
  EXPECT_EQ(a.Multiply(Polynomial({1})), a);
  EXPECT_EQ(a.Multiply(Polynomial()), Polynomial());
  EXPECT_EQ(a.Multiply(b.Add(c)), a.Multiply(b).Add(a.Multiply(c)));
}

TEST(PolynomialTest, MultiplyNegacyclicWraparound) {
  // x^(n-1) * x = x^n ≡ -1 (mod x^n + 1, p).
  std::vector<int64_t> a_coeffs(RingParams::kDegree, 0);
  a_coeffs[RingParams::kDegree - 1] = 1;
  Polynomial a(a_coeffs);

  Polynomial x({0, 1});
  auto prod = a.Multiply(x);
  auto coeffs = prod.Decode();

  EXPECT_EQ(coeffs[0], RingParams::kModulus - 1);
  for (size_t i = 1; i < coeffs.size(); ++i) {
    EXPECT_EQ(coeffs[i], 0);
  }

  // (3 * x^(n-1)) * (5 * x^2) = 15 * x^(n+1) ≡ -15 * x (mod x^n + 1, p).
  std::vector<int64_t> b_coeffs(RingParams::kDegree, 0);
  b_coeffs[RingParams::kDegree - 1] = 3;
  Polynomial b(b_coeffs);
  Polynomial c({0, 0, 5});

  auto prod2 = b.Multiply(c);
  auto coeffs2 = prod2.Decode();
  EXPECT_EQ(coeffs2[1], RingParams::kModulus - 15);
  for (size_t i = 0; i < coeffs2.size(); ++i) {
    if (i != 1) {
      EXPECT_EQ(coeffs2[i], 0);
    }
  }
}

TEST(PolynomialTest, MultiplyModularReduction) {
  // 40000 * 2 = 80000 ≡ 14463 (mod 65537).
  Polynomial a({40000, 500});
  Polynomial b({2, 200});
  // Product: 80000 + (40000*200 + 500*2)x + 100000x^2
  auto prod = a.Multiply(b);
  auto coeffs = prod.Decode();

  EXPECT_EQ(coeffs[0], 80000 % RingParams::kModulus);
  EXPECT_EQ(coeffs[1], (40000LL * 200 + 500LL * 2) % RingParams::kModulus);
  EXPECT_EQ(coeffs[2], 100000 % RingParams::kModulus);
}

TEST(PolynomialTest, Rotate) {
  std::vector<int64_t> base(RingParams::kDegree, 0);
  base[0] = 1;
  base[1] = 2;
  base[2] = 3;
  base[RingParams::kDegree - 1] = 99;
  Polynomial p(base);

  // Rotate left by 1: out[i] = in[(i + 1) % kDegree]
  auto rot_left_1 = p.Rotate(1).Decode();
  EXPECT_EQ(rot_left_1[0], 2);
  EXPECT_EQ(rot_left_1[1], 3);
  EXPECT_EQ(rot_left_1[2], 0);
  EXPECT_EQ(rot_left_1[RingParams::kDegree - 2], 99);
  EXPECT_EQ(rot_left_1[RingParams::kDegree - 1], 1);

  // Rotate left by 2: out[i] = in[(i + 2) % kDegree]
  auto rot_left_2 = p.Rotate(2).Decode();
  EXPECT_EQ(rot_left_2[0], 3);
  EXPECT_EQ(rot_left_2[1], 0);
  EXPECT_EQ(rot_left_2[RingParams::kDegree - 3], 99);
  EXPECT_EQ(rot_left_2[RingParams::kDegree - 2], 1);
  EXPECT_EQ(rot_left_2[RingParams::kDegree - 1], 2);

  // Negative rotation shifts right: out[i] = in[(i - 1 + kDegree) % kDegree]
  auto rot_right_1 = p.Rotate(-1).Decode();
  EXPECT_EQ(rot_right_1[0], 99);
  EXPECT_EQ(rot_right_1[1], 1);
  EXPECT_EQ(rot_right_1[2], 2);
  EXPECT_EQ(rot_right_1[3], 3);
  EXPECT_EQ(rot_right_1[RingParams::kDegree - 1], 0);

  // Negative rotation by 3 and roundtrip / full-period identities.
  EXPECT_EQ(p.Rotate(3).Rotate(-3), p);
  EXPECT_EQ(p.Rotate(-5).Rotate(5), p);
  EXPECT_EQ(p.Rotate(RingParams::kDegree), p);
  EXPECT_EQ(p.Rotate(-RingParams::kDegree), p);
}

TEST(PolynomialTest, Negate) {
  Polynomial p({1, 2, 3});
  auto negated = p.Negate();

  auto coeffs = negated.Decode();

  // Should be: -1, -2, -3 mod p
  EXPECT_EQ(coeffs[0], RingParams::kModulus - 1);
  EXPECT_EQ(coeffs[1], RingParams::kModulus - 2);
  EXPECT_EQ(coeffs[2], RingParams::kModulus - 3);
}

TEST(PolynomialTest, EncodeDecodeRoundtrip) {
  std::vector<int64_t> original = {42, 100, 256, 1024};

  auto poly_or = Polynomial::Encode(original);
  ASSERT_TRUE(poly_or.ok());

  auto poly = std::move(poly_or).value();
  auto decoded = poly.Decode();

  for (size_t i = 0; i < original.size(); ++i) {
    EXPECT_EQ(decoded[i], original[i]);
  }
}

TEST(PolynomialTest, EncodeTooManyValuesFails) {
  std::vector<int64_t> too_many(RingParams::kDegree + 1, 1);

  auto result = Polynomial::Encode(too_many);
  EXPECT_FALSE(result.ok());
  EXPECT_EQ(result.status().code(), absl::StatusCode::kInvalidArgument);
}

TEST(PolynomialTest, ProjectToCharacterValidIndex) {
  std::vector<int64_t> coeffs(RingParams::kDegree);
  for (int i = 0; i < RingParams::kDegree; ++i) {
    coeffs[i] = (i * 137 + 19) % RingParams::kModulus;
  }
  Polynomial p(coeffs);

  // Sum of projections across all characters must reconstruct p exactly in Z_p.
  Polynomial reconstructed;
  for (int j = 0; j < RingParams::kNumCharacters; ++j) {
    auto proj_or = p.ProjectToCharacter(j);
    ASSERT_TRUE(proj_or.ok()) << "Character " << j << " failed";
    EXPECT_EQ(proj_or->Decode().size(), RingParams::kDegree);
    reconstructed = reconstructed.Add(*proj_or);
  }
  EXPECT_EQ(reconstructed, p);

  // Linearity: Proj_j(a + b) == Proj_j(a) + Proj_j(b).
  std::vector<int64_t> b_coeffs(RingParams::kDegree);
  for (int i = 0; i < RingParams::kDegree; ++i) {
    b_coeffs[i] = (i * 503 + 7) % RingParams::kModulus;
  }
  Polynomial b(b_coeffs);
  Polynomial sum = p.Add(b);
  for (int j = 0; j < RingParams::kNumCharacters; ++j) {
    auto proj_sum = sum.ProjectToCharacter(j);
    auto proj_p = p.ProjectToCharacter(j);
    auto proj_b = b.ProjectToCharacter(j);
    ASSERT_TRUE(proj_sum.ok() && proj_p.ok() && proj_b.ok());
    EXPECT_EQ(*proj_sum, proj_p->Add(*proj_b));
  }
}

TEST(PolynomialTest, ProjectToCharacterInvalidIndex) {
  Polynomial p({1, 2, 3});

  auto result = p.ProjectToCharacter(-1);
  EXPECT_FALSE(result.ok());

  auto result2 = p.ProjectToCharacter(RingParams::kNumCharacters);
  EXPECT_FALSE(result2.ok());
}

TEST(PolynomialTest, ProjectToAllCharacters) {
  std::vector<int64_t> coeffs(RingParams::kDegree);
  for (int i = 0; i < RingParams::kDegree; ++i) {
    coeffs[i] = (i * 1009 + 42) % RingParams::kModulus;
  }
  Polynomial p(coeffs);

  auto projections = p.ProjectToAllCharacters();
  ASSERT_EQ(projections.size(), RingParams::kNumCharacters);

  // Exact Z_p reconstruction identity: sum_j Proj_j(p) == p.
  Polynomial reconstructed;
  for (const auto& proj : projections) {
    EXPECT_EQ(proj.Decode().size(), RingParams::kDegree);
    reconstructed = reconstructed.Add(proj);
  }
  EXPECT_EQ(reconstructed, p);

  // Linearity across all characters: Proj(a + b) == Proj(a) + Proj(b).
  std::vector<int64_t> other_coeffs(RingParams::kDegree);
  for (int i = 0; i < RingParams::kDegree; ++i) {
    other_coeffs[i] = (i * 313 + 999) % RingParams::kModulus;
  }
  Polynomial other(other_coeffs);
  auto sum_projs = p.Add(other).ProjectToAllCharacters();
  auto other_projs = other.ProjectToAllCharacters();
  ASSERT_EQ(sum_projs.size(), RingParams::kNumCharacters);
  ASSERT_EQ(other_projs.size(), RingParams::kNumCharacters);
  for (int j = 0; j < RingParams::kNumCharacters; ++j) {
    EXPECT_EQ(sum_projs[j], projections[j].Add(other_projs[j]));
  }
}

TEST(PolynomialTest, EqualityOperator) {
  Polynomial p1({1, 2, 3});
  Polynomial p2({1, 2, 3});
  Polynomial p3({1, 2, 4});

  EXPECT_EQ(p1, p2);
  EXPECT_NE(p1, p3);
}

TEST(PolynomialTest, AddSubtractInverse) {
  Polynomial p1({5, 10, 15});
  Polynomial p2({5, 10, 15});

  // p1 - p2 should be zero
  auto diff = p1.Subtract(p2);
  auto coeffs = diff.Decode();

  EXPECT_EQ(coeffs[0], 0);
  EXPECT_EQ(coeffs[1], 0);
  EXPECT_EQ(coeffs[2], 0);
}

TEST(PolynomialTest, ModulusReduction) {
  // Test that coefficients are properly reduced mod p
  std::vector<int64_t> large = {RingParams::kModulus + 5};
  Polynomial p(large);

  auto coeffs = p.Decode();
  EXPECT_EQ(coeffs[0], 5);  // Should wrap around
}

}  // namespace
}  // namespace f2chat
