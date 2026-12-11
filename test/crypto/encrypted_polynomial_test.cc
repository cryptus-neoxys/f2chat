// test/crypto/encrypted_polynomial_test.cc
//
// Tests for FHE-encrypted polynomial operations.
//
// These tests verify the OpenFHE BGV integration works correctly.

#include "lib/crypto/encrypted_polynomial.h"

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "absl/status/status.h"
#include "lib/crypto/fhe_context.h"
#include "lib/crypto/polynomial.h"
#include <gtest/gtest.h>

namespace f2chat {
namespace {

// Test fixture for FHE tests - creates context and keys once
class EncryptedPolynomialTest : public ::testing::Test {
 protected:
  void SetUp() override {
    auto fhe_ctx_or = FHEContext::Create();
    ASSERT_TRUE(fhe_ctx_or.ok()) << "FHE context creation failed: "
                                  << fhe_ctx_or.status();
    fhe_ctx_ = std::make_unique<FHEContext>(std::move(fhe_ctx_or.value()));

    auto keys_or = fhe_ctx_->GenerateKeyPair();
    ASSERT_TRUE(keys_or.ok()) << "Key generation failed: " << keys_or.status();
    keys_ = std::move(keys_or.value());
  }

  Polynomial MakeTestPolynomial(int64_t seed) const {
    std::vector<int64_t> coeffs(RingParams::kDegree);
    for (int i = 0; i < RingParams::kDegree; ++i) {
      coeffs[i] = (seed + i * 257 + 13) % RingParams::kModulus;
    }
    return Polynomial(coeffs);
  }

  std::unique_ptr<FHEContext> fhe_ctx_;
  FHEKeyPair keys_;
};

TEST_F(EncryptedPolynomialTest, FHEContextCreation) {
  EXPECT_EQ(fhe_ctx_->batch_size(), RingParams::kDegree);
  EXPECT_GE(fhe_ctx_->ring_dimension(), RingParams::kDegree);
  EXPECT_EQ(fhe_ctx_->multiplicative_depth(), 0);
  EXPECT_EQ(fhe_ctx_->modulus(), RingParams::kModulus);

  auto bad_ctx = FHEContext::CreateWithDepth(-1);
  EXPECT_FALSE(bad_ctx.ok());
  EXPECT_EQ(bad_ctx.status().code(), absl::StatusCode::kInvalidArgument);
}

TEST_F(EncryptedPolynomialTest, EncryptionDecryptionRoundtrip) {
  std::vector<int64_t> coefficients = {1, 2, 3, 4, 5, 6, 7, 8};

  auto encrypted_or = fhe_ctx_->Encrypt(coefficients, keys_.public_key);
  ASSERT_TRUE(encrypted_or.ok()) << "Encryption failed: " << encrypted_or.status();

  auto decrypted_or = fhe_ctx_->Decrypt(encrypted_or.value(), keys_.private_key);
  ASSERT_TRUE(decrypted_or.ok()) << "Decryption failed: " << decrypted_or.status();

  const auto& decrypted = decrypted_or.value();
  ASSERT_GE(decrypted.size(), coefficients.size());
  for (size_t i = 0; i < coefficients.size(); ++i) {
    EXPECT_EQ(decrypted[i], coefficients[i])
        << "Mismatch at index " << i;
  }
}

TEST_F(EncryptedPolynomialTest, HomomorphicAddition) {
  std::vector<int64_t> a = {1, 2, 3, 4};
  std::vector<int64_t> b = {10, 20, 30, 40};

  auto enc_a = fhe_ctx_->Encrypt(a, keys_.public_key);
  auto enc_b = fhe_ctx_->Encrypt(b, keys_.public_key);
  ASSERT_TRUE(enc_a.ok() && enc_b.ok());

  auto enc_sum = fhe_ctx_->HomomorphicAdd(enc_a.value(), enc_b.value());
  ASSERT_TRUE(enc_sum.ok()) << "Homomorphic add failed: " << enc_sum.status();

  auto decrypted = fhe_ctx_->Decrypt(enc_sum.value(), keys_.private_key);
  ASSERT_TRUE(decrypted.ok());

  for (size_t i = 0; i < a.size(); ++i) {
    int64_t expected = (a[i] + b[i]) % RingParams::kModulus;
    EXPECT_EQ(decrypted.value()[i], expected)
        << "Addition mismatch at index " << i;
  }
}

TEST_F(EncryptedPolynomialTest, HomomorphicSubtraction) {
  std::vector<int64_t> a = {100, 200, 300, 400};
  std::vector<int64_t> b = {10, 20, 30, 40};

  auto enc_a = fhe_ctx_->Encrypt(a, keys_.public_key);
  auto enc_b = fhe_ctx_->Encrypt(b, keys_.public_key);
  ASSERT_TRUE(enc_a.ok() && enc_b.ok());

  auto enc_diff = fhe_ctx_->HomomorphicSubtract(enc_a.value(), enc_b.value());
  ASSERT_TRUE(enc_diff.ok()) << "Homomorphic subtract failed: " << enc_diff.status();

  auto decrypted = fhe_ctx_->Decrypt(enc_diff.value(), keys_.private_key);
  ASSERT_TRUE(decrypted.ok());

  for (size_t i = 0; i < a.size(); ++i) {
    int64_t expected = a[i] - b[i];
    EXPECT_EQ(decrypted.value()[i], expected)
        << "Subtraction mismatch at index " << i;
  }
}

TEST_F(EncryptedPolynomialTest, HomomorphicScalarMultiplication) {
  std::vector<int64_t> a = {1, 2, 3, 4};
  int64_t scalar = 5;

  auto enc_a = fhe_ctx_->Encrypt(a, keys_.public_key);
  ASSERT_TRUE(enc_a.ok());

  auto enc_product = fhe_ctx_->HomomorphicMultiplyScalar(enc_a.value(), scalar);
  ASSERT_TRUE(enc_product.ok()) << "Scalar multiplication failed: " << enc_product.status();

  auto decrypted = fhe_ctx_->Decrypt(enc_product.value(), keys_.private_key);
  ASSERT_TRUE(decrypted.ok());

  for (size_t i = 0; i < a.size(); ++i) {
    int64_t expected = (a[i] * scalar) % RingParams::kModulus;
    EXPECT_EQ(decrypted.value()[i], expected)
        << "Scalar multiplication mismatch at index " << i;
  }
}

TEST_F(EncryptedPolynomialTest, HomomorphicRotation) {
  std::vector<int64_t> a = {1, 2, 3, 4, 5, 6, 7, 8};
  int positions = 2;

  auto enc_a = fhe_ctx_->Encrypt(a, keys_.public_key);
  ASSERT_TRUE(enc_a.ok());

  auto enc_rotated = fhe_ctx_->HomomorphicRotate(enc_a.value(), positions);
  ASSERT_TRUE(enc_rotated.ok()) << "Rotation failed: " << enc_rotated.status();

  auto decrypted = fhe_ctx_->Decrypt(enc_rotated.value(), keys_.private_key);
  ASSERT_TRUE(decrypted.ok());

  EXPECT_EQ(decrypted.value()[0], a[2]) << "Rotation check at index 0";
  EXPECT_EQ(decrypted.value()[1], a[3]) << "Rotation check at index 1";
}

TEST_F(EncryptedPolynomialTest, CharacterProjection) {
  Polynomial poly = MakeTestPolynomial(17);

  auto enc_poly_or = EncryptedPolynomial::Encrypt(poly, keys_.public_key, *fhe_ctx_);
  ASSERT_TRUE(enc_poly_or.ok());
  const auto& enc_poly = enc_poly_or.value();

  // Invalid character index checks.
  EXPECT_EQ(enc_poly.ProjectToCharacter(-1, *fhe_ctx_).status().code(),
            absl::StatusCode::kInvalidArgument);
  EXPECT_EQ(
      enc_poly.ProjectToCharacter(RingParams::kNumCharacters, *fhe_ctx_)
          .status()
          .code(),
      absl::StatusCode::kInvalidArgument);

  const int non_wrap_limit = RingParams::kDegree - RingParams::kNumCharacters;
  const auto poly_coeffs = poly.Decode();
  std::vector<int64_t> sum_slots(RingParams::kDegree, 0);

  for (int j = 0; j < RingParams::kNumCharacters; ++j) {
    auto enc_proj_or = enc_poly.ProjectToCharacter(j, *fhe_ctx_);
    ASSERT_TRUE(enc_proj_or.ok())
        << "Character projection " << j << " failed: " << enc_proj_or.status();

    auto dec_proj_or = enc_proj_or->Decrypt(keys_.private_key, *fhe_ctx_);
    ASSERT_TRUE(dec_proj_or.ok());
    const auto dec_coeffs = dec_proj_or->Decode();

    auto pt_proj_or = poly.ProjectToCharacter(j);
    ASSERT_TRUE(pt_proj_or.ok());
    const auto pt_coeffs = pt_proj_or->Decode();

    for (int s = 0; s < non_wrap_limit; ++s) {
      EXPECT_EQ(dec_coeffs[s], pt_coeffs[s])
          << "Mismatch at character " << j << ", slot " << s;
    }

    for (int s = 0; s < RingParams::kDegree; ++s) {
      sum_slots[s] = (sum_slots[s] + dec_coeffs[s]) % RingParams::kModulus;
    }
  }

  for (int s = 0; s < RingParams::kDegree; ++s) {
    EXPECT_EQ(sum_slots[s], poly_coeffs[s])
        << "Reconstruction identity sum_j Dec(Proj_j(P)) == P failed at slot " << s;
  }
}

TEST_F(EncryptedPolynomialTest, EncryptedPolynomialAddSubtractNegate) {
  Polynomial a = MakeTestPolynomial(100);
  Polynomial b = MakeTestPolynomial(45000);

  auto enc_a = EncryptedPolynomial::Encrypt(a, keys_.public_key, *fhe_ctx_);
  auto enc_b = EncryptedPolynomial::Encrypt(b, keys_.public_key, *fhe_ctx_);
  ASSERT_TRUE(enc_a.ok() && enc_b.ok());

  auto enc_sum = enc_a->Add(*enc_b, *fhe_ctx_);
  ASSERT_TRUE(enc_sum.ok());
  auto dec_sum = enc_sum->Decrypt(keys_.private_key, *fhe_ctx_);
  ASSERT_TRUE(dec_sum.ok());
  EXPECT_EQ(*dec_sum, a.Add(b));

  auto enc_diff = enc_a->Subtract(*enc_b, *fhe_ctx_);
  ASSERT_TRUE(enc_diff.ok());
  auto dec_diff = enc_diff->Decrypt(keys_.private_key, *fhe_ctx_);
  ASSERT_TRUE(dec_diff.ok());
  EXPECT_EQ(*dec_diff, a.Subtract(b));

  auto enc_neg = enc_a->Negate(*fhe_ctx_);
  ASSERT_TRUE(enc_neg.ok());
  auto dec_neg = enc_neg->Decrypt(keys_.private_key, *fhe_ctx_);
  ASSERT_TRUE(dec_neg.ok());
  EXPECT_EQ(*dec_neg, a.Negate());
}

TEST_F(EncryptedPolynomialTest, EncryptedPolynomialMultiplyScalar) {
  Polynomial p = MakeTestPolynomial(73);
  auto enc_p = EncryptedPolynomial::Encrypt(p, keys_.public_key, *fhe_ctx_);
  ASSERT_TRUE(enc_p.ok());

  const std::vector<int64_t> scalars = {
      0,
      1,
      7,
      -5,
      -1234,
      RingParams::kModulus - 3,
      RingParams::kModulus + 19,
      100000,
  };

  for (int64_t scalar : scalars) {
    auto enc_scaled = enc_p->MultiplyScalar(scalar, *fhe_ctx_);
    ASSERT_TRUE(enc_scaled.ok()) << "MultiplyScalar(" << scalar << ") failed";
    auto dec_scaled = enc_scaled->Decrypt(keys_.private_key, *fhe_ctx_);
    ASSERT_TRUE(dec_scaled.ok());
    EXPECT_EQ(*dec_scaled, p.MultiplyScalar(scalar))
        << "Mismatch for scalar " << scalar;
  }
}

TEST_F(EncryptedPolynomialTest, EncryptedPolynomialRotate) {
  Polynomial p = MakeTestPolynomial(31);
  auto enc_p = EncryptedPolynomial::Encrypt(p, keys_.public_key, *fhe_ctx_);
  ASSERT_TRUE(enc_p.ok());

  // Positive left rotations match Polynomial::Rotate on non-wrapping slots.
  for (int shift : {1, 2, 5}) {
    auto enc_rot = enc_p->Rotate(shift, *fhe_ctx_);
    ASSERT_TRUE(enc_rot.ok()) << "Rotate(" << shift << ") failed";
    auto dec_rot = enc_rot->Decrypt(keys_.private_key, *fhe_ctx_);
    ASSERT_TRUE(dec_rot.ok());

    const auto dec_coeffs = dec_rot->Decode();
    const auto pt_coeffs = p.Rotate(shift).Decode();
    for (int s = 0; s < RingParams::kDegree - shift; ++s) {
      EXPECT_EQ(dec_coeffs[s], pt_coeffs[s])
          << "Rotate(" << shift << ") mismatch at slot " << s;
    }
  }

  // Negative (right) rotations match Polynomial::Rotate on non-wrapping slots.
  for (int shift : {-1, -3}) {
    auto enc_rot = enc_p->Rotate(shift, *fhe_ctx_);
    ASSERT_TRUE(enc_rot.ok()) << "Rotate(" << shift << ") failed";
    auto dec_rot = enc_rot->Decrypt(keys_.private_key, *fhe_ctx_);
    ASSERT_TRUE(dec_rot.ok());

    const auto dec_coeffs = dec_rot->Decode();
    const auto pt_coeffs = p.Rotate(shift).Decode();
    for (int s = -shift; s < RingParams::kDegree; ++s) {
      EXPECT_EQ(dec_coeffs[s], pt_coeffs[s])
          << "Rotate(" << shift << ") mismatch at slot " << s;
    }
  }
}

TEST_F(EncryptedPolynomialTest, EncryptedPolynomialProjectToAllCharacters) {
  Polynomial p = MakeTestPolynomial(91);
  auto enc_p = EncryptedPolynomial::Encrypt(p, keys_.public_key, *fhe_ctx_);
  ASSERT_TRUE(enc_p.ok());

  auto enc_projs_or = enc_p->ProjectToAllCharacters(*fhe_ctx_);
  ASSERT_TRUE(enc_projs_or.ok());
  const auto& enc_projs = enc_projs_or.value();
  ASSERT_EQ(enc_projs.size(), static_cast<size_t>(RingParams::kNumCharacters));

  auto pt_projs = p.ProjectToAllCharacters();
  ASSERT_EQ(pt_projs.size(), static_cast<size_t>(RingParams::kNumCharacters));

  const int non_wrap_limit = RingParams::kDegree - RingParams::kNumCharacters;
  std::vector<int64_t> sum_slots(RingParams::kDegree, 0);

  for (int j = 0; j < RingParams::kNumCharacters; ++j) {
    auto dec = enc_projs[j].Decrypt(keys_.private_key, *fhe_ctx_);
    ASSERT_TRUE(dec.ok());
    const auto dec_coeffs = dec->Decode();
    const auto pt_coeffs = pt_projs[j].Decode();

    for (int s = 0; s < non_wrap_limit; ++s) {
      EXPECT_EQ(dec_coeffs[s], pt_coeffs[s])
          << "ProjectToAllCharacters mismatch at j=" << j << ", s=" << s;
    }
    for (int s = 0; s < RingParams::kDegree; ++s) {
      sum_slots[s] = (sum_slots[s] + dec_coeffs[s]) % RingParams::kModulus;
    }
  }

  EXPECT_EQ(Polynomial(sum_slots), p);
}

TEST_F(EncryptedPolynomialTest, EncryptedPolynomialAddPlaintext) {
  Polynomial a = MakeTestPolynomial(12);
  Polynomial b = MakeTestPolynomial(60000);

  auto enc_a = EncryptedPolynomial::Encrypt(a, keys_.public_key, *fhe_ctx_);
  ASSERT_TRUE(enc_a.ok());

  auto enc_sum = enc_a->AddPlaintext(b, *fhe_ctx_);
  ASSERT_TRUE(enc_sum.ok());
  auto dec_sum = enc_sum->Decrypt(keys_.private_key, *fhe_ctx_);
  ASSERT_TRUE(dec_sum.ok());
  EXPECT_EQ(*dec_sum, a.Add(b));
}

TEST_F(EncryptedPolynomialTest, SerializeDeserializeRoundtrip) {
  Polynomial p = MakeTestPolynomial(555);
  auto enc_p = EncryptedPolynomial::Encrypt(p, keys_.public_key, *fhe_ctx_);
  ASSERT_TRUE(enc_p.ok());

  auto bytes_or = enc_p->Serialize(*fhe_ctx_);
  ASSERT_TRUE(bytes_or.ok());
  EXPECT_FALSE(bytes_or->empty());

  auto restored_or = EncryptedPolynomial::Deserialize(*bytes_or, *fhe_ctx_);
  ASSERT_TRUE(restored_or.ok());

  auto dec_or = restored_or->Decrypt(keys_.private_key, *fhe_ctx_);
  ASSERT_TRUE(dec_or.ok());
  EXPECT_EQ(*dec_or, p);

  // Empty serialized bytes must fail cleanly.
  auto bad_deser = EncryptedPolynomial::Deserialize("", *fhe_ctx_);
  EXPECT_FALSE(bad_deser.ok());
  EXPECT_EQ(bad_deser.status().code(), absl::StatusCode::kInvalidArgument);

  // Malformed non-empty cereal bytes must fail cleanly.
  auto malformed_deser = EncryptedPolynomial::Deserialize(
      "not-valid-cereal-ciphertext-bytes", *fhe_ctx_);
  EXPECT_FALSE(malformed_deser.ok());
  EXPECT_EQ(malformed_deser.status().code(), absl::StatusCode::kInternal);

  // Truncated valid serialized bytes must also fail cleanly.
  const std::string truncated =
      bytes_or->substr(0, bytes_or->size() / 2);
  auto truncated_deser = EncryptedPolynomial::Deserialize(truncated, *fhe_ctx_);
  EXPECT_FALSE(truncated_deser.ok());
  EXPECT_EQ(truncated_deser.status().code(), absl::StatusCode::kInternal);
}

TEST_F(EncryptedPolynomialTest, Depth1MultiplyPlaintext) {
  // Depth-0 context must reject MultiplyPlaintext cleanly.
  Polynomial a = MakeTestPolynomial(21);
  Polynomial b = MakeTestPolynomial(7);
  auto enc_a_d0 = EncryptedPolynomial::Encrypt(a, keys_.public_key, *fhe_ctx_);
  ASSERT_TRUE(enc_a_d0.ok());
  auto fail_d0 = enc_a_d0->MultiplyPlaintext(b, *fhe_ctx_);
  EXPECT_FALSE(fail_d0.ok());
  EXPECT_EQ(fail_d0.status().code(), absl::StatusCode::kFailedPrecondition);

  // Depth-1 context supports slot-wise MultiplyPlaintext.
  auto ctx_d1_or = FHEContext::CreateWithDepth(1);
  ASSERT_TRUE(ctx_d1_or.ok()) << ctx_d1_or.status();
  const auto& ctx_d1 = ctx_d1_or.value();
  EXPECT_EQ(ctx_d1.multiplicative_depth(), 1);
  EXPECT_EQ(ctx_d1.batch_size(), RingParams::kDegree);
  EXPECT_GE(ctx_d1.ring_dimension(), RingParams::kDegree);

  auto keys_d1_or = ctx_d1.GenerateKeyPair();
  ASSERT_TRUE(keys_d1_or.ok());
  const auto& keys_d1 = keys_d1_or.value();

  auto enc_a = EncryptedPolynomial::Encrypt(a, keys_d1.public_key, ctx_d1);
  ASSERT_TRUE(enc_a.ok());

  auto enc_prod = enc_a->MultiplyPlaintext(b, ctx_d1);
  ASSERT_TRUE(enc_prod.ok()) << enc_prod.status();

  auto dec_prod = enc_prod->Decrypt(keys_d1.private_key, ctx_d1);
  ASSERT_TRUE(dec_prod.ok());

  const auto a_coeffs = a.Decode();
  const auto b_coeffs = b.Decode();
  const auto prod_coeffs = dec_prod->Decode();
  for (int i = 0; i < RingParams::kDegree; ++i) {
    int64_t expected = (a_coeffs[i] * b_coeffs[i]) % RingParams::kModulus;
    EXPECT_EQ(prod_coeffs[i], expected) << "Slot-wise product mismatch at " << i;
  }
}

TEST_F(EncryptedPolynomialTest, Depth0Verification) {
  std::vector<int64_t> a = {1, 2, 3, 4};

  auto enc_a = fhe_ctx_->Encrypt(a, keys_.public_key);
  ASSERT_TRUE(enc_a.ok());

  auto result = enc_a.value();
  for (int i = 0; i < 5; ++i) {
    auto added = fhe_ctx_->HomomorphicAdd(result, enc_a.value());
    ASSERT_TRUE(added.ok()) << "Failed after " << i << " additions";
    result = added.value();
  }

  auto decrypted = fhe_ctx_->Decrypt(result, keys_.private_key);
  ASSERT_TRUE(decrypted.ok()) << "Decryption after chained ops failed";

  for (size_t i = 0; i < a.size(); ++i) {
    int64_t expected = (a[i] * 6) % RingParams::kModulus;
    EXPECT_EQ(decrypted.value()[i], expected)
        << "Chained addition mismatch at index " << i;
  }
}

TEST_F(EncryptedPolynomialTest, FullWorkflow) {
  std::vector<int64_t> message = {42, 100, 255, 1000};
  int64_t scalar = 2;

  auto enc = fhe_ctx_->Encrypt(message, keys_.public_key);
  ASSERT_TRUE(enc.ok());

  auto doubled = fhe_ctx_->HomomorphicMultiplyScalar(enc.value(), scalar);
  ASSERT_TRUE(doubled.ok());

  auto result = fhe_ctx_->Decrypt(doubled.value(), keys_.private_key);
  ASSERT_TRUE(result.ok());

  for (size_t i = 0; i < message.size(); ++i) {
    int64_t expected = (message[i] * scalar) % RingParams::kModulus;
    EXPECT_EQ(result.value()[i], expected);
  }
}

}  // namespace
}  // namespace f2chat
