// test/crypto/routing_polynomial_test.cc
#include "lib/crypto/routing_polynomial.h"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <limits>
#include <memory>
#include <vector>

#include "absl/status/status.h"
#include "lib/crypto/encrypted_polynomial.h"
#include "lib/crypto/fhe_context.h"
#include "lib/crypto/polynomial.h"
#include <gtest/gtest.h>

namespace f2chat {
namespace {

Polynomial MakeDeterministicPoly(int seed) {
  std::vector<int64_t> coeffs(RingParams::kDegree);
  for (int i = 0; i < RingParams::kDegree; ++i) {
    int64_t s = static_cast<int64_t>(seed) + 1;
    int64_t val = s * (i * 131 + 17) + (s * s % 97) * ((i * i + 5) % 89) +
                  ((i == ((seed * 7) % RingParams::kDegree)) ? 97 : 0);
    coeffs[i] = val % RingParams::kModulus;
  }
  return Polynomial(coeffs);
}

int64_t CenteredModError(int64_t a, int64_t b) {
  constexpr int64_t p = RingParams::kModulus;
  int64_t diff = ((a - b) % p + p) % p;
  if (diff > p / 2) diff -= p;
  return diff;
}

class RoutingPolynomialFHETest : public ::testing::Test {
 protected:
  void SetUp() override {
    auto ctx0_or = FHEContext::Create();
    ASSERT_TRUE(ctx0_or.ok()) << ctx0_or.status();
    ctx_depth0_ = std::make_unique<FHEContext>(std::move(ctx0_or.value()));

    auto keys0_or = ctx_depth0_->GenerateKeyPair();
    ASSERT_TRUE(keys0_or.ok()) << keys0_or.status();
    keys_depth0_ = std::move(keys0_or.value());
  }

  std::unique_ptr<FHEContext> ctx_depth0_;
  FHEKeyPair keys_depth0_;
};

TEST(RoutingPolynomialTest, EncodeRouteAndExtractMessageRoundtrip) {
  Polynomial src = MakeDeterministicPoly(1);
  Polynomial dst = MakeDeterministicPoly(2);
  Polynomial msg = MakeDeterministicPoly(3);

  Polynomial routed = RoutingPolynomial::EncodeRoute(src, dst, msg);
  auto extracted_or = RoutingPolynomial::ExtractMessage(routed, dst);
  ASSERT_TRUE(extracted_or.ok());
  EXPECT_EQ(*extracted_or, msg);

  // Wrong destination ID must not recover the original message.
  auto wrong_or = RoutingPolynomial::ExtractMessage(routed, src);
  ASSERT_TRUE(wrong_or.ok());
  EXPECT_NE(*wrong_or, msg);

  // Modular wraparound near kModulus - 1.
  std::vector<int64_t> high_dst(RingParams::kDegree, RingParams::kModulus - 10);
  std::vector<int64_t> high_msg(RingParams::kDegree, 50);
  Polynomial routed_wrap = RoutingPolynomial::EncodeRoute(
      src, Polynomial(high_dst), Polynomial(high_msg));
  auto recovered_wrap =
      RoutingPolynomial::ExtractMessage(routed_wrap, Polynomial(high_dst));
  ASSERT_TRUE(recovered_wrap.ok());
  EXPECT_EQ(*recovered_wrap, Polynomial(high_msg));
}

TEST(RoutingPolynomialTest, EmbedAndExtractMailboxID) {
  const int payload_slots =
      RingParams::kDegree - RoutingPolynomial::kMailboxIDSlots;
  ASSERT_GT(payload_slots, 0);

  std::vector<int64_t> msg_coeffs(RingParams::kDegree, 0);
  for (int i = 0; i < payload_slots; ++i) {
    msg_coeffs[i] = (i * 7 + 3) % RingParams::kModulus;
  }
  // Extra slots past payload_slots are truncated when embedding.
  for (int i = payload_slots; i < RingParams::kDegree; ++i) {
    msg_coeffs[i] = 9999;
  }
  Polynomial msg(msg_coeffs);

  const std::vector<int64_t> test_ids = {
      0LL,
      1LL,
      0x123456789ABCDEF0LL,
      -1LL,
      -0x123456789ABCDEF0LL,
      std::numeric_limits<int64_t>::max(),
      std::numeric_limits<int64_t>::min(),
  };

  for (int64_t id : test_ids) {
    Polynomial embedded = RoutingPolynomial::EmbedMailboxID(id, msg);
    EXPECT_EQ(RoutingPolynomial::ExtractMailboxID(embedded), id)
        << "Mailbox ID roundtrip failed for " << id;

    const auto embedded_coeffs = embedded.Decode();
    for (int i = 0; i < payload_slots; ++i) {
      EXPECT_EQ(embedded_coeffs[RoutingPolynomial::kMailboxIDSlots + i],
                msg_coeffs[i])
          << "Payload mismatch at slot " << i << " for id " << id;
    }
  }
}

TEST(RoutingPolynomialTest, CreateIdentityWeightsAndApplyRoutingWeights) {
  const int num_positions = 4;
  RoutingWeights id_weights = RoutingPolynomial::CreateIdentityWeights(
      num_positions, RingParams::kNumCharacters);
  ASSERT_EQ(id_weights.num_positions(), num_positions);
  ASSERT_EQ(id_weights.num_characters(), RingParams::kNumCharacters);
  for (int p = 0; p < num_positions; ++p) {
    for (int j = 0; j < RingParams::kNumCharacters; ++j) {
      EXPECT_DOUBLE_EQ(id_weights.weights[p][j], 1.0);
    }
  }

  Polynomial poly = MakeDeterministicPoly(5);
  Polynomial applied = RoutingPolynomial::ApplyRoutingWeights(poly, id_weights);
  EXPECT_EQ(applied, poly);

  // Invalid weights should safely return input unchanged.
  RoutingWeights bad_weights;
  EXPECT_EQ(RoutingPolynomial::ApplyRoutingWeights(poly, bad_weights), poly);

  RoutingWeights mismatched_chars =
      RoutingPolynomial::CreateIdentityWeights(2, RingParams::kNumCharacters + 1);
  EXPECT_EQ(RoutingPolynomial::ApplyRoutingWeights(poly, mismatched_chars), poly);
}

TEST(RoutingPolynomialTest, LearnRoutingWeightsValidationErrors) {
  Polynomial p = MakeDeterministicPoly(1);
  std::vector<RoutingExample> empty_examples;
  EXPECT_EQ(
      RoutingPolynomial::LearnRoutingWeights(empty_examples, 2,
                                             RingParams::kNumCharacters)
          .status()
          .code(),
      absl::StatusCode::kInvalidArgument);

  std::vector<RoutingExample> one_example = {{p, p, p, p}};
  EXPECT_EQ(
      RoutingPolynomial::LearnRoutingWeights(one_example, 0,
                                             RingParams::kNumCharacters)
          .status()
          .code(),
      absl::StatusCode::kInvalidArgument);
  EXPECT_EQ(
      RoutingPolynomial::LearnRoutingWeights(one_example, 2,
                                             RingParams::kNumCharacters - 1)
          .status()
          .code(),
      absl::StatusCode::kInvalidArgument);
}

TEST(RoutingPolynomialTest, LearnRoutingWeightsIdentity) {
  const int num_positions = 2;
  std::vector<RoutingExample> examples;
  for (int t = 0; t < 12; ++t) {
    Polynomial src = MakeDeterministicPoly(t * 3);
    Polynomial dst = MakeDeterministicPoly(t * 3 + 1);
    Polynomial msg = MakeDeterministicPoly(t * 3 + 2);
    Polynomial expected = RoutingPolynomial::EncodeRoute(src, dst, msg);
    examples.push_back({src, dst, msg, expected});
  }

  auto learned_or = RoutingPolynomial::LearnRoutingWeights(
      examples, num_positions, RingParams::kNumCharacters);
  ASSERT_TRUE(learned_or.ok()) << learned_or.status();
  const auto& weights = learned_or.value();
  ASSERT_EQ(weights.num_positions(), num_positions);
  ASSERT_EQ(weights.num_characters(), RingParams::kNumCharacters);

  // Learned weights must reproduce every example with near-zero residual.
  for (const auto& ex : examples) {
    Polynomial routed = RoutingPolynomial::EncodeRoute(
        ex.source_poly, ex.destination_poly, ex.message_poly);
    Polynomial actual = RoutingPolynomial::ApplyRoutingWeights(routed, weights);
    EXPECT_EQ(actual, ex.expected_output);
  }
}

TEST(RoutingPolynomialTest, LearnRoutingWeightsCharacterWeighted) {
  const int num_positions = 4;
  RoutingWeights target_weights;
  target_weights.weights.assign(
      num_positions, std::vector<double>(RingParams::kNumCharacters, 0.0));
  for (int p = 0; p < num_positions; ++p) {
    for (int j = 0; j < RingParams::kNumCharacters; ++j) {
      target_weights.weights[p][j] =
          static_cast<double>((p + 1) * ((j % 3) + 1) - (j % 2));
    }
  }

  std::vector<RoutingExample> examples;
  for (int t = 0; t < 16; ++t) {
    Polynomial src = MakeDeterministicPoly(t * 5 + 1);
    Polynomial dst = MakeDeterministicPoly(t * 5 + 2);
    Polynomial msg = MakeDeterministicPoly(t * 5 + 3);
    Polynomial routed = RoutingPolynomial::EncodeRoute(src, dst, msg);
    Polynomial expected =
        RoutingPolynomial::ApplyRoutingWeights(routed, target_weights);
    examples.push_back({src, dst, msg, expected});
  }

  auto learned_or = RoutingPolynomial::LearnRoutingWeights(
      examples, num_positions, RingParams::kNumCharacters);
  ASSERT_TRUE(learned_or.ok()) << learned_or.status();
  const auto& learned = learned_or.value();

  double max_coeff_err = 0.0;
  for (const auto& ex : examples) {
    Polynomial routed = RoutingPolynomial::EncodeRoute(
        ex.source_poly, ex.destination_poly, ex.message_poly);
    Polynomial actual = RoutingPolynomial::ApplyRoutingWeights(routed, learned);
    const auto actual_c = actual.Decode();
    const auto expected_c = ex.expected_output.Decode();
    for (int s = 0; s < RingParams::kDegree; ++s) {
      max_coeff_err = std::max(
          max_coeff_err,
          static_cast<double>(std::abs(CenteredModError(actual_c[s], expected_c[s]))));
    }
  }
  EXPECT_EQ(max_coeff_err, 0.0);

  // Verify generalization on an unseen test example.
  Polynomial unseen_src = MakeDeterministicPoly(999);
  Polynomial unseen_dst = MakeDeterministicPoly(1000);
  Polynomial unseen_msg = MakeDeterministicPoly(1001);
  Polynomial unseen_routed =
      RoutingPolynomial::EncodeRoute(unseen_src, unseen_dst, unseen_msg);
  EXPECT_EQ(RoutingPolynomial::ApplyRoutingWeights(unseen_routed, learned),
            RoutingPolynomial::ApplyRoutingWeights(unseen_routed, target_weights));
}

TEST_F(RoutingPolynomialFHETest, HomomorphicEncodeRouteAndExtractMessage) {
  Polynomial src = MakeDeterministicPoly(10);
  Polynomial dst = MakeDeterministicPoly(20);
  Polynomial msg = MakeDeterministicPoly(30);

  auto enc_src = EncryptedPolynomial::Encrypt(src, keys_depth0_.public_key, *ctx_depth0_);
  auto enc_dst = EncryptedPolynomial::Encrypt(dst, keys_depth0_.public_key, *ctx_depth0_);
  auto enc_msg = EncryptedPolynomial::Encrypt(msg, keys_depth0_.public_key, *ctx_depth0_);
  ASSERT_TRUE(enc_src.ok() && enc_dst.ok() && enc_msg.ok());

  auto enc_routed = RoutingPolynomial::HomomorphicEncodeRoute(
      *enc_src, *enc_dst, *enc_msg, *ctx_depth0_);
  ASSERT_TRUE(enc_routed.ok()) << enc_routed.status();

  auto dec_routed = enc_routed->Decrypt(keys_depth0_.private_key, *ctx_depth0_);
  ASSERT_TRUE(dec_routed.ok());
  EXPECT_EQ(*dec_routed, RoutingPolynomial::EncodeRoute(src, dst, msg));

  auto enc_extracted = RoutingPolynomial::HomomorphicExtractMessage(
      *enc_routed, *enc_dst, *ctx_depth0_);
  ASSERT_TRUE(enc_extracted.ok()) << enc_extracted.status();

  auto dec_extracted =
      enc_extracted->Decrypt(keys_depth0_.private_key, *ctx_depth0_);
  ASSERT_TRUE(dec_extracted.ok());
  EXPECT_EQ(*dec_extracted, msg);
}

TEST_F(RoutingPolynomialFHETest, HomomorphicApplyRoutingWeightsUniformDepth0) {
  Polynomial input = MakeDeterministicPoly(42);
  auto enc_input =
      EncryptedPolynomial::Encrypt(input, keys_depth0_.public_key, *ctx_depth0_);
  ASSERT_TRUE(enc_input.ok());

  // 1) Identity weights (uniform) at Depth-0 preserve all kDegree slots.
  RoutingWeights id_weights =
      RoutingPolynomial::CreateIdentityWeights(2, RingParams::kNumCharacters);
  auto enc_id_out = RoutingPolynomial::HomomorphicApplyRoutingWeights(
      *enc_input, id_weights, *ctx_depth0_);
  ASSERT_TRUE(enc_id_out.ok()) << enc_id_out.status();
  auto dec_id_out = enc_id_out->Decrypt(keys_depth0_.private_key, *ctx_depth0_);
  ASSERT_TRUE(dec_id_out.ok());
  EXPECT_EQ(*dec_id_out, RoutingPolynomial::ApplyRoutingWeights(input, id_weights));

  // 2) Non-identity uniform character weights at Depth-0.
  RoutingWeights uniform_weights;
  uniform_weights.weights.assign(
      3, std::vector<double>(RingParams::kNumCharacters, 0.0));
  for (int p = 0; p < 3; ++p) {
    for (int j = 0; j < RingParams::kNumCharacters; ++j) {
      uniform_weights.weights[p][j] = (j % 2 == 0) ? (j + 1) : -(j + 1);
    }
  }

  auto enc_out = RoutingPolynomial::HomomorphicApplyRoutingWeights(
      *enc_input, uniform_weights, *ctx_depth0_);
  ASSERT_TRUE(enc_out.ok()) << enc_out.status();

  auto dec_out = enc_out->Decrypt(keys_depth0_.private_key, *ctx_depth0_);
  ASSERT_TRUE(dec_out.ok());

  const Polynomial pt_out =
      RoutingPolynomial::ApplyRoutingWeights(input, uniform_weights);
  const auto dec_coeffs = dec_out->Decode();
  const auto pt_coeffs = pt_out.Decode();

  const int non_wrap_limit = RingParams::kDegree - RingParams::kNumCharacters;
  for (int s = 0; s < non_wrap_limit; ++s) {
    EXPECT_EQ(dec_coeffs[s], pt_coeffs[s])
        << "Uniform Depth-0 FHE routing mismatch at slot " << s;
  }
}

TEST_F(RoutingPolynomialFHETest, HomomorphicApplyRoutingWeightsPositionDependent) {
  Polynomial input = MakeDeterministicPoly(77);

  RoutingWeights pos_weights;
  pos_weights.weights.assign(
      4, std::vector<double>(RingParams::kNumCharacters, 0.0));
  for (int p = 0; p < 4; ++p) {
    for (int j = 0; j < RingParams::kNumCharacters; ++j) {
      pos_weights.weights[p][j] = static_cast<double>(p + j + 1);
    }
  }

  // Must fail cleanly on Depth-0 FHEContext.
  auto enc_input_d0 =
      EncryptedPolynomial::Encrypt(input, keys_depth0_.public_key, *ctx_depth0_);
  ASSERT_TRUE(enc_input_d0.ok());
  auto fail_d0 = RoutingPolynomial::HomomorphicApplyRoutingWeights(
      *enc_input_d0, pos_weights, *ctx_depth0_);
  EXPECT_FALSE(fail_d0.ok());
  EXPECT_EQ(fail_d0.status().code(), absl::StatusCode::kInvalidArgument);

  // Must succeed on Depth-1 FHEContext and match plaintext ApplyRoutingWeights.
  auto ctx1_or = FHEContext::CreateWithDepth(1);
  ASSERT_TRUE(ctx1_or.ok()) << ctx1_or.status();
  const auto& ctx1 = ctx1_or.value();
  EXPECT_EQ(ctx1.multiplicative_depth(), 1);

  auto keys1_or = ctx1.GenerateKeyPair();
  ASSERT_TRUE(keys1_or.ok()) << keys1_or.status();
  const auto& keys1 = keys1_or.value();

  auto enc_input_d1 = EncryptedPolynomial::Encrypt(input, keys1.public_key, ctx1);
  ASSERT_TRUE(enc_input_d1.ok());

  auto enc_out_d1 = RoutingPolynomial::HomomorphicApplyRoutingWeights(
      *enc_input_d1, pos_weights, ctx1);
  ASSERT_TRUE(enc_out_d1.ok()) << enc_out_d1.status();

  auto dec_out_d1 = enc_out_d1->Decrypt(keys1.private_key, ctx1);
  ASSERT_TRUE(dec_out_d1.ok());

  const Polynomial pt_out =
      RoutingPolynomial::ApplyRoutingWeights(input, pos_weights);
  const auto dec_coeffs = dec_out_d1->Decode();
  const auto pt_coeffs = pt_out.Decode();

  const int non_wrap_limit = RingParams::kDegree - RingParams::kNumCharacters;
  for (int s = 0; s < non_wrap_limit; ++s) {
    EXPECT_EQ(dec_coeffs[s], pt_coeffs[s])
        << "Position-dependent Depth-1 FHE routing mismatch at slot " << s;
  }
}

}  // namespace
}  // namespace f2chat
