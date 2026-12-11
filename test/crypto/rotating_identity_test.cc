// test/crypto/rotating_identity_test.cc
//
// Unit tests for epoch-based RotatingPolynomialIdentity.

#include "lib/crypto/polynomial_identity.h"

#include <cmath>
#include <cstdint>
#include <limits>
#include <string>
#include <vector>

#include "absl/status/status.h"
#include "absl/time/clock.h"
#include "absl/time/time.h"
#include "lib/crypto/polynomial_params.h"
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

TEST(RotatingPolynomialIdentityTest, CreateRejectsEmptySeed) {
  auto empty_or = RotatingPolynomialIdentity::Create("");
  EXPECT_FALSE(empty_or.ok());
  EXPECT_EQ(empty_or.status().code(), absl::StatusCode::kInvalidArgument);

  auto valid_or = RotatingPolynomialIdentity::Create("shared-contact-seed-v1");
  ASSERT_TRUE(valid_or.ok()) << valid_or.status();
  EXPECT_EQ(valid_or->seed(), "shared-contact-seed-v1");
}

TEST(RotatingPolynomialIdentityTest, SameEpochIsDeterministicAndBounded) {
  auto id_a_or = RotatingPolynomialIdentity::Create("alice-bob-secret-seed");
  auto id_b_or = RotatingPolynomialIdentity::Create("alice-bob-secret-seed");
  auto id_other_or = RotatingPolynomialIdentity::Create("alice-carol-secret-seed");
  ASSERT_TRUE(id_a_or.ok() && id_b_or.ok() && id_other_or.ok());

  const Polynomial p1 = id_a_or->GetIdentityForEpoch(42);
  const Polynomial p2 = id_b_or->GetIdentityForEpoch(42);
  const Polynomial p_other = id_other_or->GetIdentityForEpoch(42);

  EXPECT_EQ(p1, p2);
  EXPECT_NE(p1, p_other);

  const auto& coeffs = p1.coefficients();
  ASSERT_EQ(static_cast<int>(coeffs.size()), RingParams::kDegree);
  bool has_nonzero = false;
  for (int64_t coeff : coeffs) {
    EXPECT_GE(coeff, 0);
    EXPECT_LT(coeff, RingParams::kModulus);
    if (coeff != 0) {
      has_nonzero = true;
    }
  }
  EXPECT_TRUE(has_nonzero);
}

TEST(RotatingPolynomialIdentityTest, DifferentEpochsAreUnlinkableAndUncorrelated) {
  auto id_or = RotatingPolynomialIdentity::Create("fixed-test-seed-001");
  ASSERT_TRUE(id_or.ok());
  const auto& id = *id_or;

  const Polynomial e0 = id.GetIdentityForEpoch(100);
  const Polynomial e1 = id.GetIdentityForEpoch(101);
  const Polynomial e2 = id.GetIdentityForEpoch(102);

  EXPECT_NE(e0, e1);
  EXPECT_NE(e1, e2);
  EXPECT_NE(e0, e2);

  const double r_01 =
      ComputePearsonCorrelation(e0.coefficients(), e1.coefficients());
  const double r_12 =
      ComputePearsonCorrelation(e1.coefficients(), e2.coefficients());
  EXPECT_LT(std::abs(r_01), 0.35);
  EXPECT_LT(std::abs(r_12), 0.35);

  // Aggregate correlation across 16 consecutive epoch pairs (1024 samples).
  std::vector<int64_t> prev_samples;
  std::vector<int64_t> next_samples;
  prev_samples.reserve(16 * RingParams::kDegree);
  next_samples.reserve(16 * RingParams::kDegree);
  for (int64_t epoch = 200; epoch < 216; ++epoch) {
    const auto c_prev = id.GetIdentityForEpoch(epoch).coefficients();
    const auto c_next = id.GetIdentityForEpoch(epoch + 1).coefficients();
    prev_samples.insert(prev_samples.end(), c_prev.begin(), c_prev.end());
    next_samples.insert(next_samples.end(), c_next.begin(), c_next.end());
  }
  const double r_agg = ComputePearsonCorrelation(prev_samples, next_samples);
  EXPECT_LT(std::abs(r_agg), 0.15);
}

TEST(RotatingPolynomialIdentityTest, GetAcceptedIdentitiesCoversToleranceWindow) {
  auto id_or = RotatingPolynomialIdentity::Create("clock-drift-seed");
  ASSERT_TRUE(id_or.ok());
  const auto& id = *id_or;

  constexpr int64_t kEpoch = 1000;
  const std::vector<Polynomial> accepted = id.GetAcceptedIdentities(kEpoch, 1);
  ASSERT_EQ(accepted.size(), 3U);
  EXPECT_EQ(accepted[0], id.GetIdentityForEpoch(kEpoch - 1));
  EXPECT_EQ(accepted[1], id.GetIdentityForEpoch(kEpoch));
  EXPECT_EQ(accepted[2], id.GetIdentityForEpoch(kEpoch + 1));

  const std::vector<Polynomial> exact_only = id.GetAcceptedIdentities(kEpoch, 0);
  ASSERT_EQ(exact_only.size(), 1U);
  EXPECT_EQ(exact_only[0], id.GetIdentityForEpoch(kEpoch));

  EXPECT_TRUE(id.GetAcceptedIdentities(kEpoch, -1).empty());

  // Boundary clamp checks around int64_t::min() and int64_t::max().
  const auto min_window =
      id.GetAcceptedIdentities(std::numeric_limits<int64_t>::min(), 1);
  ASSERT_EQ(min_window.size(), 2U);
  EXPECT_EQ(min_window[0],
            id.GetIdentityForEpoch(std::numeric_limits<int64_t>::min()));
  EXPECT_EQ(min_window[1],
            id.GetIdentityForEpoch(std::numeric_limits<int64_t>::min() + 1));

  const auto max_window =
      id.GetAcceptedIdentities(std::numeric_limits<int64_t>::max(), 1);
  ASSERT_EQ(max_window.size(), 2U);
  EXPECT_EQ(max_window[0],
            id.GetIdentityForEpoch(std::numeric_limits<int64_t>::max() - 1));
  EXPECT_EQ(max_window[1],
            id.GetIdentityForEpoch(std::numeric_limits<int64_t>::max()));
}

TEST(RotatingPolynomialIdentityTest, RatchetProducesDistinctUncorrelatedIdentities) {
  auto initial_or = RotatingPolynomialIdentity::Create("ratchet-base-seed");
  ASSERT_TRUE(initial_or.ok());
  const auto& initial = *initial_or;

  auto step1_or = initial.Ratchet();
  auto step1_dup_or = initial.Ratchet();
  ASSERT_TRUE(step1_or.ok() && step1_dup_or.ok());
  const auto& step1 = *step1_or;

  // Ratcheting is deterministic and yields a 32-byte distinct seed.
  EXPECT_EQ(step1.seed(), step1_dup_or->seed());
  EXPECT_EQ(step1.seed().size(), 32U);
  EXPECT_NE(step1.seed(), initial.seed());

  auto step2_or = step1.Ratchet();
  ASSERT_TRUE(step2_or.ok());
  EXPECT_NE(step2_or->seed(), step1.seed());
  EXPECT_NE(step2_or->seed(), initial.seed());

  // Identities derived at the same epoch before vs after ratcheting are
  // distinct and uncorrelated.
  std::vector<int64_t> before_samples;
  std::vector<int64_t> after_samples;
  before_samples.reserve(8 * RingParams::kDegree);
  after_samples.reserve(8 * RingParams::kDegree);
  for (int64_t epoch = 0; epoch < 8; ++epoch) {
    const Polynomial p_before = initial.GetIdentityForEpoch(epoch);
    const Polynomial p_after = step1.GetIdentityForEpoch(epoch);
    EXPECT_NE(p_before, p_after);
    const auto& cb = p_before.coefficients();
    const auto& ca = p_after.coefficients();
    before_samples.insert(before_samples.end(), cb.begin(), cb.end());
    after_samples.insert(after_samples.end(), ca.begin(), ca.end());
  }
  EXPECT_LT(std::abs(ComputePearsonCorrelation(before_samples, after_samples)),
            0.2);
}

TEST(RotatingPolynomialIdentityTest, CurrentEpochMatchesWallClock) {
  const int64_t before_sec = absl::ToUnixSeconds(absl::Now());
  const int64_t epoch_1s =
      RotatingPolynomialIdentity::CurrentEpoch(absl::Seconds(1));
  const int64_t zero_dur_epoch =
      RotatingPolynomialIdentity::CurrentEpoch(absl::ZeroDuration());
  const int64_t neg_dur_epoch =
      RotatingPolynomialIdentity::CurrentEpoch(absl::Seconds(-5));
  const int64_t after_sec = absl::ToUnixSeconds(absl::Now());

  EXPECT_GE(epoch_1s, before_sec);
  EXPECT_LE(epoch_1s, after_sec);

  // Non-positive durations fall back to 1-second epochs.
  EXPECT_GE(zero_dur_epoch, before_sec);
  EXPECT_LE(zero_dur_epoch, after_sec);
  EXPECT_GE(neg_dur_epoch, before_sec);
  EXPECT_LE(neg_dur_epoch, after_sec);

  const int64_t before_60s = absl::ToUnixSeconds(absl::Now()) / 60;
  const int64_t epoch_60s =
      RotatingPolynomialIdentity::CurrentEpoch(absl::Seconds(60));
  const int64_t after_60s = absl::ToUnixSeconds(absl::Now()) / 60;
  EXPECT_GE(epoch_60s, before_60s);
  EXPECT_LE(epoch_60s, after_60s);

  // Sub-second epoch duration (100 ms).
  constexpr int64_t kHundredMsNs = 100'000'000LL;
  const int64_t before_100ms = absl::ToUnixNanos(absl::Now()) / kHundredMsNs;
  const int64_t epoch_100ms =
      RotatingPolynomialIdentity::CurrentEpoch(absl::Milliseconds(100));
  const int64_t after_100ms = absl::ToUnixNanos(absl::Now()) / kHundredMsNs;
  EXPECT_GE(epoch_100ms, before_100ms);
  EXPECT_LE(epoch_100ms, after_100ms);
}

}  // namespace
}  // namespace f2chat
