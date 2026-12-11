// lib/crypto/routing_polynomial.cc
#include "lib/crypto/routing_polynomial.h"

#include <Eigen/Dense>
#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "absl/strings/str_cat.h"
#include "lib/crypto/modular_math.h"

namespace f2chat {

namespace {

int64_t RoundWeightModP(double w, int64_t modulus) {
  if (std::abs(w) <= 1e15) {
    return ModP(std::llround(w), modulus);
  }
  return ModP(std::llround(std::fmod(w, static_cast<double>(modulus))),
              modulus);
}

bool ValidateRoutingWeights(const RoutingWeights& weights,
                            std::string* error_msg) {
  if (weights.weights.empty()) {
    if (error_msg) *error_msg = "Routing weights must not be empty";
    return false;
  }
  if (weights.num_characters() != RingParams::kNumCharacters) {
    if (error_msg) {
      *error_msg = absl::StrCat(
          "Routing weights character count mismatch: ",
          weights.num_characters(), " != ", RingParams::kNumCharacters);
    }
    return false;
  }
  const size_t expected_chars = static_cast<size_t>(RingParams::kNumCharacters);
  for (size_t p = 0; p < weights.weights.size(); ++p) {
    if (weights.weights[p].size() != expected_chars) {
      if (error_msg) {
        *error_msg = absl::StrCat(
            "Routing weights row ", p, " has size ",
            weights.weights[p].size(), " != ", expected_chars);
      }
      return false;
    }
    for (size_t j = 0; j < expected_chars; ++j) {
      if (!std::isfinite(weights.weights[p][j])) {
        if (error_msg) {
          *error_msg = absl::StrCat(
              "Routing weights contain non-finite value at [", p, "][", j,
              "]");
        }
        return false;
      }
    }
  }
  return true;
}

absl::Status AssemblePositionEquations(
    const std::vector<RoutingExample>& examples,
    int num_positions,
    int num_characters,
    std::vector<std::vector<std::vector<int64_t>>>* rows_a,
    std::vector<std::vector<int64_t>>* rows_b) {
  rows_a->assign(num_positions, {});
  rows_b->assign(num_positions, {});

  for (const auto& example : examples) {
    const Polynomial routed = RoutingPolynomial::EncodeRoute(
        example.source_poly, example.destination_poly, example.message_poly);
    const std::vector<Polynomial> projs = routed.ProjectToAllCharacters();
    if (projs.size() != static_cast<size_t>(num_characters)) {
      return absl::InternalError(
          "Unexpected number of character projections during training");
    }

    const auto& expected_coeffs = example.expected_output.coefficients();
    for (int s = 0; s < RingParams::kDegree; ++s) {
      const int pos = s % num_positions;
      std::vector<int64_t> row(num_characters);
      for (int j = 0; j < num_characters; ++j) {
        row[j] = projs[j].coefficients()[s];
      }
      (*rows_a)[pos].push_back(std::move(row));
      (*rows_b)[pos].push_back(expected_coeffs[s]);
    }
  }
  return absl::OkStatus();
}

double CenteredModularRms(const Eigen::MatrixXd& a_mat,
                          const std::vector<int64_t>& pos_rows_b,
                          const Eigen::VectorXd& w) {
  const int m = static_cast<int>(pos_rows_b.size());
  double sq_sum = 0.0;
  for (int i = 0; i < m; ++i) {
    const double dot_val = a_mat.row(i).dot(w);
    if (!std::isfinite(dot_val) || std::abs(dot_val) > 1e15) {
      return std::numeric_limits<double>::infinity();
    }
    const int64_t pred = std::llround(dot_val);
    const int64_t pred_mod = ModP(pred, RingParams::kModulus);
    const int64_t target_mod = ModP(pos_rows_b[i], RingParams::kModulus);
    const int64_t err =
        CenterModP(pred_mod - target_mod, RingParams::kModulus);
    sq_sum += static_cast<double>(err) * static_cast<double>(err);
  }
  return std::sqrt(sq_sum / static_cast<double>(m));
}

absl::StatusOr<std::vector<double>> SolvePositionWeights(
    const std::vector<std::vector<int64_t>>& pos_rows_a,
    const std::vector<int64_t>& pos_rows_b,
    int num_characters,
    int pos) {
  const int m = static_cast<int>(pos_rows_a.size());
  const int k = num_characters;
  Eigen::MatrixXd a_mat(m, k);
  Eigen::VectorXd b_uncentered(m);
  Eigen::VectorXd b_centered(m);

  for (int i = 0; i < m; ++i) {
    for (int j = 0; j < k; ++j) {
      a_mat(i, j) = static_cast<double>(pos_rows_a[i][j]);
    }
    b_uncentered(i) = static_cast<double>(pos_rows_b[i]);
    b_centered(i) =
        static_cast<double>(CenterModP(pos_rows_b[i], RingParams::kModulus));
  }

  Eigen::BDCSVD<Eigen::MatrixXd> svd(
      a_mat, Eigen::ComputeThinU | Eigen::ComputeThinV);
  if (svd.info() != Eigen::Success) {
    return absl::InternalError(
        absl::StrCat("Eigen::BDCSVD failed for position ", pos));
  }

  Eigen::VectorXd w_best = svd.solve(b_uncentered);
  double rms_best = CenteredModularRms(a_mat, pos_rows_b, w_best);

  if (rms_best > 1.0) {
    const Eigen::VectorXd w_cb = svd.solve(b_centered);
    const double rms_cb = CenteredModularRms(a_mat, pos_rows_b, w_cb);
    if (rms_cb < rms_best) {
      w_best = w_cb;
      rms_best = rms_cb;
    }
  }

  if (rms_best > 1.0) {
    int rank = 0;
    auto w_mod_vec = SolveLinearSystemModP(
        pos_rows_a, pos_rows_b, k, RingParams::kModulus, &rank);
    if (w_mod_vec.has_value()) {
      Eigen::Map<const Eigen::VectorXd> w_mod(w_mod_vec->data(), k);
      const double max_abs = w_mod.cwiseAbs().maxCoeff();
      if (rank == k || max_abs <= 100.0) {
        const double rms_mod = CenteredModularRms(a_mat, pos_rows_b, w_mod);
        if (rms_mod < rms_best) {
          w_best = w_mod;
        }
      }
    }
  }

  std::vector<double> result(k);
  for (int j = 0; j < k; ++j) {
    result[j] = w_best(j);
  }
  return result;
}

bool AreWeightsPositionUniform(const RoutingWeights& weights) {
  const int num_positions = weights.num_positions();
  const int num_characters = weights.num_characters();
  for (int p = 1; p < num_positions; ++p) {
    for (int j = 0; j < num_characters; ++j) {
      if (std::abs(weights.weights[p][j] - weights.weights[0][j]) > 1e-9) {
        return false;
      }
    }
  }
  return true;
}

int64_t ComputeFourierMaskCoeff(const std::vector<double>& row_weights,
                                int k,
                                int64_t omega,
                                int64_t n_inv,
                                int64_t modulus) {
  int64_t sum_j = 0;
  const int num_characters = static_cast<int>(row_weights.size());
  for (int j = 0; j < num_characters; ++j) {
    const int64_t w_j = RoundWeightModP(row_weights[j], modulus);
    const int64_t chi_jk =
        ModPowP(omega, static_cast<int64_t>(j) * k, modulus);
    sum_j = ModP(sum_j + ModMulP(w_j, chi_jk, modulus), modulus);
  }
  return CenterModP(ModMulP(n_inv, sum_j, modulus), modulus);
}

absl::Status AccumulateEncryptedTerm(std::optional<EncryptedPolynomial>* acc,
                                     EncryptedPolynomial term,
                                     const FHEContext& fhe_ctx) {
  if (!acc->has_value()) {
    *acc = std::move(term);
    return absl::OkStatus();
  }
  auto sum_or = (*acc)->Add(term, fhe_ctx);
  if (!sum_or.ok()) {
    return sum_or.status();
  }
  *acc = std::move(sum_or).value();
  return absl::OkStatus();
}

absl::StatusOr<EncryptedPolynomial> ApplyUniformWeightsFHE(
    const EncryptedPolynomial& input,
    const std::vector<double>& row_weights,
    int64_t omega,
    int64_t n_inv,
    const FHEContext& fhe_ctx) {
  // Strict Depth-0 via Fourier inversion:
  //   sum_j w[0][j] * Proj_j(input) = sum_k c_k * Rotate(input, k)
  // where c_k = n^{-1} * sum_j w[0][j] * omega^(j*k) mod p.
  // For identity weights (w=1), c_0 = 1 and c_{k>0} = 0 (zero noise growth!).
  const int num_characters = static_cast<int>(row_weights.size());
  const int64_t modulus = RingParams::kModulus;
  std::optional<EncryptedPolynomial> acc;

  for (int k = 0; k < num_characters; ++k) {
    const int64_t c_k =
        ComputeFourierMaskCoeff(row_weights, k, omega, n_inv, modulus);
    if (c_k == 0) {
      continue;
    }

    EncryptedPolynomial term = input;
    if (k > 0) {
      auto rot_or = input.Rotate(k, fhe_ctx);
      if (!rot_or.ok()) return rot_or.status();
      term = std::move(rot_or).value();
    }
    if (c_k != 1) {
      auto scaled_or = term.MultiplyScalar(c_k, fhe_ctx);
      if (!scaled_or.ok()) return scaled_or.status();
      term = std::move(scaled_or).value();
    }
    const absl::Status status =
        AccumulateEncryptedTerm(&acc, std::move(term), fhe_ctx);
    if (!status.ok()) return status;
  }

  if (!acc.has_value()) {
    return input.MultiplyScalar(0, fhe_ctx);
  }
  return std::move(acc).value();
}

absl::StatusOr<EncryptedPolynomial> ApplyPositionDependentWeightsFHE(
    const EncryptedPolynomial& input,
    const RoutingWeights& weights,
    int64_t omega,
    int64_t n_inv,
    const FHEContext& fhe_ctx) {
  // Position-dependent weights (Depth >= 1): combine per-rotation slot masks
  // mask_k[s] = n^{-1} * sum_j w[s % P][j] * omega^(j*k) mod p.
  const int num_positions = weights.num_positions();
  const int num_characters = weights.num_characters();
  const int64_t modulus = RingParams::kModulus;
  std::optional<EncryptedPolynomial> acc;

  for (int k = 0; k < num_characters; ++k) {
    std::vector<int64_t> mask_k(RingParams::kDegree, 0);
    bool all_zero = true;
    for (int s = 0; s < RingParams::kDegree; ++s) {
      const int pos = s % num_positions;
      const int64_t c_sk = ComputeFourierMaskCoeff(
          weights.weights[pos], k, omega, n_inv, modulus);
      mask_k[s] = c_sk;
      if (c_sk != 0) all_zero = false;
    }
    if (all_zero) {
      continue;
    }

    EncryptedPolynomial rotated = input;
    if (k > 0) {
      auto rot_or = input.Rotate(k, fhe_ctx);
      if (!rot_or.ok()) return rot_or.status();
      rotated = std::move(rot_or).value();
    }
    auto masked_or = rotated.MultiplyPlaintext(Polynomial(mask_k), fhe_ctx);
    if (!masked_or.ok()) return masked_or.status();

    const absl::Status status =
        AccumulateEncryptedTerm(&acc, std::move(masked_or).value(), fhe_ctx);
    if (!status.ok()) return status;
  }

  if (!acc.has_value()) {
    return input.MultiplyScalar(0, fhe_ctx);
  }
  return std::move(acc).value();
}

}  // namespace

Polynomial RoutingPolynomial::EncodeRoute(
    const Polynomial& source_poly,
    const Polynomial& destination_poly,
    const Polynomial& message_poly) {
  // Reversible algebraic encoding: routed = message + destination (mod p).
  (void)source_poly;
  return message_poly.Add(destination_poly);
}

absl::StatusOr<Polynomial> RoutingPolynomial::ExtractMessage(
    const Polynomial& routed_poly,
    const Polynomial& my_poly_id) {
  return routed_poly.Subtract(my_poly_id);
}

RoutingWeights RoutingPolynomial::CreateIdentityWeights(int num_positions,
                                                          int num_characters) {
  RoutingWeights weights;
  if (num_positions > 0 && num_characters > 0) {
    weights.weights.assign(num_positions,
                           std::vector<double>(num_characters, 1.0));
  }
  return weights;
}

absl::StatusOr<RoutingWeights> RoutingPolynomial::LearnRoutingWeights(
    const std::vector<RoutingExample>& examples,
    int num_positions,
    int num_characters) {
  if (examples.empty()) {
    return absl::InvalidArgumentError("No training examples provided");
  }
  if (num_positions <= 0 || num_characters <= 0) {
    return absl::InvalidArgumentError("Invalid dimensions");
  }
  if (num_characters != RingParams::kNumCharacters) {
    return absl::InvalidArgumentError(absl::StrCat(
        "num_characters must match RingParams::kNumCharacters (",
        RingParams::kNumCharacters, "), got ", num_characters));
  }

  // Assemble linear equations grouped by position p = s % num_positions.
  // Because each slot s only couples weights w[s % num_positions][0..k-1],
  // solving per position is mathematically identical to the block-diagonal
  // global system while avoiding O((P*K)^3) scaling.
  std::vector<std::vector<std::vector<int64_t>>> rows_a;
  std::vector<std::vector<int64_t>> rows_b;
  const absl::Status assemble_status = AssemblePositionEquations(
      examples, num_positions, num_characters, &rows_a, &rows_b);
  if (!assemble_status.ok()) {
    return assemble_status;
  }

  RoutingWeights weights;
  weights.weights.assign(num_positions, std::vector<double>(num_characters, 0.0));

  for (int pos = 0; pos < num_positions; ++pos) {
    if (rows_a[pos].empty()) {
      continue;
    }
    auto solved_or =
        SolvePositionWeights(rows_a[pos], rows_b[pos], num_characters, pos);
    if (!solved_or.ok()) {
      return solved_or.status();
    }
    weights.weights[pos] = std::move(solved_or).value();
  }

  return weights;
}

Polynomial RoutingPolynomial::ApplyRoutingWeights(
    const Polynomial& input,
    const RoutingWeights& weights) {
  if (!ValidateRoutingWeights(weights, nullptr)) {
    return input;
  }

  const int num_positions = weights.num_positions();
  const int num_characters = weights.num_characters();
  const auto character_projections = input.ProjectToAllCharacters();
  if (character_projections.size() != static_cast<size_t>(num_characters)) {
    return input;
  }

  std::vector<int64_t> result_coeffs(RingParams::kDegree, 0);
  for (int slot = 0; slot < RingParams::kDegree; ++slot) {
    const int pos = slot % num_positions;
    double weighted_sum = 0.0;
    for (int j = 0; j < num_characters; ++j) {
      weighted_sum +=
          weights.weights[pos][j] *
          static_cast<double>(character_projections[j].coefficients()[slot]);
    }
    result_coeffs[slot] = static_cast<int64_t>(std::llround(weighted_sum));
  }

  return Polynomial(result_coeffs);
}

int64_t RoutingPolynomial::ExtractMailboxID(const Polynomial& poly) {
  const auto& coeffs = poly.coefficients();
  const size_t id_slots =
      std::min(static_cast<size_t>(kMailboxIDSlots), coeffs.size());

  uint64_t id_bits = 0;
  for (size_t i = 0; i < id_slots; ++i) {
    const uint64_t nibble = static_cast<uint64_t>(coeffs[i]) & 0xFULL;
    id_bits |= (nibble << (4 * i));
  }
  return static_cast<int64_t>(id_bits);
}

Polynomial RoutingPolynomial::EmbedMailboxID(
    int64_t mailbox_id,
    const Polynomial& message) {
  const uint64_t id_bits = static_cast<uint64_t>(mailbox_id);
  std::vector<int64_t> embedded_coeffs(RingParams::kDegree, 0);

  const size_t id_slots =
      std::min(static_cast<size_t>(kMailboxIDSlots), embedded_coeffs.size());
  for (size_t i = 0; i < id_slots; ++i) {
    embedded_coeffs[i] = static_cast<int64_t>((id_bits >> (4 * i)) & 0xFULL);
  }

  const auto& message_coeffs = message.coefficients();
  const size_t max_msg_slots = embedded_coeffs.size() - id_slots;
  const size_t copy_count = std::min(max_msg_slots, message_coeffs.size());
  for (size_t i = 0; i < copy_count; ++i) {
    embedded_coeffs[id_slots + i] = message_coeffs[i];
  }

  return Polynomial(embedded_coeffs);
}

absl::StatusOr<EncryptedPolynomial> RoutingPolynomial::HomomorphicEncodeRoute(
    const EncryptedPolynomial& enc_source,
    const EncryptedPolynomial& enc_destination,
    const EncryptedPolynomial& enc_message,
    const FHEContext& fhe_ctx) {
  (void)enc_source;
  return enc_message.Add(enc_destination, fhe_ctx);
}

absl::StatusOr<EncryptedPolynomial> RoutingPolynomial::HomomorphicExtractMessage(
    const EncryptedPolynomial& enc_routed,
    const EncryptedPolynomial& enc_my_poly_id,
    const FHEContext& fhe_ctx) {
  return enc_routed.Subtract(enc_my_poly_id, fhe_ctx);
}

absl::StatusOr<EncryptedPolynomial>
RoutingPolynomial::HomomorphicApplyRoutingWeights(
    const EncryptedPolynomial& input,
    const RoutingWeights& weights,
    const FHEContext& fhe_ctx) {
  std::string err_msg;
  if (!ValidateRoutingWeights(weights, &err_msg)) {
    return absl::InvalidArgumentError(err_msg);
  }

  const bool is_uniform = AreWeightsPositionUniform(weights);
  if (!is_uniform && fhe_ctx.multiplicative_depth() < 1) {
    return absl::InvalidArgumentError(
        "Position-dependent routing weights require FHEContext with "
        "multiplicative_depth >= 1");
  }

  const int num_characters = weights.num_characters();
  const int64_t modulus = RingParams::kModulus;
  const int64_t omega = FindRootOfUnity(num_characters, modulus);
  const int64_t n_inv = ModInverseP(num_characters, modulus);

  if (is_uniform) {
    return ApplyUniformWeightsFHE(
        input, weights.weights[0], omega, n_inv, fhe_ctx);
  }
  return ApplyPositionDependentWeightsFHE(
      input, weights, omega, n_inv, fhe_ctx);
}

}  // namespace f2chat
