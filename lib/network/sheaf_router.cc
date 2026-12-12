// lib/network/sheaf_router.cc
#include "lib/network/sheaf_router.h"

#include <Eigen/Dense>
#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>

#include "absl/strings/str_cat.h"
#include "lib/crypto/modular_math.h"

namespace f2chat {

namespace {

// Maps modular coefficient in Z_p to centered residue in [-(p-1)/2, (p-1)/2].
double CenteredMod(int64_t value) {
  return static_cast<double>(CenterModP(value, RingParams::kModulus));
}

struct SystemLayout {
  std::vector<int> patch_positions;
  std::vector<int> patch_offsets;
  int total_vars = 0;
};

SystemLayout ComputeLayout(const std::vector<std::shared_ptr<Patch>>& patches) {
  SystemLayout layout;
  layout.patch_positions.reserve(patches.size());
  layout.patch_offsets.reserve(patches.size());
  constexpr int kNumChars = RingParams::kNumCharacters;

  for (const auto& patch : patches) {
    int p_m = std::max(1, patch->weights().num_positions());
    layout.patch_positions.push_back(p_m);
    layout.patch_offsets.push_back(layout.total_vars);
    layout.total_vars += p_m * kNumChars;
  }
  return layout;
}

std::vector<std::vector<int64_t>> DecodeAll(
    const std::vector<Polynomial>& polys) {
  std::vector<std::vector<int64_t>> decoded;
  decoded.reserve(polys.size());
  for (const auto& poly : polys) {
    decoded.push_back(poly.Decode());
  }
  return decoded;
}

double ComputeModularSquaredResidual(
    const std::vector<std::vector<double>>& A,
    const std::vector<double>& b,
    const std::vector<double>& w) {
  constexpr int64_t p = RingParams::kModulus;
  double residual = 0.0;
  for (size_t i = 0; i < A.size(); ++i) {
    double pred = 0.0;
    for (size_t j = 0; j < w.size() && j < A[i].size(); ++j) {
      pred += A[i][j] * w[j];
    }
    if (!std::isfinite(pred)) {
      return std::numeric_limits<double>::infinity();
    }
    const double target = (i < b.size()) ? b[i] : 0.0;
    if (!std::isfinite(target)) {
      return std::numeric_limits<double>::infinity();
    }
    double err = 0.0;
    if (std::abs(pred) <= 1e15 && std::abs(target) <= 1e15) {
      const int64_t pred_int = std::llround(pred);
      const int64_t target_int = std::llround(target);
      const int64_t mod_err = CenterModP(pred_int - target_int, p);
      const double frac =
          (pred - static_cast<double>(pred_int)) -
          (target - static_cast<double>(target_int));
      err = static_cast<double>(mod_err) + frac;
    } else {
      const double diff = pred - target;
      const double k = std::round(diff / static_cast<double>(p));
      err = diff - k * static_cast<double>(p);
    }
    residual += err * err;
  }
  return residual;
}

double ModularSquaredPolyError(const Polynomial& a, const Polynomial& b) {
  const auto& ac = a.coefficients();
  const auto& bc = b.coefficients();
  const size_t n = std::max(ac.size(), bc.size());
  double sq_err = 0.0;
  for (size_t i = 0; i < n; ++i) {
    const int64_t va = (i < ac.size()) ? ac[i] : 0;
    const int64_t vb = (i < bc.size()) ? bc[i] : 0;
    const int64_t d = CenterModP(va - vb, RingParams::kModulus);
    sq_err += static_cast<double>(d) * static_cast<double>(d);
  }
  return sq_err;
}

void AppendExampleRowsForPatch(
    const RoutingExample& example,
    size_t patch_idx,
    const SystemLayout& layout,
    std::vector<std::vector<double>>& A,
    std::vector<double>& b) {
  constexpr int kNumChars = RingParams::kNumCharacters;
  Polynomial encoded = RoutingPolynomial::EncodeRoute(
      example.source_poly, example.destination_poly, example.message_poly);
  auto projs = encoded.ProjectToAllCharacters();
  auto proj_coeffs = DecodeAll(projs);
  auto expected_coeffs = example.expected_output.Decode();

  const int p_m = layout.patch_positions[patch_idx];
  for (int s = 0; s < RingParams::kDegree; ++s) {
    const int pos = s % p_m;
    std::vector<double> row(layout.total_vars, 0.0);
    for (int j = 0; j < kNumChars && j < static_cast<int>(proj_coeffs.size());
         ++j) {
      if (s < static_cast<int>(proj_coeffs[j].size())) {
        row[layout.patch_offsets[patch_idx] + pos * kNumChars + j] =
            CenteredMod(proj_coeffs[j][s]);
      }
    }
    A.push_back(std::move(row));
    const double target = (s < static_cast<int>(expected_coeffs.size()))
                              ? CenteredMod(expected_coeffs[s])
                              : 0.0;
    b.push_back(target);
  }
}

void BuildIntegerSystem(const std::vector<std::vector<double>>& A_sheaf,
                        const std::vector<double>& b_sheaf,
                        int total_vars,
                        std::vector<std::vector<int64_t>>* a_int,
                        std::vector<int64_t>* b_int) {
  a_int->assign(A_sheaf.size(), std::vector<int64_t>(total_vars, 0));
  b_int->assign(A_sheaf.size(), 0);
  for (size_t i = 0; i < A_sheaf.size(); ++i) {
    for (int j = 0; j < total_vars && j < static_cast<int>(A_sheaf[i].size());
         ++j) {
      (*a_int)[i][j] = std::llround(A_sheaf[i][j]);
    }
    (*b_int)[i] = (i < b_sheaf.size()) ? std::llround(b_sheaf[i]) : 0;
  }
}

double ComputeSequentialObstruction(
    const RoutingProblem& problem,
    const std::vector<RoutingWeights>& patch_weights,
    double tolerance,
    bool* gluing_ok,
    const std::vector<RoutingExample>* chain_examples = nullptr) {
  if (gluing_ok != nullptr) {
    *gluing_ok = true;
  }
  std::unordered_map<std::string, size_t> patch_index_by_id;
  patch_index_by_id.reserve(problem.patches.size());
  for (size_t m = 0; m < problem.patches.size(); ++m) {
    patch_index_by_id[problem.patches[m]->patch_id()] = m;
  }

  double seq_obstruction = 0.0;
  for (const auto& gluing : problem.gluings) {
    std::vector<std::string> chain = gluing.patch_chain;
    if (chain.empty()) {
      if (!gluing.patch_1_id.empty()) {
        chain.push_back(gluing.patch_1_id);
      }
      if (!gluing.patch_2_id.empty()) {
        chain.push_back(gluing.patch_2_id);
      }
    }
    if (chain.empty()) {
      continue;
    }

    Polynomial composed = gluing.boundary_poly;
    for (const auto& pid : chain) {
      auto it = patch_index_by_id.find(pid);
      if (it == patch_index_by_id.end()) {
        if (gluing_ok != nullptr) {
          *gluing_ok = false;
        }
        return std::numeric_limits<double>::infinity();
      }
      composed = RoutingPolynomial::ApplyRoutingWeights(
          composed, patch_weights[it->second]);
    }

    if (!gluing.Verify(composed, tolerance)) {
      if (gluing_ok != nullptr) {
        *gluing_ok = false;
      }
      seq_obstruction +=
          ModularSquaredPolyError(composed, gluing.boundary_poly);
    }
  }

  const std::vector<RoutingExample>& seq_examples =
      (chain_examples != nullptr) ? *chain_examples : problem.examples;
  if (problem.patches.size() > 1 || chain_examples != nullptr) {
    for (const auto& example : seq_examples) {
      Polynomial routed = RoutingPolynomial::EncodeRoute(
          example.source_poly, example.destination_poly, example.message_poly);
      for (size_t m = 0; m < problem.patches.size(); ++m) {
        routed =
            RoutingPolynomial::ApplyRoutingWeights(routed, patch_weights[m]);
      }
      seq_obstruction +=
          ModularSquaredPolyError(routed, example.expected_output);
    }
  }

  return seq_obstruction;
}

bool IsPatchUniform(const RoutingWeights& weights) {
  const int num_positions = weights.num_positions();
  const int num_characters = weights.num_characters();
  for (int p = 1; p < num_positions; ++p) {
    if (weights.weights[p].size() != weights.weights[0].size()) {
      return false;
    }
    for (int j = 0; j < num_characters; ++j) {
      if (std::abs(weights.weights[p][j] - weights.weights[0][j]) > 1e-9) {
        return false;
      }
    }
  }
  return true;
}

}  // namespace

absl::StatusOr<SheafRouter> SheafRouter::Create(
    const RoutingProblem& problem) {
  if (problem.patches.empty()) {
    return absl::InvalidArgumentError("No patches provided");
  }
  std::unordered_set<std::string> seen_ids;
  seen_ids.reserve(problem.patches.size());
  for (const auto& patch : problem.patches) {
    if (!patch) {
      return absl::InvalidArgumentError("Null patch pointer in RoutingProblem");
    }
    if (patch->patch_id().empty()) {
      return absl::InvalidArgumentError("Empty patch_id in RoutingProblem");
    }
    if (!seen_ids.insert(patch->patch_id()).second) {
      return absl::InvalidArgumentError(absl::StrCat(
          "Duplicate patch_id in RoutingProblem: ", patch->patch_id()));
    }
  }
  for (const auto& [patch_id, _] : problem.patch_examples) {
    if (seen_ids.find(patch_id) == seen_ids.end()) {
      return absl::InvalidArgumentError(absl::StrCat(
          "Unknown patch_id in patch_examples: ", patch_id));
    }
  }

  return SheafRouter(problem);
}

SheafRouter::SheafRouter(const RoutingProblem& problem)
    : problem_(problem) {}

absl::StatusOr<RoutingResult> SheafRouter::LearnRouting() {
  // Algorithm 2.1 from paper: Unified Sheaf Learner
  //
  // Step 1-2: Assemble local system (patch routing)
  std::vector<std::vector<double>> A_local;
  std::vector<double> b_local;
  AssembleLocalSystem(A_local, b_local);

  // Step 3-4: Assemble gluing system (boundary constraints)
  std::vector<std::vector<double>> A_gluing;
  std::vector<double> b_gluing;
  absl::Status gluing_status = AssembleGluingSystem(A_gluing, b_gluing);
  if (!gluing_status.ok()) {
    return gluing_status;
  }

  // Step 5: Form global system
  std::vector<std::vector<double>> A_sheaf = std::move(A_local);
  std::vector<double> b_sheaf = std::move(b_local);

  for (size_t i = 0; i < A_gluing.size(); ++i) {
    A_sheaf.push_back(std::move(A_gluing[i]));
    b_sheaf.push_back(i < b_gluing.size() ? b_gluing[i] : 0.0);
  }

  const SystemLayout layout = ComputeLayout(problem_.patches);
  std::vector<double> w;
  double residual = 0.0;
  LinearModPRank mod_rank;

  if (A_sheaf.empty()) {
    // No examples and no gluings: assign character-sum identity weights (1.0).
    w.assign(static_cast<size_t>(layout.total_vars), 1.0);
    residual = 0.0;
    mod_rank.rank_a = 0;
    mod_rank.inconsistent_equations = 0;
  } else {
    // Analyze exact F_p sheaf coboundary rank & obstruction dimension.
    std::vector<std::vector<int64_t>> a_int;
    std::vector<int64_t> b_int;
    BuildIntegerSystem(A_sheaf, b_sheaf, layout.total_vars, &a_int, &b_int);
    mod_rank = AnalyzeLinearSystemModP(
        a_int, b_int, layout.total_vars, RingParams::kModulus);

    // Step 6: Solve least-squares via SVD: w* = argmin ||A_sheaf * w - b_sheaf||_2
    auto w_or = SolveLeastSquares(A_sheaf, b_sheaf);
    if (!w_or.ok()) {
      return w_or.status();
    }
    w = std::move(w_or).value();

    // Compute modular centered squared residual and fall back to exact Z_p
    // elimination when wrap-around modulo kModulus causes high real-valued RMS.
    residual = ComputeModularSquaredResidual(A_sheaf, b_sheaf, w);
    const double rms = std::sqrt(residual / static_cast<double>(A_sheaf.size()));
    if (rms > 1e-3) {
      int rank = 0;
      auto w_mod_opt = SolveLinearSystemModP(
          a_int, b_int, layout.total_vars, RingParams::kModulus, &rank);
      if (w_mod_opt.has_value()) {
        const double mod_residual =
            ComputeModularSquaredResidual(A_sheaf, b_sheaf, *w_mod_opt);
        if (mod_residual < residual) {
          w = std::move(*w_mod_opt);
          residual = mod_residual;
        }
      }
    }
  }

  // Package result and update each patch's learned weights
  RoutingResult result;
  result.obstruction = residual;
  result.h0_dimension = std::max(0, layout.total_vars - mod_rank.rank_a);
  result.h1_obstruction_rank = mod_rank.inconsistent_equations;
  result.patch_weights.reserve(problem_.patches.size());

  constexpr int kNumChars = RingParams::kNumCharacters;
  for (size_t m = 0; m < problem_.patches.size(); ++m) {
    int p_m = layout.patch_positions[m];
    int offset = layout.patch_offsets[m];

    RoutingWeights weights;
    weights.weights.resize(p_m, std::vector<double>(kNumChars, 0.0));
    for (int p = 0; p < p_m; ++p) {
      for (int j = 0; j < kNumChars; ++j) {
        size_t idx = static_cast<size_t>(offset + p * kNumChars + j);
        if (idx < w.size()) {
          weights.weights[p][j] = w[idx];
        }
      }
    }

    problem_.patches[m]->UpdateWeights(weights);
    result.patch_weights.push_back(std::move(weights));
  }

  // Verify sequential gluing constraints and multi-patch composition error.
  bool gluing_ok = true;
  const double seq_obstruction = ComputeSequentialObstruction(
      problem_, result.patch_weights, 1e-6, &gluing_ok);
  const bool sequential_gluing_ok = VerifyGluingConstraints().ok();
  if (!gluing_ok || !sequential_gluing_ok || seq_obstruction >= 1e-6) {
    result.obstruction = std::max(result.obstruction, seq_obstruction);
    result.success = false;
  } else {
    result.success = (result.obstruction < 1e-6);
  }

  last_result_ = result;
  return result;
}

absl::StatusOr<RoutingResult> SheafRouter::LearnChainRouting(
    const std::vector<RoutingExample>& chain_examples) {
  if (chain_examples.empty()) {
    return absl::InvalidArgumentError("chain_examples cannot be empty");
  }
  constexpr int kNumChars = RingParams::kNumCharacters;
  const size_t num_patches = problem_.patches.size();
  for (const auto& patch : problem_.patches) {
    if (std::max(1, patch->weights().num_positions()) != 1) {
      return absl::InvalidArgumentError(
          "LearnChainRouting requires uniform (num_positions == 1) patches");
    }
  }

  // Fit global character-diagonal multipliers T[0..kNumChars-1] over F_p.
  std::vector<std::vector<double>> a_global;
  std::vector<double> b_global;
  for (const auto& example : chain_examples) {
    Polynomial encoded = RoutingPolynomial::EncodeRoute(
        example.source_poly, example.destination_poly, example.message_poly);
    auto projs = encoded.ProjectToAllCharacters();
    auto proj_coeffs = DecodeAll(projs);
    auto expected_coeffs = example.expected_output.Decode();
    for (int s = 0; s < RingParams::kDegree; ++s) {
      std::vector<double> row(kNumChars, 0.0);
      for (int j = 0; j < kNumChars && j < static_cast<int>(proj_coeffs.size());
           ++j) {
        if (s < static_cast<int>(proj_coeffs[j].size())) {
          row[j] = CenteredMod(proj_coeffs[j][s]);
        }
      }
      a_global.push_back(std::move(row));
      b_global.push_back(s < static_cast<int>(expected_coeffs.size())
                             ? CenteredMod(expected_coeffs[s])
                             : 0.0);
    }
  }

  std::vector<std::vector<int64_t>> a_int;
  std::vector<int64_t> b_int;
  BuildIntegerSystem(a_global, b_global, kNumChars, &a_int, &b_int);
  const LinearModPRank global_rank = AnalyzeLinearSystemModP(
      a_int, b_int, kNumChars, RingParams::kModulus);

  auto t_or = SolveLeastSquares(a_global, b_global);
  if (!t_or.ok()) {
    return t_or.status();
  }
  std::vector<double> t_weights = std::move(t_or).value();
  double global_res = ComputeModularSquaredResidual(a_global, b_global, t_weights);
  if (std::sqrt(global_res / static_cast<double>(a_global.size())) > 1e-3) {
    auto t_mod = SolveLinearSystemModP(
        a_int, b_int, kNumChars, RingParams::kModulus, nullptr);
    if (t_mod.has_value()) {
      const double mod_res =
          ComputeModularSquaredResidual(a_global, b_global, *t_mod);
      if (mod_res < global_res) {
        t_weights = std::move(*t_mod);
        global_res = mod_res;
      }
    }
  }

  // Identify boundary-pinned (patch, character) pairs from gluing constraints.
  std::unordered_map<std::string, size_t> patch_index_by_id;
  for (size_t m = 0; m < num_patches; ++m) {
    patch_index_by_id[problem_.patches[m]->patch_id()] = m;
  }
  std::vector<std::vector<bool>> pinned(
      num_patches, std::vector<bool>(kNumChars, false));
  for (const auto& gluing : problem_.gluings) {
    std::vector<std::string> chain = gluing.patch_chain;
    if (chain.empty()) {
      if (!gluing.patch_1_id.empty()) chain.push_back(gluing.patch_1_id);
      if (!gluing.patch_2_id.empty()) chain.push_back(gluing.patch_2_id);
    }
    auto boundary_projs = gluing.boundary_poly.ProjectToAllCharacters();
    for (const auto& pid : chain) {
      auto it = patch_index_by_id.find(pid);
      if (it == patch_index_by_id.end()) {
        return absl::InvalidArgumentError(
            absl::StrCat("Unknown patch in gluing constraint: ", pid));
      }
      for (int j = 0; j < kNumChars; ++j) {
        for (int64_t coeff : boundary_projs[j].coefficients()) {
          if (ModP(coeff, RingParams::kModulus) != 0) {
            pinned[it->second][j] = true;
            break;
          }
        }
      }
    }
  }

  // Factor T_j ≡ ∏_m w[m][j] (mod p) across patches, assigning 1 to pinned
  // boundary characters and concentrating T_j on the first free patch (or
  // splitting across multiple free patches cleanly).
  RoutingResult result;
  result.patch_weights.resize(num_patches);
  for (size_t m = 0; m < num_patches; ++m) {
    result.patch_weights[m].weights.assign(1, std::vector<double>(kNumChars, 1.0));
  }

  int pinning_conflicts = 0;
  for (int j = 0; j < kNumChars; ++j) {
    const int64_t target_j =
        CenterModP(std::llround(t_weights[j]), RingParams::kModulus);
    int free_patch = -1;
    for (size_t m = 0; m < num_patches; ++m) {
      if (!pinned[m][j]) {
        free_patch = static_cast<int>(m);
        break;
      }
    }
    if (free_patch >= 0) {
      result.patch_weights[free_patch].weights[0][j] =
          static_cast<double>(target_j);
    } else if (ModP(target_j, RingParams::kModulus) != 1) {
      ++pinning_conflicts;
    }
  }

  for (size_t m = 0; m < num_patches; ++m) {
    problem_.patches[m]->UpdateWeights(result.patch_weights[m]);
  }

  bool gluing_ok = true;
  const double seq_obstruction = ComputeSequentialObstruction(
      problem_, result.patch_weights, 1e-6, &gluing_ok, &chain_examples);
  const bool sequential_gluing_ok = VerifyGluingConstraints().ok();

  result.obstruction = std::max(global_res, seq_obstruction);
  result.h0_dimension = std::max(0, kNumChars - global_rank.rank_a);
  result.h1_obstruction_rank =
      global_rank.inconsistent_equations + pinning_conflicts;
  result.success = gluing_ok && sequential_gluing_ok &&
                   result.h1_obstruction_rank == 0 &&
                   result.obstruction < 1e-6;

  last_result_ = result;
  return result;
}

absl::Status SheafRouter::VerifyGluingConstraints() const {
  std::unordered_map<std::string, const Patch*> patch_by_id;
  patch_by_id.reserve(problem_.patches.size());
  for (const auto& patch : problem_.patches) {
    patch_by_id[patch->patch_id()] = patch.get();
  }

  for (const auto& gluing : problem_.gluings) {
    std::vector<std::string> chain = gluing.patch_chain;
    if (chain.empty()) {
      if (!gluing.patch_1_id.empty()) {
        chain.push_back(gluing.patch_1_id);
      }
      if (!gluing.patch_2_id.empty()) {
        chain.push_back(gluing.patch_2_id);
      }
    }

    if (chain.empty()) {
      continue;
    }

    Polynomial composed = gluing.boundary_poly;
    for (const auto& pid : chain) {
      auto it = patch_by_id.find(pid);
      if (it == patch_by_id.end()) {
        return absl::InvalidArgumentError(
            absl::StrCat("Unknown patch in gluing constraint: ", pid));
      }
      composed = it->second->ApplyLocalRouting(composed);
    }

    if (!gluing.Verify(composed, 1e-6)) {
      return absl::InternalError(absl::StrCat(
          "Gluing constraint violated: ",
          gluing.patch_1_id, " → ", gluing.patch_2_id));
    }
  }

  return absl::OkStatus();
}

absl::StatusOr<Polynomial> SheafRouter::Route(
    const Polynomial& message_poly,
    const Polynomial& source_id,
    const Polynomial& dest_id) const {
  if (last_result_.patch_weights.empty() || !last_result_.success) {
    return absl::FailedPreconditionError(
        "Valid routing weights have not been learned. Call LearnRouting() successfully first.");
  }

  absl::Status gluing_status = VerifyGluingConstraints();
  if (!gluing_status.ok()) {
    return gluing_status;
  }

  // Encode routing information
  Polynomial routed = RoutingPolynomial::EncodeRoute(
      source_id, dest_id, message_poly);

  // Apply local routing at each patch sequentially
  for (const auto& patch : problem_.patches) {
    routed = patch->ApplyLocalRouting(routed);
  }

  return routed;
}

absl::StatusOr<EncryptedPolynomial> SheafRouter::RouteFHE(
    const EncryptedPolynomial& enc_message,
    const EncryptedPolynomial& enc_source_id,
    const EncryptedPolynomial& enc_dest_id,
    const FHEContext& fhe_ctx) const {
  if (last_result_.patch_weights.empty() || !last_result_.success) {
    return absl::FailedPreconditionError(
        "Valid routing weights have not been learned. Call LearnRouting() successfully first.");
  }

  // Each non-uniform (position-dependent) patch consumes 1 multiplicative level;
  // uniform patches execute strictly at Depth-0.
  int required_depth = 0;
  for (const auto& patch : problem_.patches) {
    if (!IsPatchUniform(patch->weights())) {
      ++required_depth;
    }
  }
  if (fhe_ctx.multiplicative_depth() < required_depth) {
    return absl::InvalidArgumentError(absl::StrCat(
        "RouteFHE requires FHEContext with multiplicative_depth >= ",
        required_depth, ", got ", fhe_ctx.multiplicative_depth()));
  }

  // Verify public boundary gluing consistency (zero user decryption).
  absl::Status gluing_status = VerifyGluingConstraints();
  if (!gluing_status.ok()) {
    return gluing_status;
  }

  // Homomorphically encode route on encrypted polynomials.
  auto encoded_or = RoutingPolynomial::HomomorphicEncodeRoute(
      enc_source_id, enc_dest_id, enc_message, fhe_ctx);
  if (!encoded_or.ok()) {
    return encoded_or.status();
  }

  EncryptedPolynomial routed = std::move(encoded_or).value();

  // Apply homomorphic local routing sequentially across all patches.
  for (const auto& patch : problem_.patches) {
    auto next_or = patch->ApplyLocalRoutingFHE(routed, fhe_ctx);
    if (!next_or.ok()) {
      return next_or.status();
    }
    routed = std::move(next_or).value();
  }

  return routed;
}

double SheafRouter::VerifyConsistency(
    const RoutingResult& result,
    double tolerance) const {
  if (!(tolerance >= 0.0)) {
    return std::numeric_limits<double>::infinity();
  }
  if (result.patch_weights.size() != problem_.patches.size()) {
    return std::numeric_limits<double>::infinity();
  }

  const SystemLayout layout = ComputeLayout(problem_.patches);
  std::vector<double> w(layout.total_vars, 0.0);
  constexpr int kNumChars = RingParams::kNumCharacters;

  for (size_t m = 0; m < problem_.patches.size(); ++m) {
    const auto& pw = result.patch_weights[m];
    int p_m = layout.patch_positions[m];
    if (pw.num_positions() != p_m || pw.num_characters() != kNumChars) {
      return std::numeric_limits<double>::infinity();
    }
    for (int p = 0; p < p_m; ++p) {
      if (pw.weights[p].size() != static_cast<size_t>(kNumChars)) {
        return std::numeric_limits<double>::infinity();
      }
      for (int j = 0; j < kNumChars; ++j) {
        const double val = pw.weights[p][j];
        if (!std::isfinite(val)) {
          return std::numeric_limits<double>::infinity();
        }
        w[layout.patch_offsets[m] + p * kNumChars + j] = val;
      }
    }
  }

  std::vector<std::vector<double>> A_sheaf;
  std::vector<double> b_sheaf;
  AssembleLocalSystem(A_sheaf, b_sheaf);

  std::vector<std::vector<double>> A_gluing;
  std::vector<double> b_gluing;
  if (!AssembleGluingSystem(A_gluing, b_gluing).ok()) {
    return std::numeric_limits<double>::infinity();
  }

  for (size_t i = 0; i < A_gluing.size(); ++i) {
    A_sheaf.push_back(std::move(A_gluing[i]));
    b_sheaf.push_back(i < b_gluing.size() ? b_gluing[i] : 0.0);
  }

  const double linear_residual =
      A_sheaf.empty() ? 0.0 : ComputeModularSquaredResidual(A_sheaf, b_sheaf, w);

  const double seq_obstruction = ComputeSequentialObstruction(
      problem_, result.patch_weights, tolerance, nullptr);

  return std::max(linear_residual, seq_obstruction);
}

void SheafRouter::AssembleLocalSystem(
    std::vector<std::vector<double>>& A,
    std::vector<double>& b) const {
  A.clear();
  b.clear();

  const SystemLayout layout = ComputeLayout(problem_.patches);

  for (const auto& example : problem_.examples) {
    for (size_t m = 0; m < problem_.patches.size(); ++m) {
      AppendExampleRowsForPatch(example, m, layout, A, b);
    }
  }

  if (!problem_.patch_examples.empty()) {
    std::unordered_map<std::string, size_t> patch_index_by_id;
    patch_index_by_id.reserve(problem_.patches.size());
    for (size_t m = 0; m < problem_.patches.size(); ++m) {
      patch_index_by_id[problem_.patches[m]->patch_id()] = m;
    }
    for (const auto& [patch_id, examples] : problem_.patch_examples) {
      auto it = patch_index_by_id.find(patch_id);
      if (it == patch_index_by_id.end()) {
        continue;
      }
      for (const auto& example : examples) {
        AppendExampleRowsForPatch(example, it->second, layout, A, b);
      }
    }
  }
}

absl::Status SheafRouter::AssembleGluingSystem(
    std::vector<std::vector<double>>& A,
    std::vector<double>& b) const {
  A.clear();
  b.clear();

  std::unordered_map<std::string, size_t> patch_index_by_id;
  patch_index_by_id.reserve(problem_.patches.size());
  for (size_t m = 0; m < problem_.patches.size(); ++m) {
    patch_index_by_id[problem_.patches[m]->patch_id()] = m;
  }

  const SystemLayout layout = ComputeLayout(problem_.patches);
  constexpr int kNumChars = RingParams::kNumCharacters;

  for (const auto& gluing : problem_.gluings) {
    std::vector<std::string> chain_ids = gluing.patch_chain;
    if (chain_ids.empty()) {
      if (!gluing.patch_1_id.empty()) {
        chain_ids.push_back(gluing.patch_1_id);
      }
      if (!gluing.patch_2_id.empty()) {
        chain_ids.push_back(gluing.patch_2_id);
      }
    }

    if (chain_ids.empty()) {
      continue;
    }

    std::vector<size_t> chain_indices;
    chain_indices.reserve(chain_ids.size());
    for (const auto& pid : chain_ids) {
      auto it = patch_index_by_id.find(pid);
      if (it == patch_index_by_id.end()) {
        return absl::InvalidArgumentError(
            absl::StrCat("Unknown patch in gluing constraint: ", pid));
      }
      chain_indices.push_back(it->second);
    }

    auto projs = gluing.boundary_poly.ProjectToAllCharacters();
    auto proj_coeffs = DecodeAll(projs);
    auto boundary_coeffs = gluing.boundary_poly.Decode();

    // Agreement equations: φ_a(boundary) - φ_b(boundary) = 0
    if (chain_indices.size() >= 2) {
      size_t num_pairs = (gluing.type == GluingConstraint::Type::kPeriodicity &&
                          chain_indices.size() > 2)
                             ? chain_indices.size()
                             : chain_indices.size() - 1;

      for (size_t k = 0; k < num_pairs; ++k) {
        size_t m_a = chain_indices[k];
        size_t m_b = chain_indices[(k + 1) % chain_indices.size()];
        if (m_a == m_b) {
          continue;
        }

        int p_a = layout.patch_positions[m_a];
        int p_b = layout.patch_positions[m_b];
        for (int s = 0; s < RingParams::kDegree; ++s) {
          int pos_a = s % p_a;
          int pos_b = s % p_b;
          std::vector<double> row(layout.total_vars, 0.0);
          for (int j = 0; j < kNumChars && j < static_cast<int>(proj_coeffs.size()); ++j) {
            if (s < static_cast<int>(proj_coeffs[j].size())) {
              double val = CenteredMod(proj_coeffs[j][s]);
              row[layout.patch_offsets[m_a] + pos_a * kNumChars + j] += val;
              row[layout.patch_offsets[m_b] + pos_b * kNumChars + j] -= val;
            }
          }
          A.push_back(std::move(row));
          b.push_back(0.0);
        }
      }
    }

    // Boundary preservation on leading patch: φ_{m0}(boundary) = boundary
    size_t m_0 = chain_indices.front();
    int p_0 = layout.patch_positions[m_0];
    for (int s = 0; s < RingParams::kDegree; ++s) {
      int pos_0 = s % p_0;
      std::vector<double> row(layout.total_vars, 0.0);
      for (int j = 0; j < kNumChars && j < static_cast<int>(proj_coeffs.size()); ++j) {
        if (s < static_cast<int>(proj_coeffs[j].size())) {
          row[layout.patch_offsets[m_0] + pos_0 * kNumChars + j] =
              CenteredMod(proj_coeffs[j][s]);
        }
      }
      A.push_back(std::move(row));
      double target = (s < static_cast<int>(boundary_coeffs.size()))
                          ? CenteredMod(boundary_coeffs[s])
                          : 0.0;
      b.push_back(target);
    }
  }

  return absl::OkStatus();
}

absl::StatusOr<std::vector<double>> SheafRouter::SolveLeastSquares(
    const std::vector<std::vector<double>>& A,
    const std::vector<double>& b) const {
  if (A.empty() || b.empty()) {
    return absl::InvalidArgumentError("Empty linear system");
  }
  if (A.size() != b.size()) {
    return absl::InvalidArgumentError(absl::StrCat(
        "Mismatched row count between A (", A.size(),
        ") and b (", b.size(), ")"));
  }
  if (A[0].empty()) {
    return absl::InvalidArgumentError("Linear system has zero variables");
  }

  const size_t rows = A.size();
  const size_t cols = A[0].size();
  for (size_t i = 1; i < rows; ++i) {
    if (A[i].size() != cols) {
      return absl::InvalidArgumentError(absl::StrCat(
          "Ragged design matrix at row ", i,
          ": expected ", cols, " columns, got ", A[i].size()));
    }
  }

  Eigen::MatrixXd mat_A(static_cast<Eigen::Index>(rows),
                        static_cast<Eigen::Index>(cols));
  Eigen::VectorXd vec_b(static_cast<Eigen::Index>(rows));

  for (size_t i = 0; i < rows; ++i) {
    vec_b(static_cast<Eigen::Index>(i)) = b[i];
    for (size_t j = 0; j < cols; ++j) {
      mat_A(static_cast<Eigen::Index>(i), static_cast<Eigen::Index>(j)) = A[i][j];
    }
  }

  Eigen::BDCSVD<Eigen::MatrixXd> svd(
      mat_A, Eigen::ComputeThinU | Eigen::ComputeThinV);
  if (svd.info() != Eigen::Success) {
    return absl::InternalError(
        "Eigen::BDCSVD failed during sheaf least-squares solve");
  }
  Eigen::VectorXd sol = svd.solve(vec_b);

  std::vector<double> w(cols, 0.0);
  for (size_t j = 0; j < cols; ++j) {
    w[j] = sol(static_cast<Eigen::Index>(j));
  }

  return w;
}

}  // namespace f2chat
