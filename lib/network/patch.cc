// lib/network/patch.cc
#include "lib/network/patch.h"

namespace f2chat {

Patch Patch::Create(
    const std::string& patch_id,
    const RoutingWeights& weights) {
  return Patch(patch_id, weights);
}

Patch::Patch(const std::string& patch_id, const RoutingWeights& weights)
    : patch_id_(patch_id), weights_(weights) {}

Polynomial Patch::ApplyLocalRouting(const Polynomial& input) const {
  // Apply wreath product attention using routing weights.
  return RoutingPolynomial::ApplyRoutingWeights(input, weights_);
}

std::vector<Polynomial> Patch::ProjectToCharacters(
    const Polynomial& poly) const {
  // Project to all characters (DFT basis).
  return poly.ProjectToAllCharacters();
}

absl::StatusOr<EncryptedPolynomial> Patch::ApplyLocalRoutingFHE(
    const EncryptedPolynomial& input,
    const FHEContext& fhe_ctx) const {
  return RoutingPolynomial::HomomorphicApplyRoutingWeights(
      input, weights_, fhe_ctx);
}

absl::StatusOr<std::vector<EncryptedPolynomial>> Patch::ProjectToCharactersFHE(
    const EncryptedPolynomial& poly,
    const FHEContext& fhe_ctx) const {
  return poly.ProjectToAllCharacters(fhe_ctx);
}

void Patch::UpdateWeights(const RoutingWeights& weights) {
  weights_ = weights;
}

}  // namespace f2chat
