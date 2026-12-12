// lib/server/relay_server.cc

#include "lib/server/relay_server.h"

#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "absl/status/status.h"
#include "absl/strings/str_cat.h"
#include "lib/crypto/aead_envelope.h"
#include "lib/crypto/encrypted_polynomial.h"
#include "lib/crypto/polynomial.h"
#include "lib/crypto/polynomial_params.h"
#include "lib/network/gluing.h"
#include "lib/network/patch.h"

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

Polynomial MakeCharacterBasisPoly(int char_index) {
  constexpr int64_t p = RingParams::kModulus;
  constexpr int k = RingParams::kNumCharacters;
  const int64_t omega = ModPow(3, (p - 1) / k, p);
  const int64_t omega_inv = ModPow(omega, p - 2, p);

  std::vector<int64_t> coeffs(RingParams::kDegree, 0);
  for (int s = 0; s < RingParams::kDegree; ++s) {
    coeffs[s] = ModPow(omega_inv, static_cast<int64_t>(char_index) * (s % k), p);
  }
  return Polynomial(coeffs);
}

std::vector<RoutingExample> MakeIdentityRoutingExamples() {
  constexpr int k = RingParams::kNumCharacters;
  std::vector<RoutingExample> examples;
  examples.reserve(k);
  for (int t = 0; t < k; ++t) {
    Polynomial src = MakeCharacterBasisPoly(t);
    Polynomial dst = MakeCharacterBasisPoly((t + 1) % k);
    Polynomial msg = MakeCharacterBasisPoly((t + 2) % k);
    Polynomial expected = RoutingPolynomial::EncodeRoute(src, dst, msg);
    examples.push_back({src, dst, msg, expected});
  }
  return examples;
}

}  // namespace

RoutingProblem RelayServer::DefaultMultiPatchProblem() {
  auto patch_a = std::make_shared<Patch>(Patch::Create(
      "relay-a",
      RoutingPolynomial::CreateIdentityWeights(1, RingParams::kNumCharacters)));
  auto patch_b = std::make_shared<Patch>(Patch::Create(
      "relay-b",
      RoutingPolynomial::CreateIdentityWeights(1, RingParams::kNumCharacters)));
  auto patch_c = std::make_shared<Patch>(Patch::Create(
      "relay-c",
      RoutingPolynomial::CreateIdentityWeights(1, RingParams::kNumCharacters)));

  const Polynomial b_ab(std::vector<int64_t>(RingParams::kDegree, 1));
  const Polynomial b_bc = MakeCharacterBasisPoly(1);

  RoutingProblem problem;
  problem.patches = {patch_a, patch_b, patch_c};
  problem.gluings = {
      GluingConstraintBuilder::CreateContinuity("relay-a", "relay-b", b_ab),
      GluingConstraintBuilder::CreateContinuity("relay-b", "relay-c", b_bc),
  };
  problem.examples = MakeIdentityRoutingExamples();
  return problem;
}

RelayServer::RelayServer(int64_t num_buckets,
                         SheafRouter router,
                         RoutingResult learning_result,
                         EpochDeliveryBatcher batcher,
                         EncryptedMailboxStorage storage)
    : num_buckets_(num_buckets),
      router_(std::move(router)),
      learning_result_(std::move(learning_result)),
      batcher_(std::move(batcher)),
      storage_(std::move(storage)) {}

absl::StatusOr<RelayServer> RelayServer::Create(const Config& config) {
  if (config.num_buckets <= 0) {
    return absl::InvalidArgumentError("num_buckets must be positive");
  }

  RoutingProblem problem = config.routing_problem.patches.empty()
                               ? DefaultMultiPatchProblem()
                               : config.routing_problem;
  if (problem.examples.empty() && problem.patch_examples.empty() &&
      config.chain_examples.empty()) {
    problem.examples = MakeIdentityRoutingExamples();
  }

  auto router_or = SheafRouter::Create(problem);
  if (!router_or.ok()) {
    return router_or.status();
  }

  auto learn_or = config.chain_examples.empty()
                      ? router_or->LearnRouting()
                      : router_or->LearnChainRouting(config.chain_examples);
  if (!learn_or.ok()) {
    return learn_or.status();
  }
  if (!learn_or->success) {
    return absl::FailedPreconditionError(absl::StrCat(
        "SheafRouter failed to find global section (obstruction=",
        learn_or->obstruction, ")"));
  }

  auto batcher_or = EpochDeliveryBatcher::Create(config.num_buckets,
                                                 config.min_entries_per_bucket);
  if (!batcher_or.ok()) {
    return batcher_or.status();
  }

  auto storage_or = EncryptedMailboxStorage::Create(config.num_buckets);
  if (!storage_or.ok()) {
    return storage_or.status();
  }

  return RelayServer(config.num_buckets, std::move(*router_or),
                     std::move(*learn_or), std::move(*batcher_or),
                     std::move(*storage_or));
}

absl::Status RelayServer::SubmitBlindFHE(const BlindFHEPacket& packet,
                                         const FHEContext& routing_ctx) {
  if (packet.target_bucket < 0 || packet.target_bucket >= num_buckets_) {
    return absl::InvalidArgumentError("target_bucket out of range");
  }
  if (packet.sealed_ephemeral_sk.empty()) {
    return absl::InvalidArgumentError("sealed_ephemeral_sk cannot be empty");
  }

  auto enc_msg =
      EncryptedPolynomial::Deserialize(packet.serialized_enc_message, routing_ctx);
  if (!enc_msg.ok()) return enc_msg.status();
  auto enc_src =
      EncryptedPolynomial::Deserialize(packet.serialized_enc_source, routing_ctx);
  if (!enc_src.ok()) return enc_src.status();
  auto enc_dst = EncryptedPolynomial::Deserialize(
      packet.serialized_enc_destination, routing_ctx);
  if (!enc_dst.ok()) return enc_dst.status();

  auto routed_or =
      router_.RouteFHE(*enc_msg, *enc_src, *enc_dst, routing_ctx);
  if (!routed_or.ok()) {
    return routed_or.status();
  }

  auto routed_bytes_or = routed_or->Serialize(routing_ctx);
  if (!routed_bytes_or.ok()) {
    return routed_bytes_or.status();
  }

  auto framed_or =
      AeadEnvelope::PackFrame(packet.sealed_ephemeral_sk, *routed_bytes_or);
  if (!framed_or.ok()) {
    return framed_or.status();
  }

  return batcher_.EnqueueSerialized(packet.target_bucket, *framed_or);
}

absl::Status RelayServer::SubmitCompact(const CompactPacket& packet) {
  if (packet.target_bucket < 0 || packet.target_bucket >= num_buckets_) {
    return absl::InvalidArgumentError("target_bucket out of range");
  }
  if (packet.sealed_envelope.empty()) {
    return absl::InvalidArgumentError("sealed_envelope cannot be empty");
  }
  return batcher_.EnqueueSerialized(packet.target_bucket, packet.sealed_envelope);
}

absl::StatusOr<EpochFlushStats> RelayServer::FlushEpochFHE(
    int64_t epoch,
    const PublicKey& cover_public_key,
    const FHEContext& routing_ctx) {
  auto staging_or = EncryptedMailboxStorage::Create(num_buckets_);
  if (!staging_or.ok()) {
    return staging_or.status();
  }
  auto stats_or = batcher_.FlushEpochFHE(epoch, *staging_or, cover_public_key,
                                         routing_ctx);
  if (!stats_or.ok()) {
    return stats_or.status();
  }
  storage_ = std::move(*staging_or);
  current_epoch_ = epoch;
  return *stats_or;
}

absl::StatusOr<EpochFlushStats> RelayServer::FlushEpochCompact(
    int64_t epoch,
    size_t dummy_plaintext_size) {
  auto staging_or = EncryptedMailboxStorage::Create(num_buckets_);
  if (!staging_or.ok()) {
    return staging_or.status();
  }
  auto stats_or =
      batcher_.FlushEpochCompact(epoch, *staging_or, dummy_plaintext_size);
  if (!stats_or.ok()) {
    return stats_or.status();
  }
  storage_ = std::move(*staging_or);
  current_epoch_ = epoch;
  return *stats_or;
}

absl::StatusOr<PIRResponse> RelayServer::HandlePIRQuery(
    const PIRQuery& query,
    const FHEContext& pir_ctx) const {
  return PIRServer::ProcessQuery(query, storage_, pir_ctx);
}

absl::StatusOr<PIRResponse> RelayServer::HandleHypercubePIRQuery(
    const PIRHypercubeQuery& query,
    const FHEContext& pir_ctx) const {
  return PIRServer::ProcessHypercubeQuery(query, storage_, pir_ctx);
}

}  // namespace f2chat
