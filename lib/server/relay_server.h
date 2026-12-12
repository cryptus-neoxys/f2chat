// lib/server/relay_server.h
//
// Untrusted relay server managing multi-patch sheaf FHE routing, epoch cover
// mix-batching, encrypted mailbox buckets, and blind PIR evaluation.
//
// Trust boundary: RelayServer holds NO user identities, NO PrivateKeys, and NO
// decryption capabilities.

#ifndef F2CHAT_LIB_SERVER_RELAY_SERVER_H_
#define F2CHAT_LIB_SERVER_RELAY_SERVER_H_

#include <cstddef>
#include <cstdint>
#include <vector>

#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "lib/crypto/fhe_context.h"
#include "lib/crypto/routing_polynomial.h"
#include "lib/network/encrypted_mailbox.h"
#include "lib/network/epoch_batcher.h"
#include "lib/network/pir_server.h"
#include "lib/network/protocol_types.h"
#include "lib/network/sheaf_router.h"

namespace f2chat {

class RelayServer {
 public:
  struct Config {
    int64_t num_buckets = 4;
    size_t min_entries_per_bucket = 2;
    RoutingProblem routing_problem;
    // Optional direct chain examples for LearnChainRouting; when non-empty,
    // LearnChainRouting() is used instead of LearnRouting().
    std::vector<RoutingExample> chain_examples;
  };

  // Builds a default 3-patch continuous sheaf routing problem preserving
  // Enc(EncodeRoute(src, dst, msg)) = Enc(msg + dst) across all characters.
  static RoutingProblem DefaultMultiPatchProblem();

  // Initializes and trains the relay's SheafRouter, EpochDeliveryBatcher, and
  // EncryptedMailboxStorage. Uses DefaultMultiPatchProblem() if
  // |config.routing_problem.patches| is empty.
  static absl::StatusOr<RelayServer> Create(const Config& config);

  // Evaluates SheafRouter::RouteFHE blindly on a Mode 1 submission using the
  // sender's embedded ephemeral EvalKey, frames |sealed_ephemeral_sk| alongside
  // the routed ciphertext, and enqueues it into the target epoch bucket.
  absl::Status SubmitBlindFHE(const BlindFHEPacket& packet,
                              const FHEContext& routing_ctx);

  // Enqueues a fixed-size Mode 2 sealed AEAD envelope into its target bucket.
  absl::Status SubmitCompact(const CompactPacket& packet);

  // Mix-batches all queued FHE payloads for |epoch| into a fresh uniform
  // EncryptedMailboxStorage snapshot padded with IND-CPA cover ciphertexts
  // under |cover_public_key|.
  absl::StatusOr<EpochFlushStats> FlushEpochFHE(
      int64_t epoch,
      const PublicKey& cover_public_key,
      const FHEContext& routing_ctx);

  // Mix-batches all queued compact AEAD envelopes for |epoch| into a fresh
  // uniform EncryptedMailboxStorage snapshot padded with indistinguishable
  // random-key dummy envelopes of |dummy_plaintext_size|.
  absl::StatusOr<EpochFlushStats> FlushEpochCompact(
      int64_t epoch,
      size_t dummy_plaintext_size);

  // Answers a Depth-1 PIR query blindly over current epoch storage.
  absl::StatusOr<PIRResponse> HandlePIRQuery(const PIRQuery& query,
                                             const FHEContext& pir_ctx) const;

  // Answers a Depth-2 2D Hypercube PIR query blindly over current storage.
  absl::StatusOr<PIRResponse> HandleHypercubePIRQuery(
      const PIRHypercubeQuery& query,
      const FHEContext& pir_ctx) const;

  int64_t num_buckets() const { return num_buckets_; }
  size_t pending_count() const { return batcher_.PendingCount(); }
  int64_t current_epoch() const { return current_epoch_; }
  const EncryptedMailboxStorage& storage() const { return storage_; }
  const RoutingResult& learning_result() const { return learning_result_; }

 private:
  RelayServer(int64_t num_buckets,
              SheafRouter router,
              RoutingResult learning_result,
              EpochDeliveryBatcher batcher,
              EncryptedMailboxStorage storage);

  int64_t num_buckets_;
  int64_t current_epoch_ = -1;
  SheafRouter router_;
  RoutingResult learning_result_;
  EpochDeliveryBatcher batcher_;
  EncryptedMailboxStorage storage_;
};

}  // namespace f2chat

#endif  // F2CHAT_LIB_SERVER_RELAY_SERVER_H_
