// lib/client/chat_client.h
//
// Client endpoint owning encrypted local keystore state, ephemeral FHE and
// PIR key generation, authenticated AEAD capsules, and mailbox recovery.
//
// Trust boundary: ChatClient has ZERO dependency on RelayServer, SheafRouter,
// or PIRServer.

#ifndef F2CHAT_LIB_CLIENT_CHAT_CLIENT_H_
#define F2CHAT_LIB_CLIENT_CHAT_CLIENT_H_

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "lib/crypto/fhe_context.h"
#include "lib/crypto/polynomial.h"
#include "lib/crypto/polynomial_identity.h"
#include "lib/crypto/polynomial_params.h"
#include "lib/network/pir_client.h"
#include "lib/network/protocol_types.h"

namespace f2chat {

struct ChatClientConfig {
  int64_t num_buckets = 4;
  // Padded plaintext size inside CompactPacket so every Mode 2 submission
  // and cover packet has identical encrypted size on the wire.
  size_t compact_padded_plaintext_size = 128;
};

class ChatClient {
 public:
  // Maximum payload bytes per single Mode 1 Blind FHE polynomial message:
  // 1 slot length + 8 slots HMAC-SHA256 tag + kMaxBlindFHEPayloadBytes data.
  static constexpr size_t kMaxBlindFHEPayloadBytes =
      static_cast<size_t>(RingParams::kDegree) - 9;

  using Config = ChatClientConfig;

  struct ReceivedMessage {
    std::string sender_name;
    std::string plaintext;
    int64_t epoch = 0;
  };

  struct PreparedPIRQuery {
    int64_t epoch = 0;
    int64_t bucket = -1;
    Polynomial target_identity;
    PrivateKey pir_sk;
    PIRQuery query;
  };

  struct PreparedHypercubePIRQuery {
    int64_t epoch = 0;
    int64_t bucket = -1;
    Polynomial target_identity;
    PrivateKey pir_sk;
    PIRHypercubeQuery query;
  };

  static absl::StatusOr<ChatClient> Create(PolynomialIdentity identity,
                                           Config config = Config{});

  static absl::StatusOr<ChatClient> LoadFromKeystore(
      const std::string& keystore_path,
      const std::string& password,
      Config config = Config{});

  absl::Status SaveKeystore(
      const std::string& keystore_path,
      const std::string& password,
      uint32_t kdf_iterations = PolynomialIdentity::kDefaultKeystoreIterations)
      const;

  // Registers a contact's pairwise shared E2EE seed, and optionally an explicit
  // mailbox polynomial (when nullptr, destination polynomial and bucket are
  // derived directly from |shared_seed| for |epoch|).
  absl::Status RegisterSharedContact(const std::string& contact_name,
                                     const std::string& shared_seed,
                                     const Polynomial* mailbox_poly = nullptr);

  // Computes this client's destination polynomial for |epoch| (uses
  // RotatingPolynomialIdentity if rotation_seed is configured, else static ID).
  absl::StatusOr<Polynomial> ComputeMyEpochIdentity(int64_t epoch) const;

  // Computes the destination anonymity bucket for this client at |epoch|.
  absl::StatusOr<int64_t> ComputeMyBucket(int64_t epoch) const;

  // Mode 1 (Ephemeral Blind FHE): generates a fresh unlinkable Depth-0 FHE
  // keypair (pk_eph, sk_eph), MAC-frames |message|, encrypts (msg, src, dst)
  // under pk_eph, and AEAD-seals sk_eph under the contact's epoch key.
  absl::StatusOr<BlindFHEPacket> PrepareBlindFHE(
      const std::string& recipient_name,
      const std::string& message,
      int64_t epoch,
      const FHEContext& routing_ctx) const;

  // Mode 2 (Compact AEAD): length-frames and pads |message| to
  // |config_.compact_padded_plaintext_size|, then seals with the contact's
  // epoch AEAD key.
  absl::StatusOr<CompactPacket> PrepareCompact(const std::string& recipient_name,
                                               const std::string& message,
                                               int64_t epoch) const;

  // Prepares a fresh Depth-1 PIR query for this client's mailbox at |epoch|.
  absl::StatusOr<PreparedPIRQuery> PreparePIRQuery(
      int64_t epoch,
      const FHEContext& pir_ctx) const;

  // Prepares a fresh Depth-2 2D Hypercube PIR query for |epoch|.
  absl::StatusOr<PreparedHypercubePIRQuery> PrepareHypercubePIRQuery(
      int64_t epoch,
      const FHEContext& pir_ctx) const;

  // Extracts and authenticates Mode 1 Blind FHE responses (silently skipping
  // cover traffic and entries for other recipients).
  absl::StatusOr<std::vector<ReceivedMessage>> ReceiveBlindFHE(
      const PIRResponse& response,
      const PreparedPIRQuery& prepared,
      const FHEContext& routing_ctx,
      const FHEContext& pir_ctx) const;

  absl::StatusOr<std::vector<ReceivedMessage>> ReceiveBlindFHE(
      const PIRResponse& response,
      const PreparedHypercubePIRQuery& prepared,
      const FHEContext& routing_ctx,
      const FHEContext& pir_ctx) const;

  // Extracts and authenticates Mode 2 Compact AEAD responses.
  absl::StatusOr<std::vector<ReceivedMessage>> ReceiveCompact(
      const PIRResponse& response,
      const PreparedPIRQuery& prepared,
      const FHEContext& pir_ctx) const;

  absl::StatusOr<std::vector<ReceivedMessage>> ReceiveCompact(
      const PIRResponse& response,
      const PreparedHypercubePIRQuery& prepared,
      const FHEContext& pir_ctx) const;

  const PolynomialIdentity& identity() const { return identity_; }
  PolynomialIdentity& mutable_identity() { return identity_; }
  const Config& config() const { return config_; }

 private:
  ChatClient(PolynomialIdentity identity, Config config);

  absl::StatusOr<std::vector<ReceivedMessage>> DecodeBlindFHEEntries(
      const std::vector<MailboxEntry>& entries,
      int64_t epoch,
      const Polynomial& my_epoch_id,
      const FHEContext& routing_ctx) const;

  absl::StatusOr<std::vector<ReceivedMessage>> DecodeCompactEntries(
      const std::vector<MailboxEntry>& entries,
      int64_t epoch) const;

  PolynomialIdentity identity_;
  Config config_;
};

}  // namespace f2chat

#endif  // F2CHAT_LIB_CLIENT_CHAT_CLIENT_H_
