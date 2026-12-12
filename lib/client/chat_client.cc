// lib/client/chat_client.cc

#include "lib/client/chat_client.h"

#include <array>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include "absl/status/status.h"
#include "absl/strings/str_cat.h"
#include "lib/crypto/aead_envelope.h"
#include "lib/crypto/encrypted_polynomial.h"
#include "lib/crypto/routing_polynomial.h"
#include "lib/crypto/sha256.h"
#include "lib/network/anonymity_set.h"

namespace f2chat {
namespace {

constexpr size_t kFheMacBytes = 8;
constexpr char kEphemeralSkAad[] = "f2chat-eph-sk";
constexpr char kCompactAad[] = "f2chat-compact-v1";

Polynomial DeriveEpochPolynomialFromSeed(const std::string& seed,
                                         int64_t epoch) {
  auto rot_or = RotatingPolynomialIdentity::Create(seed);
  // Callers guarantee non-empty seeds.
  return rot_or->GetIdentityForEpoch(epoch);
}

std::array<uint8_t, kFheMacBytes> ComputeBlindFheMsgTag(
    const std::string& epoch_key,
    int64_t epoch,
    const std::string& message) {
  const std::string input =
      absl::StrCat("f2chat-fhe-msg-v1:", epoch, ":", message);
  const auto full_mac = HmacSha256(epoch_key, input);
  std::array<uint8_t, kFheMacBytes> tag{};
  for (size_t i = 0; i < kFheMacBytes; ++i) {
    tag[i] = full_mac[i];
  }
  return tag;
}

absl::StatusOr<Polynomial> EncodeBlindFHEPayload(
    const std::string& message,
    const std::string& epoch_key,
    int64_t epoch) {
  if (message.size() > ChatClient::kMaxBlindFHEPayloadBytes) {
    return absl::InvalidArgumentError(
        absl::StrCat("Blind FHE message exceeds single-polynomial capacity (",
                     message.size(), " > ",
                     ChatClient::kMaxBlindFHEPayloadBytes, ")"));
  }

  std::vector<int64_t> coeffs(RingParams::kDegree, 0);
  coeffs[0] = static_cast<int64_t>(message.size());
  const auto tag = ComputeBlindFheMsgTag(epoch_key, epoch, message);
  for (size_t i = 0; i < kFheMacBytes; ++i) {
    coeffs[1 + i] = static_cast<int64_t>(tag[i]);
  }
  for (size_t i = 0; i < message.size(); ++i) {
    coeffs[1 + kFheMacBytes + i] =
        static_cast<int64_t>(static_cast<uint8_t>(message[i]));
  }
  return Polynomial(coeffs);
}

bool TryDecodeBlindFHEPayload(const Polynomial& poly,
                              const std::string& epoch_key,
                              int64_t epoch,
                              std::string* out_message) {
  const std::vector<int64_t> coeffs = poly.Decode();
  if (static_cast<int>(coeffs.size()) != RingParams::kDegree) {
    return false;
  }
  if (coeffs[0] < 0 ||
      static_cast<size_t>(coeffs[0]) > ChatClient::kMaxBlindFHEPayloadBytes) {
    return false;
  }
  const size_t msg_len = static_cast<size_t>(coeffs[0]);
  const size_t total_used = 1 + kFheMacBytes + msg_len;

  for (size_t i = 1; i < total_used; ++i) {
    if (coeffs[i] < 0 || coeffs[i] > 255) {
      return false;
    }
  }
  for (size_t i = total_used; i < coeffs.size(); ++i) {
    if (coeffs[i] != 0) {
      return false;
    }
  }

  std::string candidate;
  candidate.resize(msg_len);
  for (size_t i = 0; i < msg_len; ++i) {
    candidate[i] = static_cast<char>(static_cast<uint8_t>(coeffs[1 + kFheMacBytes + i]));
  }

  std::array<uint8_t, kFheMacBytes> received_tag{};
  for (size_t i = 0; i < kFheMacBytes; ++i) {
    received_tag[i] = static_cast<uint8_t>(coeffs[1 + i]);
  }
  const auto expected_tag = ComputeBlindFheMsgTag(epoch_key, epoch, candidate);
  if (!ConstantTimeEqual(received_tag.data(), expected_tag.data(),
                         kFheMacBytes)) {
    return false;
  }

  *out_message = std::move(candidate);
  return true;
}

absl::StatusOr<std::string> EncodeCompactPlaintext(const std::string& message,
                                                   size_t padded_size) {
  if (padded_size < 4 || 4 + message.size() > padded_size) {
    return absl::InvalidArgumentError(
        absl::StrCat("Compact message size (", message.size(),
                     ") exceeds padded envelope budget (", padded_size, ")"));
  }
  std::string out(padded_size, '\0');
  const uint32_t len = static_cast<uint32_t>(message.size());
  out[0] = static_cast<char>((len >> 24) & 0xFFu);
  out[1] = static_cast<char>((len >> 16) & 0xFFu);
  out[2] = static_cast<char>((len >> 8) & 0xFFu);
  out[3] = static_cast<char>(len & 0xFFu);
  for (size_t i = 0; i < message.size(); ++i) {
    out[4 + i] = message[i];
  }
  return out;
}

bool TryDecodeCompactPlaintext(const std::string& padded,
                               std::string* out_message) {
  if (padded.size() < 4) return false;
  const uint32_t len =
      (static_cast<uint32_t>(static_cast<uint8_t>(padded[0])) << 24) |
      (static_cast<uint32_t>(static_cast<uint8_t>(padded[1])) << 16) |
      (static_cast<uint32_t>(static_cast<uint8_t>(padded[2])) << 8) |
      static_cast<uint32_t>(static_cast<uint8_t>(padded[3]));
  if (static_cast<size_t>(len) > padded.size() - 4) {
    return false;
  }
  for (size_t i = 4 + len; i < padded.size(); ++i) {
    if (padded[i] != '\0') {
      return false;
    }
  }
  out_message->assign(padded, 4, len);
  return true;
}

struct SeedCandidate {
  std::string sender_name;
  std::string seed;
};

std::vector<SeedCandidate> CollectCandidateSeeds(
    const PolynomialIdentity& identity) {
  std::vector<SeedCandidate> out;
  for (const std::string& name : identity.ListContactSeeds()) {
    auto seed_or = identity.LookupContactSeed(name);
    if (seed_or.ok() && !seed_or->empty()) {
      out.push_back({name, *seed_or});
    }
  }
  if (identity.has_rotation_seed()) {
    out.push_back({"self", identity.rotation_seed()});
  }
  return out;
}

}  // namespace

ChatClient::ChatClient(PolynomialIdentity identity, Config config)
    : identity_(std::move(identity)), config_(config) {}

absl::StatusOr<ChatClient> ChatClient::Create(PolynomialIdentity identity,
                                              Config config) {
  if (config.num_buckets <= 0) {
    return absl::InvalidArgumentError("num_buckets must be positive");
  }
  if (config.compact_padded_plaintext_size < 4) {
    return absl::InvalidArgumentError(
        "compact_padded_plaintext_size must be at least 4 bytes");
  }
  return ChatClient(std::move(identity), config);
}

absl::StatusOr<ChatClient> ChatClient::LoadFromKeystore(
    const std::string& keystore_path,
    const std::string& password,
    Config config) {
  auto id_or = PolynomialIdentity::LoadEncrypted(keystore_path, password);
  if (!id_or.ok()) {
    return id_or.status();
  }
  return Create(std::move(*id_or), config);
}

absl::Status ChatClient::SaveKeystore(const std::string& keystore_path,
                                      const std::string& password,
                                      uint32_t kdf_iterations) const {
  return identity_.SaveEncrypted(keystore_path, password, kdf_iterations);
}

absl::Status ChatClient::RegisterSharedContact(
    const std::string& contact_name,
    const std::string& shared_seed,
    const Polynomial* mailbox_poly) {
  auto st = identity_.AddContactSeed(contact_name, shared_seed);
  if (!st.ok()) return st;
  if (mailbox_poly != nullptr) {
    return identity_.AddContact(contact_name, *mailbox_poly);
  }
  return absl::OkStatus();
}

absl::StatusOr<Polynomial> ChatClient::ComputeMyEpochIdentity(
    int64_t epoch) const {
  if (identity_.has_rotation_seed()) {
    return DeriveEpochPolynomialFromSeed(identity_.rotation_seed(), epoch);
  }
  return identity_.polynomial_id();
}

absl::StatusOr<int64_t> ChatClient::ComputeMyBucket(int64_t epoch) const {
  auto id_or = ComputeMyEpochIdentity(epoch);
  if (!id_or.ok()) return id_or.status();
  return AnonymitySet::ComputeBucket(*id_or, config_.num_buckets);
}

absl::StatusOr<BlindFHEPacket> ChatClient::PrepareBlindFHE(
    const std::string& recipient_name,
    const std::string& message,
    int64_t epoch,
    const FHEContext& routing_ctx) const {
  auto seed_or = identity_.LookupContactSeed(recipient_name);
  if (!seed_or.ok()) return seed_or.status();

  auto epoch_key_or = AeadEnvelope::DeriveEpochKey(*seed_or, epoch);
  if (!epoch_key_or.ok()) return epoch_key_or.status();

  auto msg_poly_or = EncodeBlindFHEPayload(message, *epoch_key_or, epoch);
  if (!msg_poly_or.ok()) return msg_poly_or.status();

  // Destination polynomial uses explicit mailbox polynomial if known (allowing
  // multiple senders to target the same recipient mailbox), else derives it
  // directly from the pairwise shared seed.
  Polynomial p_dst;
  auto poly_lookup = identity_.LookupContactPolynomial(recipient_name);
  if (poly_lookup.ok()) {
    p_dst = *poly_lookup;
  } else {
    p_dst = DeriveEpochPolynomialFromSeed(*seed_or, epoch);
  }

  auto p_src_or = ComputeMyEpochIdentity(epoch);
  if (!p_src_or.ok()) return p_src_or.status();

  auto bucket_or = AnonymitySet::ComputeBucket(p_dst, config_.num_buckets);
  if (!bucket_or.ok()) return bucket_or.status();

  // Generate fresh ephemeral Depth-0 keypair so EvalRotateKey cannot be linked.
  auto eph_keys_or = routing_ctx.GenerateKeyPair();
  if (!eph_keys_or.ok()) return eph_keys_or.status();

  auto sk_bytes_or = routing_ctx.SerializePrivateKey(eph_keys_or->private_key);
  if (!sk_bytes_or.ok()) return sk_bytes_or.status();

  auto sealed_sk_or =
      AeadEnvelope::Seal(*epoch_key_or, *sk_bytes_or, kEphemeralSkAad);
  SecureZero(sk_bytes_or->data(), sk_bytes_or->size());
  if (!sealed_sk_or.ok()) return sealed_sk_or.status();

  auto enc_msg =
      EncryptedPolynomial::Encrypt(*msg_poly_or, eph_keys_or->public_key, routing_ctx);
  if (!enc_msg.ok()) return enc_msg.status();
  auto enc_src =
      EncryptedPolynomial::Encrypt(*p_src_or, eph_keys_or->public_key, routing_ctx);
  if (!enc_src.ok()) return enc_src.status();
  auto enc_dst =
      EncryptedPolynomial::Encrypt(p_dst, eph_keys_or->public_key, routing_ctx);
  if (!enc_dst.ok()) return enc_dst.status();

  auto msg_bytes = enc_msg->Serialize(routing_ctx);
  if (!msg_bytes.ok()) return msg_bytes.status();
  auto src_bytes = enc_src->Serialize(routing_ctx);
  if (!src_bytes.ok()) return src_bytes.status();
  auto dst_bytes = enc_dst->Serialize(routing_ctx);
  if (!dst_bytes.ok()) return dst_bytes.status();

  BlindFHEPacket pkt;
  pkt.target_bucket = *bucket_or;
  pkt.sealed_ephemeral_sk = std::move(*sealed_sk_or);
  pkt.serialized_enc_message = std::move(*msg_bytes);
  pkt.serialized_enc_source = std::move(*src_bytes);
  pkt.serialized_enc_destination = std::move(*dst_bytes);
  return pkt;
}

absl::StatusOr<CompactPacket> ChatClient::PrepareCompact(
    const std::string& recipient_name,
    const std::string& message,
    int64_t epoch) const {
  auto seed_or = identity_.LookupContactSeed(recipient_name);
  if (!seed_or.ok()) return seed_or.status();

  auto epoch_key_or = AeadEnvelope::DeriveEpochKey(*seed_or, epoch);
  if (!epoch_key_or.ok()) return epoch_key_or.status();

  auto padded_or =
      EncodeCompactPlaintext(message, config_.compact_padded_plaintext_size);
  if (!padded_or.ok()) return padded_or.status();

  Polynomial p_dst;
  auto poly_lookup = identity_.LookupContactPolynomial(recipient_name);
  if (poly_lookup.ok()) {
    p_dst = *poly_lookup;
  } else {
    p_dst = DeriveEpochPolynomialFromSeed(*seed_or, epoch);
  }

  auto bucket_or = AnonymitySet::ComputeBucket(p_dst, config_.num_buckets);
  if (!bucket_or.ok()) return bucket_or.status();

  auto sealed_or = AeadEnvelope::Seal(*epoch_key_or, *padded_or, kCompactAad);
  SecureZero(padded_or->data(), padded_or->size());
  if (!sealed_or.ok()) return sealed_or.status();

  CompactPacket pkt;
  pkt.target_bucket = *bucket_or;
  pkt.sealed_envelope = std::move(*sealed_or);
  return pkt;
}

absl::StatusOr<ChatClient::PreparedPIRQuery> ChatClient::PreparePIRQuery(
    int64_t epoch,
    const FHEContext& pir_ctx) const {
  auto id_or = ComputeMyEpochIdentity(epoch);
  if (!id_or.ok()) return id_or.status();
  auto bucket_or = AnonymitySet::ComputeBucket(*id_or, config_.num_buckets);
  if (!bucket_or.ok()) return bucket_or.status();

  auto pir_keys_or = pir_ctx.GeneratePIRKeyPair();
  if (!pir_keys_or.ok()) return pir_keys_or.status();

  auto q_or = PIRClient::GenerateQuery(*bucket_or, config_.num_buckets,
                                       pir_keys_or->public_key, pir_ctx);
  if (!q_or.ok()) return q_or.status();

  PreparedPIRQuery prep;
  prep.epoch = epoch;
  prep.bucket = *bucket_or;
  prep.target_identity = *id_or;
  prep.pir_sk = pir_keys_or->private_key;
  prep.query = std::move(*q_or);
  return prep;
}

absl::StatusOr<ChatClient::PreparedHypercubePIRQuery>
ChatClient::PrepareHypercubePIRQuery(int64_t epoch,
                                     const FHEContext& pir_ctx) const {
  auto id_or = ComputeMyEpochIdentity(epoch);
  if (!id_or.ok()) return id_or.status();
  auto bucket_or = AnonymitySet::ComputeBucket(*id_or, config_.num_buckets);
  if (!bucket_or.ok()) return bucket_or.status();

  auto pir_keys_or = pir_ctx.GeneratePIRKeyPair();
  if (!pir_keys_or.ok()) return pir_keys_or.status();

  auto hq_or = PIRClient::GenerateHypercubeQuery(
      *bucket_or, config_.num_buckets, pir_keys_or->public_key, pir_ctx);
  if (!hq_or.ok()) return hq_or.status();

  PreparedHypercubePIRQuery prep;
  prep.epoch = epoch;
  prep.bucket = *bucket_or;
  prep.target_identity = *id_or;
  prep.pir_sk = pir_keys_or->private_key;
  prep.query = std::move(*hq_or);
  return prep;
}

absl::StatusOr<std::vector<ChatClient::ReceivedMessage>>
ChatClient::DecodeBlindFHEEntries(const std::vector<MailboxEntry>& entries,
                                  int64_t epoch,
                                  const Polynomial& my_epoch_id,
                                  const FHEContext& routing_ctx) const {
  const auto candidates = CollectCandidateSeeds(identity_);
  std::vector<ReceivedMessage> recovered;

  for (const auto& entry : entries) {
    std::string capsule;
    std::string ct_bytes;
    if (!AeadEnvelope::UnpackFrame(entry.serialized_ciphertext, &capsule,
                                   &ct_bytes)
             .ok()) {
      continue;  // Cover ciphertext or unframed entry.
    }

    for (const auto& cand : candidates) {
      auto epoch_key_or = AeadEnvelope::DeriveEpochKey(cand.seed, epoch);
      if (!epoch_key_or.ok()) continue;

      auto sk_plain_or =
          AeadEnvelope::Open(*epoch_key_or, capsule, kEphemeralSkAad);
      if (!sk_plain_or.ok()) {
        continue;
      }

      auto sk_eph_or = routing_ctx.DeserializePrivateKey(*sk_plain_or);
      SecureZero(sk_plain_or->data(), sk_plain_or->size());
      if (!sk_eph_or.ok()) {
        return sk_eph_or.status();
      }

      auto enc_routed_or =
          EncryptedPolynomial::Deserialize(ct_bytes, routing_ctx);
      if (!enc_routed_or.ok()) {
        return enc_routed_or.status();
      }

      auto dec_routed_or = enc_routed_or->Decrypt(*sk_eph_or, routing_ctx);
      if (!dec_routed_or.ok()) {
        return dec_routed_or.status();
      }

      // Check own epoch mailbox ID first, then pairwise-derived seed ID.
      std::vector<Polynomial> dst_candidates = {my_epoch_id};
      const Polynomial pair_dst = DeriveEpochPolynomialFromSeed(cand.seed, epoch);
      if (pair_dst != my_epoch_id) {
        dst_candidates.push_back(pair_dst);
      }

      for (const Polynomial& p_dst : dst_candidates) {
        auto extracted_or =
            RoutingPolynomial::ExtractMessage(*dec_routed_or, p_dst);
        if (!extracted_or.ok()) continue;
        std::string msg_text;
        if (TryDecodeBlindFHEPayload(*extracted_or, *epoch_key_or, epoch,
                                     &msg_text)) {
          recovered.push_back({cand.sender_name, std::move(msg_text), epoch});
          break;
        }
      }
      break;  // Capsule already authenticated this sender for this entry.
    }
  }
  return recovered;
}

absl::StatusOr<std::vector<ChatClient::ReceivedMessage>>
ChatClient::DecodeCompactEntries(const std::vector<MailboxEntry>& entries,
                                 int64_t epoch) const {
  const auto candidates = CollectCandidateSeeds(identity_);
  std::vector<ReceivedMessage> recovered;

  for (const auto& entry : entries) {
    for (const auto& cand : candidates) {
      auto epoch_key_or = AeadEnvelope::DeriveEpochKey(cand.seed, epoch);
      if (!epoch_key_or.ok()) continue;

      auto padded_or = AeadEnvelope::Open(
          *epoch_key_or, entry.serialized_ciphertext, kCompactAad);
      if (!padded_or.ok()) {
        continue;
      }

      std::string plaintext;
      const bool decoded = TryDecodeCompactPlaintext(*padded_or, &plaintext);
      SecureZero(padded_or->data(), padded_or->size());
      if (decoded) {
        recovered.push_back({cand.sender_name, std::move(plaintext), epoch});
      }
      break;
    }
  }
  return recovered;
}

absl::StatusOr<std::vector<ChatClient::ReceivedMessage>>
ChatClient::ReceiveBlindFHE(const PIRResponse& response,
                            const PreparedPIRQuery& prepared,
                            const FHEContext& routing_ctx,
                            const FHEContext& pir_ctx) const {
  auto entries_or =
      PIRClient::ExtractResponse(response, prepared.pir_sk, pir_ctx);
  if (!entries_or.ok()) return entries_or.status();
  return DecodeBlindFHEEntries(*entries_or, prepared.epoch,
                               prepared.target_identity, routing_ctx);
}

absl::StatusOr<std::vector<ChatClient::ReceivedMessage>>
ChatClient::ReceiveBlindFHE(const PIRResponse& response,
                            const PreparedHypercubePIRQuery& prepared,
                            const FHEContext& routing_ctx,
                            const FHEContext& pir_ctx) const {
  auto entries_or =
      PIRClient::ExtractResponse(response, prepared.pir_sk, pir_ctx);
  if (!entries_or.ok()) return entries_or.status();
  return DecodeBlindFHEEntries(*entries_or, prepared.epoch,
                               prepared.target_identity, routing_ctx);
}

absl::StatusOr<std::vector<ChatClient::ReceivedMessage>>
ChatClient::ReceiveCompact(const PIRResponse& response,
                           const PreparedPIRQuery& prepared,
                           const FHEContext& pir_ctx) const {
  auto entries_or =
      PIRClient::ExtractResponse(response, prepared.pir_sk, pir_ctx);
  if (!entries_or.ok()) return entries_or.status();
  return DecodeCompactEntries(*entries_or, prepared.epoch);
}

absl::StatusOr<std::vector<ChatClient::ReceivedMessage>>
ChatClient::ReceiveCompact(const PIRResponse& response,
                           const PreparedHypercubePIRQuery& prepared,
                           const FHEContext& pir_ctx) const {
  auto entries_or =
      PIRClient::ExtractResponse(response, prepared.pir_sk, pir_ctx);
  if (!entries_or.ok()) return entries_or.status();
  return DecodeCompactEntries(*entries_or, prepared.epoch);
}

}  // namespace f2chat
