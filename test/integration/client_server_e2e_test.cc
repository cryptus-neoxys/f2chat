// test/integration/client_server_e2e_test.cc
//
// End-to-end client-server protocol verification enforcing strict trust
// boundaries:
// - ChatClient persists encrypted identities/contacts in .f2ks keystores
//   (PBKDF2-HMAC-SHA256 + Encrypt-then-MAC AEAD).
// - Untrusted RelayServer performs SheafRouter::RouteFHE, EpochDeliveryBatcher
//   cover padding, and 1D/2D Hypercube PIR without PrivateKeys or identities.

#include "lib/client/chat_client.h"
#include "lib/server/relay_server.h"

#include <algorithm>
#include <cstdio>
#include <string>
#include <unordered_map>
#include <vector>

#include "absl/status/status.h"
#include "absl/strings/str_cat.h"
#include "lib/crypto/aead_envelope.h"
#include "lib/crypto/fhe_context.h"
#include "lib/crypto/polynomial_identity.h"
#include <gtest/gtest.h>

namespace f2chat {
namespace {

TEST(ClientServerE2ETest, KeystoreRestartAndCompactHypercubePIRE2E) {
  constexpr int64_t kNumBuckets = 9;  // 3x3 hypercube (3+3 = 6 selectors).
  constexpr size_t kMinPerBucket = 3;
  constexpr size_t kPaddedPlaintextSize = 128;
  constexpr int64_t kEpoch = 100;

  RelayServer::Config srv_cfg;
  srv_cfg.num_buckets = kNumBuckets;
  srv_cfg.min_entries_per_bucket = kMinPerBucket;
  auto server_or = RelayServer::Create(srv_cfg);
  ASSERT_TRUE(server_or.ok()) << server_or.status();
  RelayServer& server = *server_or;

  ChatClient::Config cli_cfg;
  cli_cfg.num_buckets = kNumBuckets;
  cli_cfg.compact_padded_plaintext_size = kPaddedPlaintextSize;

  // Create Alice, Carol, Bob, and eavesdropper Dave.
  auto alice_id = PolynomialIdentity::Create("alice@f2chat", "alice-pw").value();
  auto carol_id = PolynomialIdentity::Create("carol@f2chat", "carol-pw").value();
  auto bob_id = PolynomialIdentity::Create("bob@f2chat", "bob-pw").value();
  auto dave_id = PolynomialIdentity::Create("dave@f2chat", "dave-pw").value();

  ASSERT_TRUE(bob_id.SetRotationSeed("bob-mailbox-master-seed").ok());
  ASSERT_TRUE(alice_id.SetRotationSeed("alice-mailbox-seed").ok());
  ASSERT_TRUE(carol_id.SetRotationSeed("carol-mailbox-seed").ok());
  ASSERT_TRUE(dave_id.SetRotationSeed("dave-mailbox-seed").ok());

  auto alice = ChatClient::Create(std::move(alice_id), cli_cfg).value();
  auto carol = ChatClient::Create(std::move(carol_id), cli_cfg).value();
  auto bob = ChatClient::Create(std::move(bob_id), cli_cfg).value();
  auto dave = ChatClient::Create(std::move(dave_id), cli_cfg).value();

  const Polynomial bob_epoch_poly = bob.ComputeMyEpochIdentity(kEpoch).value();
  ASSERT_TRUE(alice.RegisterSharedContact("Bob", "pair-seed-ab", &bob_epoch_poly).ok());
  ASSERT_TRUE(carol.RegisterSharedContact("Bob", "pair-seed-cb", &bob_epoch_poly).ok());
  ASSERT_TRUE(bob.RegisterSharedContact("Alice", "pair-seed-ab").ok());
  ASSERT_TRUE(bob.RegisterSharedContact("Carol", "pair-seed-cb").ok());

  // Persist Bob's state to an encrypted keystore and reload from scratch.
  const std::string ks_path =
      absl::StrCat(::testing::TempDir(), "/bob_e2e_keystore.f2ks");
  std::remove(ks_path.c_str());
  ASSERT_TRUE(bob.SaveKeystore(ks_path, "bob-ks-pass", /*kdf_iterations=*/1000).ok());

  auto bob_reloaded_or =
      ChatClient::LoadFromKeystore(ks_path, "bob-ks-pass", cli_cfg);
  ASSERT_TRUE(bob_reloaded_or.ok()) << bob_reloaded_or.status();
  ChatClient& bob_reloaded = *bob_reloaded_or;
  std::remove(ks_path.c_str());

  // Both senders target Bob's epoch mailbox with fixed-size AEAD envelopes.
  auto pkt_alice =
      alice.PrepareCompact("Bob", "Secret hello from Alice", kEpoch);
  auto pkt_carol =
      carol.PrepareCompact("Bob", "Meeting at 14:30 UTC from Carol", kEpoch);
  ASSERT_TRUE(pkt_alice.ok() && pkt_carol.ok());

  const size_t expected_wire_size =
      kPaddedPlaintextSize + AeadEnvelope::kOverheadBytes;
  EXPECT_EQ(pkt_alice->sealed_envelope.size(), expected_wire_size);
  EXPECT_EQ(pkt_carol->sealed_envelope.size(), expected_wire_size);
  EXPECT_EQ(pkt_alice->target_bucket, bob_reloaded.ComputeMyBucket(kEpoch).value());
  EXPECT_EQ(pkt_carol->target_bucket, bob_reloaded.ComputeMyBucket(kEpoch).value());

  ASSERT_TRUE(server.SubmitCompact(*pkt_alice).ok());
  ASSERT_TRUE(server.SubmitCompact(*pkt_carol).ok());
  EXPECT_EQ(server.pending_count(), 2U);

  auto flush_or = server.FlushEpochCompact(kEpoch, kPaddedPlaintextSize);
  ASSERT_TRUE(flush_or.ok()) << flush_or.status();
  EXPECT_EQ(flush_or->entries_per_bucket, 3U);
  EXPECT_EQ(flush_or->real_entries_flushed, 2U);
  EXPECT_EQ(flush_or->cover_entries_added, kNumBuckets * 3U - 2U);
  EXPECT_EQ(server.pending_count(), 0U);
  EXPECT_EQ(server.current_epoch(), kEpoch);

  // Every bucket entry across all 9 buckets must have identical wire byte length.
  for (int64_t b = 0; b < kNumBuckets; ++b) {
    auto entries_or = server.storage().GetBucketEntries(b);
    ASSERT_TRUE(entries_or.ok());
    ASSERT_EQ(entries_or->size(), 3U);
    for (const auto& e : *entries_or) {
      EXPECT_EQ(e.serialized_ciphertext.size(), expected_wire_size);
    }
  }

  // Bob fetches his bucket via Depth-2 2D Hypercube PIR (6 selectors for 9 buckets).
  auto pir_ctx_or = FHEContext::CreateWithDepth(2);
  ASSERT_TRUE(pir_ctx_or.ok()) << pir_ctx_or.status();
  const FHEContext& pir_ctx = *pir_ctx_or;

  auto bob_hq = bob_reloaded.PrepareHypercubePIRQuery(kEpoch, pir_ctx);
  ASSERT_TRUE(bob_hq.ok()) << bob_hq.status();
  EXPECT_EQ(bob_hq->query.rows, 3);
  EXPECT_EQ(bob_hq->query.cols, 3);

  auto resp_or = server.HandleHypercubePIRQuery(bob_hq->query, pir_ctx);
  ASSERT_TRUE(resp_or.ok()) << resp_or.status();

  auto msgs_or = bob_reloaded.ReceiveCompact(*resp_or, *bob_hq, pir_ctx);
  ASSERT_TRUE(msgs_or.ok()) << msgs_or.status();
  ASSERT_EQ(msgs_or->size(), 2U);

  std::unordered_map<std::string, std::string> by_sender;
  for (const auto& m : *msgs_or) {
    by_sender[m.sender_name] = m.plaintext;
    EXPECT_EQ(m.epoch, kEpoch);
  }
  EXPECT_EQ(by_sender["Alice"], "Secret hello from Alice");
  EXPECT_EQ(by_sender["Carol"], "Meeting at 14:30 UTC from Carol");

  // Eavesdropper Dave without pairwise seeds recovers zero messages even if he
  // queries Bob's bucket.
  auto dave_keys = pir_ctx.GeneratePIRKeyPair().value();
  auto probe_q = PIRClient::GenerateHypercubeQuery(
      bob_hq->bucket, kNumBuckets, dave_keys.public_key, pir_ctx);
  ASSERT_TRUE(probe_q.ok());
  auto dave_resp = server.HandleHypercubePIRQuery(*probe_q, pir_ctx).value();
  ChatClient::PreparedHypercubePIRQuery dave_prep{
      kEpoch, bob_hq->bucket, bob_epoch_poly, dave_keys.private_key, *probe_q};
  auto dave_msgs = dave.ReceiveCompact(dave_resp, dave_prep, pir_ctx);
  ASSERT_TRUE(dave_msgs.ok());
  EXPECT_TRUE(dave_msgs->empty());
}

TEST(ClientServerE2ETest, BlindFHEEphemeralKeysRoutingAndTamperRejectionE2E) {
  constexpr int64_t kNumBuckets = 4;
  constexpr size_t kMinPerBucket = 2;
  constexpr int64_t kEpoch = 42;

  RelayServer::Config srv_cfg;
  srv_cfg.num_buckets = kNumBuckets;
  srv_cfg.min_entries_per_bucket = kMinPerBucket;
  auto server_or = RelayServer::Create(srv_cfg);
  ASSERT_TRUE(server_or.ok()) << server_or.status();
  RelayServer& server = *server_or;
  EXPECT_TRUE(server.learning_result().success);
  EXPECT_EQ(server.learning_result().h1_obstruction_rank, 0);

  auto routing_ctx_or = FHEContext::Create();
  auto pir_ctx_or = FHEContext::CreateWithDepth(1);
  ASSERT_TRUE(routing_ctx_or.ok() && pir_ctx_or.ok());
  const FHEContext& routing_ctx = *routing_ctx_or;
  const FHEContext& pir_ctx = *pir_ctx_or;

  ChatClient::Config cli_cfg;
  cli_cfg.num_buckets = kNumBuckets;

  auto alice_id = PolynomialIdentity::Create("alice", "pw").value();
  auto bob_id = PolynomialIdentity::Create("bob", "pw").value();
  ASSERT_TRUE(bob_id.SetRotationSeed("bob-fhe-mailbox-seed").ok());

  auto alice = ChatClient::Create(std::move(alice_id), cli_cfg).value();
  auto bob = ChatClient::Create(std::move(bob_id), cli_cfg).value();

  const Polynomial bob_poly = bob.ComputeMyEpochIdentity(kEpoch).value();
  ASSERT_TRUE(alice.RegisterSharedContact("Bob", "fhe-pair-seed", &bob_poly).ok());
  ASSERT_TRUE(bob.RegisterSharedContact("Alice", "fhe-pair-seed").ok());

  auto pkt1 = alice.PrepareBlindFHE("Bob", "Alpha FHE msg", kEpoch, routing_ctx);
  auto pkt2 = alice.PrepareBlindFHE("Bob", "Beta FHE msg", kEpoch, routing_ctx);
  ASSERT_TRUE(pkt1.ok() && pkt2.ok());

  // Ephemeral sessions use distinct unlinkable ciphertexts and capsules.
  EXPECT_NE(pkt1->sealed_ephemeral_sk, pkt2->sealed_ephemeral_sk);
  EXPECT_NE(pkt1->serialized_enc_message, pkt2->serialized_enc_message);

  ASSERT_TRUE(server.SubmitBlindFHE(*pkt1, routing_ctx).ok());
  ASSERT_TRUE(server.SubmitBlindFHE(*pkt2, routing_ctx).ok());

  auto cover_keys = routing_ctx.GenerateKeyPair().value();
  auto flush_or = server.FlushEpochFHE(kEpoch, cover_keys.public_key, routing_ctx);
  ASSERT_TRUE(flush_or.ok()) << flush_or.status();
  EXPECT_EQ(flush_or->entries_per_bucket, 2U);
  EXPECT_EQ(flush_or->real_entries_flushed, 2U);

  auto bob_q = bob.PreparePIRQuery(kEpoch, pir_ctx);
  ASSERT_TRUE(bob_q.ok()) << bob_q.status();
  auto resp = server.HandlePIRQuery(bob_q->query, pir_ctx);
  ASSERT_TRUE(resp.ok()) << resp.status();

  auto msgs = bob.ReceiveBlindFHE(*resp, *bob_q, routing_ctx, pir_ctx);
  ASSERT_TRUE(msgs.ok()) << msgs.status();
  ASSERT_EQ(msgs->size(), 2U);

  std::vector<std::string> texts;
  for (const auto& m : *msgs) {
    EXPECT_EQ(m.sender_name, "Alice");
    EXPECT_EQ(m.epoch, kEpoch);
    texts.push_back(m.plaintext);
  }
  EXPECT_NE(std::find(texts.begin(), texts.end(), "Alpha FHE msg"), texts.end());
  EXPECT_NE(std::find(texts.begin(), texts.end(), "Beta FHE msg"), texts.end());

  // Querying with wrong epoch rejects capsule/MAC (zero accepted messages).
  ChatClient::PreparedPIRQuery wrong_epoch_q = *bob_q;
  wrong_epoch_q.epoch = kEpoch + 1;
  auto wrong_msgs =
      bob.ReceiveBlindFHE(*resp, wrong_epoch_q, routing_ctx, pir_ctx);
  ASSERT_TRUE(wrong_msgs.ok());
  EXPECT_TRUE(wrong_msgs->empty());

  // Submitting a tampered ephemeral capsule under Bob's bucket is also rejected
  // on client authentication without crashing or yielding forged plaintext.
  RelayServer::Config srv2_cfg;
  srv2_cfg.num_buckets = kNumBuckets;
  srv2_cfg.min_entries_per_bucket = kMinPerBucket;
  auto server2 = RelayServer::Create(srv2_cfg).value();
  BlindFHEPacket tampered_pkt = *pkt1;
  tampered_pkt.sealed_ephemeral_sk.back() ^= 0x55;
  ASSERT_TRUE(server2.SubmitBlindFHE(tampered_pkt, routing_ctx).ok());
  ASSERT_TRUE(
      server2.FlushEpochFHE(kEpoch, cover_keys.public_key, routing_ctx).ok());
  auto resp2 = server2.HandlePIRQuery(bob_q->query, pir_ctx).value();
  auto tampered_msgs = bob.ReceiveBlindFHE(resp2, *bob_q, routing_ctx, pir_ctx);
  ASSERT_TRUE(tampered_msgs.ok());
  EXPECT_TRUE(tampered_msgs->empty());
}

TEST(ClientServerE2ETest, InputValidationAndCapacityBounds) {
  auto server_or = RelayServer::Create(RelayServer::Config{});
  ASSERT_TRUE(server_or.ok());
  RelayServer& server = *server_or;

  auto routing_ctx = FHEContext::Create().value();
  auto alice_id = PolynomialIdentity::Create("alice", "pw").value();
  ChatClient::Config cfg;
  cfg.num_buckets = 4;
  cfg.compact_padded_plaintext_size = 32;
  auto alice = ChatClient::Create(std::move(alice_id), cfg).value();
  ASSERT_TRUE(alice.RegisterSharedContact("Bob", "seed").ok());

  // Over-length FHE payload rejected.
  const std::string too_long_fhe(ChatClient::kMaxBlindFHEPayloadBytes + 1, 'X');
  EXPECT_EQ(alice.PrepareBlindFHE("Bob", too_long_fhe, 1, routing_ctx)
                .status()
                .code(),
            absl::StatusCode::kInvalidArgument);

  // Over-length Compact payload rejected (4B length prefix + payload > 32).
  const std::string too_long_compact(29, 'Y');
  EXPECT_EQ(alice.PrepareCompact("Bob", too_long_compact, 1).status().code(),
            absl::StatusCode::kInvalidArgument);

  // Server rejects out-of-range bucket and empty payloads.
  CompactPacket bad_compact{99, "payload"};
  EXPECT_EQ(server.SubmitCompact(bad_compact).code(),
            absl::StatusCode::kInvalidArgument);

  BlindFHEPacket bad_fhe{-1, "sk", "m", "s", "d"};
  EXPECT_EQ(server.SubmitBlindFHE(bad_fhe, routing_ctx).code(),
            absl::StatusCode::kInvalidArgument);
}

}  // namespace
}  // namespace f2chat
