// test/integration/alice_to_bob_fhe_test.cc
//
// Full End-to-End Blind FHE Routing + PIR integration test:
// 1. Alice & Bob derive epoch identities via RotatingPolynomialIdentity.
// 2. Routing FHE keys (Depth-0) and PIR FHE keys (Depth-1) are generated.
// 3. Alice encrypts Enc(P_alice), Enc(P_bob), Enc("Hello") under Bob's
//    routing PublicKey.
// 4. Server learns consistent multi-patch SheafRouter weights and routes via
//    RouteFHE with ZERO PrivateKey access on the server.
// 5. Server mixes in IND-CPA cover traffic and stores routed ciphertext in
//    EncryptedMailboxStorage at ComputeBucket(P_bob, num_buckets).
// 6. Bob computes his target bucket locally and generates a Depth-1 PIRQuery.
// 7. Server processes PIRQuery blindly via PIRServer::ProcessQuery.
// 8. Bob extracts inner ciphertexts, decrypts with routing_sk, runs
//    ExtractMessage(..., P_bob), and recovers "Hello".

#include <cstdint>
#include <memory>
#include <vector>

#include "absl/time/time.h"
#include "lib/crypto/encrypted_polynomial.h"
#include "lib/crypto/fhe_context.h"
#include "lib/crypto/polynomial.h"
#include "lib/crypto/polynomial_identity.h"
#include "lib/crypto/polynomial_params.h"
#include "lib/crypto/routing_polynomial.h"
#include "lib/network/anonymity_set.h"
#include "lib/network/encrypted_mailbox.h"
#include "lib/network/gluing.h"
#include "lib/network/patch.h"
#include "lib/network/pir_client.h"
#include "lib/network/pir_server.h"
#include "lib/network/sheaf_router.h"
#include <gtest/gtest.h>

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

Polynomial MakeCharacterPoly(const std::vector<int64_t>& char_coeffs) {
  constexpr int64_t p = RingParams::kModulus;
  constexpr int k = RingParams::kNumCharacters;
  const int64_t omega = ModPow(3, (p - 1) / k, p);
  const int64_t omega_inv = ModPow(omega, p - 2, p);

  std::vector<int64_t> coeffs(RingParams::kDegree, 0);
  for (int s = 0; s < RingParams::kDegree; ++s) {
    const int k_idx = s % k;
    int64_t val = 0;
    for (int j = 0; j < k && j < static_cast<int>(char_coeffs.size()); ++j) {
      const int64_t factor =
          ModPow(omega_inv, static_cast<int64_t>(j) * k_idx, p);
      val = (val + ModMul(((char_coeffs[j] % p) + p) % p, factor, p)) % p;
    }
    coeffs[s] = val;
  }
  return Polynomial(coeffs);
}

std::vector<RoutingExample> MakeFullRankIdentityExamples() {
  constexpr int k = RingParams::kNumCharacters;
  std::vector<RoutingExample> examples;
  examples.reserve(k);
  for (int t = 0; t < k; ++t) {
    std::vector<int64_t> c_src(k, 0);
    std::vector<int64_t> c_dst(k, 0);
    std::vector<int64_t> c_msg(k, 0);
    c_src[t] = 1;
    c_dst[(t + 1) % k] = 1;
    c_msg[(t + 2) % k] = 1;

    Polynomial src = MakeCharacterPoly(c_src);
    Polynomial dst = MakeCharacterPoly(c_dst);
    Polynomial msg = MakeCharacterPoly(c_msg);
    Polynomial expected = RoutingPolynomial::EncodeRoute(src, dst, msg);
    examples.push_back({src, dst, msg, expected});
  }
  return examples;
}

TEST(AliceToBobFHETest, EndToEndBlindRoutingAndPIRRecovery) {
  // 1. Alice & Bob derive epoch identities via shared contact seeds.
  const int64_t epoch =
      RotatingPolynomialIdentity::CurrentEpoch(absl::Seconds(10));

  auto alice_id_or =
      RotatingPolynomialIdentity::Create("alice-epoch-seed-shared");
  auto bob_id_alice_view_or =
      RotatingPolynomialIdentity::Create("bob-epoch-seed-shared");
  auto bob_id_bob_view_or =
      RotatingPolynomialIdentity::Create("bob-epoch-seed-shared");
  ASSERT_TRUE(alice_id_or.ok() && bob_id_alice_view_or.ok() &&
              bob_id_bob_view_or.ok());

  const Polynomial p_alice = alice_id_or->GetIdentityForEpoch(epoch);
  const Polynomial p_bob_from_alice =
      bob_id_alice_view_or->GetIdentityForEpoch(epoch);
  const Polynomial p_bob = bob_id_bob_view_or->GetIdentityForEpoch(epoch);
  ASSERT_EQ(p_bob_from_alice, p_bob);
  ASSERT_NE(p_alice, p_bob);

  // 2. Generate Depth-0 routing FHE keys and Depth-1 PIR FHE keys.
  auto routing_ctx_or = FHEContext::Create();
  ASSERT_TRUE(routing_ctx_or.ok()) << routing_ctx_or.status();
  const FHEContext& routing_ctx = *routing_ctx_or;
  ASSERT_EQ(routing_ctx.multiplicative_depth(), 0);

  auto routing_keys_or = routing_ctx.GenerateKeyPair();
  ASSERT_TRUE(routing_keys_or.ok()) << routing_keys_or.status();
  const FHEKeyPair& routing_keys = *routing_keys_or;

  auto pir_ctx_or = FHEContext::CreateWithDepth(1);
  ASSERT_TRUE(pir_ctx_or.ok()) << pir_ctx_or.status();
  const FHEContext& pir_ctx = *pir_ctx_or;
  ASSERT_GE(pir_ctx.multiplicative_depth(), 1);

  auto pir_keys_or = pir_ctx.GenerateKeyPair();
  ASSERT_TRUE(pir_keys_or.ok()) << pir_keys_or.status();
  const FHEKeyPair& pir_keys = *pir_keys_or;

  // 3. Alice encrypts Enc(P_alice), Enc(P_bob), and Enc("Hello") under Bob's
  // routing PublicKey.
  const std::vector<int64_t> hello_ascii = {72, 101, 108, 108, 111};
  auto message_or = Polynomial::Encode(hello_ascii);
  ASSERT_TRUE(message_or.ok()) << message_or.status();
  const Polynomial& message = *message_or;

  auto enc_alice = EncryptedPolynomial::Encrypt(
      p_alice, routing_keys.public_key, routing_ctx);
  auto enc_bob = EncryptedPolynomial::Encrypt(
      p_bob_from_alice, routing_keys.public_key, routing_ctx);
  auto enc_msg = EncryptedPolynomial::Encrypt(
      message, routing_keys.public_key, routing_ctx);
  ASSERT_TRUE(enc_alice.ok() && enc_bob.ok() && enc_msg.ok());

  // 4. Server builds multi-patch SheafRouter with continuity gluing, learns
  // identity-preserving weights, and routes blindly via RouteFHE (ZERO
  // PrivateKey access on server!).
  auto patch1 = std::make_shared<Patch>(Patch::Create(
      "us-east",
      RoutingPolynomial::CreateIdentityWeights(1, RingParams::kNumCharacters)));
  auto patch2 = std::make_shared<Patch>(Patch::Create(
      "eu-west",
      RoutingPolynomial::CreateIdentityWeights(1, RingParams::kNumCharacters)));
  auto patch3 = std::make_shared<Patch>(Patch::Create(
      "ap-south",
      RoutingPolynomial::CreateIdentityWeights(1, RingParams::kNumCharacters)));

  const Polynomial b12 = MakeCharacterPoly({1, 1, 1, 1, 1, 1, 1, 1});
  const Polynomial b23 = MakeCharacterPoly({1, 0, 1, 0, 1, 0, 1, 0});

  RoutingProblem problem;
  problem.patches = {patch1, patch2, patch3};
  problem.gluings = {
      GluingConstraintBuilder::CreateContinuity("us-east", "eu-west", b12),
      GluingConstraintBuilder::CreateContinuity("eu-west", "ap-south", b23),
  };
  problem.examples = MakeFullRankIdentityExamples();

  auto router_or = SheafRouter::Create(problem);
  ASSERT_TRUE(router_or.ok()) << router_or.status();
  SheafRouter& router = *router_or;

  auto learn_or = router.LearnRouting();
  ASSERT_TRUE(learn_or.ok()) << learn_or.status();
  ASSERT_TRUE(learn_or->success);
  ASSERT_LT(learn_or->obstruction, 1e-6);

  // Server computes FHE mailbox tag & routes strictly without PrivateKey.
  auto mailbox_tag_fhe =
      EncryptedMailbox::ComputeMailboxID_FHE(*enc_bob, routing_ctx);
  ASSERT_TRUE(mailbox_tag_fhe.ok()) << mailbox_tag_fhe.status();

  auto enc_routed_or =
      router.RouteFHE(*enc_msg, *enc_alice, *enc_bob, routing_ctx);
  ASSERT_TRUE(enc_routed_or.ok()) << enc_routed_or.status();

  // Sanity check on client side: homomorphic mailbox tag matches DFT proj_0
  // on all non-wrapping slots [0, kDegree - kNumCharacters).
  auto dec_tag = mailbox_tag_fhe->Decrypt(routing_keys.private_key, routing_ctx);
  auto expected_tag = p_bob.ProjectToCharacter(0);
  ASSERT_TRUE(dec_tag.ok() && expected_tag.ok());
  const int non_wrap_limit = RingParams::kDegree - RingParams::kNumCharacters;
  for (int s = 0; s < non_wrap_limit; ++s) {
    EXPECT_EQ(dec_tag->coefficients()[s], expected_tag->coefficients()[s])
        << "ComputeMailboxID_FHE mismatch at slot " << s;
  }

  // 5. Server stores cover traffic across buckets and stores routed
  // ciphertext at Bob's anonymity bucket.
  constexpr int64_t kNumBuckets = 4;
  auto storage_or = EncryptedMailboxStorage::Create(kNumBuckets);
  ASSERT_TRUE(storage_or.ok()) << storage_or.status();
  EncryptedMailboxStorage& storage = *storage_or;

  for (int64_t b = 0; b < kNumBuckets; ++b) {
    auto cover_or = AnonymitySet::GenerateCoverTraffic(
        b, 1, routing_keys.public_key, routing_ctx);
    ASSERT_TRUE(cover_or.ok()) << cover_or.status();
    ASSERT_EQ(cover_or->size(), 1U);
    ASSERT_TRUE(storage.Store(b, (*cover_or)[0], routing_ctx, epoch).ok());
  }

  auto alice_computed_bucket_or =
      AnonymitySet::ComputeBucket(p_bob_from_alice, kNumBuckets);
  ASSERT_TRUE(alice_computed_bucket_or.ok());
  const int64_t routed_bucket = *alice_computed_bucket_or;
  ASSERT_TRUE(
      storage.Store(routed_bucket, *enc_routed_or, routing_ctx, epoch).ok());
  EXPECT_EQ(storage.TotalEntries(), static_cast<size_t>(kNumBuckets + 1));

  // 6. Bob computes his target bucket locally from P_bob and creates PIRQuery.
  auto bob_bucket_or = AnonymitySet::ComputeBucket(p_bob, kNumBuckets);
  ASSERT_TRUE(bob_bucket_or.ok());
  const int64_t bob_bucket = *bob_bucket_or;
  ASSERT_EQ(bob_bucket, routed_bucket);

  auto query_or = PIRClient::GenerateQuery(
      bob_bucket, kNumBuckets, pir_keys.public_key, pir_ctx);
  ASSERT_TRUE(query_or.ok()) << query_or.status();

  // 7. Server processes PIRQuery blindly without learning bob_bucket.
  auto pir_resp_or = PIRServer::ProcessQuery(*query_or, storage, pir_ctx);
  ASSERT_TRUE(pir_resp_or.ok()) << pir_resp_or.status();
  EXPECT_GT(pir_resp_or->encrypted_chunks.size(), 1U);

  // 8. Bob extracts inner ciphertexts, decrypts with routing_sk, runs
  // ExtractMessage with P_bob, and recovers "Hello".
  auto extracted_cts_or = PIRClient::ExtractCiphertexts(
      *pir_resp_or, pir_keys.private_key, pir_ctx, routing_ctx);
  ASSERT_TRUE(extracted_cts_or.ok()) << extracted_cts_or.status();
  ASSERT_EQ(extracted_cts_or->size(), 2U);  // 1 cover + 1 routed message.

  // Cover entry decrypts to zero polynomial.
  auto dec_cover =
      (*extracted_cts_or)[0].Decrypt(routing_keys.private_key, routing_ctx);
  ASSERT_TRUE(dec_cover.ok()) << dec_cover.status();
  EXPECT_EQ(*dec_cover, Polynomial());

  // Routed entry decrypts and extracts exact "Hello".
  auto dec_routed =
      (*extracted_cts_or)[1].Decrypt(routing_keys.private_key, routing_ctx);
  ASSERT_TRUE(dec_routed.ok()) << dec_routed.status();

  auto extracted_msg_or =
      RoutingPolynomial::ExtractMessage(*dec_routed, p_bob);
  ASSERT_TRUE(extracted_msg_or.ok()) << extracted_msg_or.status();
  EXPECT_EQ(*extracted_msg_or, message);

  const auto recovered_coeffs = extracted_msg_or->Decode();
  ASSERT_EQ(static_cast<int>(recovered_coeffs.size()), RingParams::kDegree);
  EXPECT_EQ(recovered_coeffs[0], 72);   // 'H'
  EXPECT_EQ(recovered_coeffs[1], 101);  // 'e'
  EXPECT_EQ(recovered_coeffs[2], 108);  // 'l'
  EXPECT_EQ(recovered_coeffs[3], 108);  // 'l'
  EXPECT_EQ(recovered_coeffs[4], 111);  // 'o'
  for (size_t i = 5; i < recovered_coeffs.size(); ++i) {
    EXPECT_EQ(recovered_coeffs[i], 0);
  }

  // Also verify homomorphic extraction on the retrieved ciphertext matches.
  auto hom_extracted_or = RoutingPolynomial::HomomorphicExtractMessage(
      (*extracted_cts_or)[1], *enc_bob, routing_ctx);
  ASSERT_TRUE(hom_extracted_or.ok()) << hom_extracted_or.status();
  auto dec_hom_msg =
      hom_extracted_or->Decrypt(routing_keys.private_key, routing_ctx);
  ASSERT_TRUE(dec_hom_msg.ok()) << dec_hom_msg.status();
  EXPECT_EQ(*dec_hom_msg, message);
}

}  // namespace
}  // namespace f2chat
