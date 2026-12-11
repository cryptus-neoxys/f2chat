// test/network/pir_test.cc
//
// Unit tests for OpenFHE-native Depth-1 PIR client and server.

#include "lib/network/pir_client.h"
#include "lib/network/pir_server.h"

#include <cstdint>
#include <vector>

#include "absl/status/status.h"
#include "lib/crypto/encrypted_polynomial.h"
#include "lib/crypto/fhe_context.h"
#include "lib/crypto/polynomial.h"
#include "lib/crypto/polynomial_params.h"
#include "lib/network/encrypted_mailbox.h"
#include <gtest/gtest.h>

namespace f2chat {
namespace {

Polynomial MakeMessagePoly(int64_t seed) {
  std::vector<int64_t> coeffs(RingParams::kDegree);
  for (int i = 0; i < RingParams::kDegree; ++i) {
    coeffs[i] = (seed * 733 + i * 41 + 9) % RingParams::kModulus;
  }
  return Polynomial(coeffs);
}

TEST(PIRTest, GenerateQueryRequiresDepthOneAndValidBounds) {
  auto depth0_ctx_or = FHEContext::Create();
  ASSERT_TRUE(depth0_ctx_or.ok()) << depth0_ctx_or.status();
  auto depth0_keys_or = depth0_ctx_or->GenerateKeyPair();
  ASSERT_TRUE(depth0_keys_or.ok()) << depth0_keys_or.status();

  // Depth-0 context must be rejected.
  auto depth0_query = PIRClient::GenerateQuery(
      0, 4, depth0_keys_or->public_key, *depth0_ctx_or);
  EXPECT_FALSE(depth0_query.ok());
  EXPECT_EQ(depth0_query.status().code(),
            absl::StatusCode::kFailedPrecondition);

  auto pir_ctx_or = FHEContext::CreateWithDepth(1);
  ASSERT_TRUE(pir_ctx_or.ok()) << pir_ctx_or.status();
  const FHEContext& pir_ctx = *pir_ctx_or;
  auto pir_keys_or = pir_ctx.GenerateKeyPair();
  ASSERT_TRUE(pir_keys_or.ok()) << pir_keys_or.status();
  const FHEKeyPair& pir_keys = *pir_keys_or;

  // Invalid bounds / keys.
  EXPECT_EQ(PIRClient::GenerateQuery(0, 0, pir_keys.public_key, pir_ctx)
                .status()
                .code(),
            absl::StatusCode::kInvalidArgument);
  EXPECT_EQ(PIRClient::GenerateQuery(-1, 4, pir_keys.public_key, pir_ctx)
                .status()
                .code(),
            absl::StatusCode::kInvalidArgument);
  EXPECT_EQ(PIRClient::GenerateQuery(4, 4, pir_keys.public_key, pir_ctx)
                .status()
                .code(),
            absl::StatusCode::kInvalidArgument);
  EXPECT_EQ(PIRClient::GenerateQuery(0, 4, PublicKey{}, pir_ctx)
                .status()
                .code(),
            absl::StatusCode::kInvalidArgument);

  // Valid Depth-1 query: selector[2] == all 1s, all others == all 0s.
  constexpr int64_t kNumBuckets = 4;
  constexpr int64_t kTarget = 2;
  auto query_or =
      PIRClient::GenerateQuery(kTarget, kNumBuckets, pir_keys.public_key, pir_ctx);
  ASSERT_TRUE(query_or.ok()) << query_or.status();
  EXPECT_EQ(query_or->num_buckets, kNumBuckets);
  ASSERT_EQ(static_cast<int64_t>(query_or->selectors.size()), kNumBuckets);

  const Polynomial ones_poly(std::vector<int64_t>(RingParams::kDegree, 1));
  const Polynomial zero_poly;
  for (int64_t b = 0; b < kNumBuckets; ++b) {
    auto dec_or =
        query_or->selectors[static_cast<size_t>(b)].Decrypt(pir_keys.private_key, pir_ctx);
    ASSERT_TRUE(dec_or.ok()) << dec_or.status();
    EXPECT_EQ(*dec_or, (b == kTarget) ? ones_poly : zero_poly);
  }
}

TEST(PIRTest, ProcessQueryValidationAndEmptyStorage) {
  auto depth0_ctx_or = FHEContext::Create();
  ASSERT_TRUE(depth0_ctx_or.ok());
  auto pir_ctx_or = FHEContext::CreateWithDepth(1);
  ASSERT_TRUE(pir_ctx_or.ok());
  const FHEContext& pir_ctx = *pir_ctx_or;
  auto pir_keys_or = pir_ctx.GenerateKeyPair();
  ASSERT_TRUE(pir_keys_or.ok());

  auto storage_or = EncryptedMailboxStorage::Create(3);
  ASSERT_TRUE(storage_or.ok());
  const EncryptedMailboxStorage& storage = *storage_or;

  auto query_or =
      PIRClient::GenerateQuery(1, 3, pir_keys_or->public_key, pir_ctx);
  ASSERT_TRUE(query_or.ok());

  // Depth-0 server context rejected.
  EXPECT_EQ(PIRServer::ProcessQuery(*query_or, storage, *depth0_ctx_or)
                .status()
                .code(),
            absl::StatusCode::kFailedPrecondition);

  // Bucket count mismatch rejected.
  auto wrong_storage = EncryptedMailboxStorage::Create(4);
  ASSERT_TRUE(wrong_storage.ok());
  EXPECT_EQ(PIRServer::ProcessQuery(*query_or, *wrong_storage, pir_ctx)
                .status()
                .code(),
            absl::StatusCode::kInvalidArgument);

  // Mismatched selector vector size rejected.
  PIRQuery malformed = *query_or;
  malformed.selectors.pop_back();
  EXPECT_EQ(PIRServer::ProcessQuery(malformed, storage, pir_ctx)
                .status()
                .code(),
            absl::StatusCode::kInvalidArgument);

  // Empty storage returns empty response & zero extracted ciphertexts.
  auto resp_or = PIRServer::ProcessQuery(*query_or, storage, pir_ctx);
  ASSERT_TRUE(resp_or.ok()) << resp_or.status();
  EXPECT_TRUE(resp_or->encrypted_chunks.empty());

  auto cts_or = PIRClient::ExtractCiphertexts(
      *resp_or, pir_keys_or->private_key, pir_ctx, *depth0_ctx_or);
  ASSERT_TRUE(cts_or.ok()) << cts_or.status();
  EXPECT_TRUE(cts_or->empty());
}

TEST(PIRTest, MultiBucketMultiChunkRoundtripRecoversExactInnerCiphertexts) {
  auto routing_ctx_or = FHEContext::Create();
  ASSERT_TRUE(routing_ctx_or.ok()) << routing_ctx_or.status();
  const FHEContext& routing_ctx = *routing_ctx_or;
  auto routing_keys_or = routing_ctx.GenerateKeyPair();
  ASSERT_TRUE(routing_keys_or.ok()) << routing_keys_or.status();
  const FHEKeyPair& routing_keys = *routing_keys_or;

  auto pir_ctx_or = FHEContext::CreateWithDepth(1);
  ASSERT_TRUE(pir_ctx_or.ok()) << pir_ctx_or.status();
  const FHEContext& pir_ctx = *pir_ctx_or;
  auto pir_keys_or = pir_ctx.GenerateKeyPair();
  ASSERT_TRUE(pir_keys_or.ok()) << pir_keys_or.status();
  const FHEKeyPair& pir_keys = *pir_keys_or;

  constexpr int64_t kNumBuckets = 4;
  auto storage_or = EncryptedMailboxStorage::Create(kNumBuckets);
  ASSERT_TRUE(storage_or.ok());
  EncryptedMailboxStorage& storage = *storage_or;

  // Bucket 0: empty.
  // Bucket 1: 1 inner ciphertext.
  // Bucket 2: 2 inner ciphertexts (multi-entry, largest chunk count).
  // Bucket 3: 1 inner ciphertext.
  const Polynomial msg_b1 = MakeMessagePoly(11);
  const Polynomial msg_b2_0 = MakeMessagePoly(22);
  const Polynomial msg_b2_1 = MakeMessagePoly(33);
  const Polynomial msg_b3 = MakeMessagePoly(44);

  auto ct_b1 = EncryptedPolynomial::Encrypt(msg_b1, routing_keys.public_key, routing_ctx);
  auto ct_b2_0 = EncryptedPolynomial::Encrypt(msg_b2_0, routing_keys.public_key, routing_ctx);
  auto ct_b2_1 = EncryptedPolynomial::Encrypt(msg_b2_1, routing_keys.public_key, routing_ctx);
  auto ct_b3 = EncryptedPolynomial::Encrypt(msg_b3, routing_keys.public_key, routing_ctx);
  ASSERT_TRUE(ct_b1.ok() && ct_b2_0.ok() && ct_b2_1.ok() && ct_b3.ok());

  ASSERT_TRUE(storage.Store(1, *ct_b1, routing_ctx, 101).ok());
  ASSERT_TRUE(storage.Store(2, *ct_b2_0, routing_ctx, 201).ok());
  ASSERT_TRUE(storage.Store(2, *ct_b2_1, routing_ctx, 202).ok());
  ASSERT_TRUE(storage.Store(3, *ct_b3, routing_ctx, 301).ok());

  // 1. Query empty bucket 0 while other buckets are populated.
  {
    auto q0 = PIRClient::GenerateQuery(0, kNumBuckets, pir_keys.public_key, pir_ctx);
    ASSERT_TRUE(q0.ok());
    auto r0 = PIRServer::ProcessQuery(*q0, storage, pir_ctx);
    ASSERT_TRUE(r0.ok()) << r0.status();
    EXPECT_GT(r0->encrypted_chunks.size(), 1U);

    auto cts0 = PIRClient::ExtractCiphertexts(
        *r0, pir_keys.private_key, pir_ctx, routing_ctx);
    ASSERT_TRUE(cts0.ok()) << cts0.status();
    EXPECT_TRUE(cts0->empty());
  }

  // 2. Query single-entry bucket 1 (shorter than bucket 2, verifies padding).
  {
    auto q1 = PIRClient::GenerateQuery(1, kNumBuckets, pir_keys.public_key, pir_ctx);
    ASSERT_TRUE(q1.ok());
    auto r1 = PIRServer::ProcessQuery(*q1, storage, pir_ctx);
    ASSERT_TRUE(r1.ok()) << r1.status();
    EXPECT_GT(r1->encrypted_chunks.size(), 1U);

    auto entries1 = PIRClient::ExtractResponse(*r1, pir_keys.private_key, pir_ctx);
    ASSERT_TRUE(entries1.ok()) << entries1.status();
    ASSERT_EQ(entries1->size(), 1U);
    EXPECT_EQ((*entries1)[0].epoch, 101);

    auto cts1 = PIRClient::ExtractCiphertexts(
        *r1, pir_keys.private_key, pir_ctx, routing_ctx);
    ASSERT_TRUE(cts1.ok()) << cts1.status();
    ASSERT_EQ(cts1->size(), 1U);

    auto dec1 = (*cts1)[0].Decrypt(routing_keys.private_key, routing_ctx);
    ASSERT_TRUE(dec1.ok()) << dec1.status();
    EXPECT_EQ(*dec1, msg_b1);
  }

  // 3. Query multi-entry bucket 2 spanning many chunks.
  {
    auto q2 = PIRClient::GenerateQuery(2, kNumBuckets, pir_keys.public_key, pir_ctx);
    ASSERT_TRUE(q2.ok());
    auto r2 = PIRServer::ProcessQuery(*q2, storage, pir_ctx);
    ASSERT_TRUE(r2.ok()) << r2.status();
    EXPECT_GT(r2->encrypted_chunks.size(), 1U);

    auto entries2 = PIRClient::ExtractResponse(*r2, pir_keys.private_key, pir_ctx);
    ASSERT_TRUE(entries2.ok()) << entries2.status();
    ASSERT_EQ(entries2->size(), 2U);
    EXPECT_EQ((*entries2)[0].epoch, 201);
    EXPECT_EQ((*entries2)[1].epoch, 202);

    auto cts2 = PIRClient::ExtractCiphertexts(
        *r2, pir_keys.private_key, pir_ctx, routing_ctx);
    ASSERT_TRUE(cts2.ok()) << cts2.status();
    ASSERT_EQ(cts2->size(), 2U);

    auto dec2_0 = (*cts2)[0].Decrypt(routing_keys.private_key, routing_ctx);
    auto dec2_1 = (*cts2)[1].Decrypt(routing_keys.private_key, routing_ctx);
    ASSERT_TRUE(dec2_0.ok() && dec2_1.ok());
    EXPECT_EQ(*dec2_0, msg_b2_0);
    EXPECT_EQ(*dec2_1, msg_b2_1);
  }
}

TEST(PIRTest, ExtractResponseRejectsInvalidInputsAndFraming) {
  auto pir_ctx_or = FHEContext::CreateWithDepth(1);
  ASSERT_TRUE(pir_ctx_or.ok()) << pir_ctx_or.status();
  const FHEContext& pir_ctx = *pir_ctx_or;
  auto pir_keys_or = pir_ctx.GenerateKeyPair();
  ASSERT_TRUE(pir_keys_or.ok()) << pir_keys_or.status();
  const FHEKeyPair& pir_keys = *pir_keys_or;

  auto valid_chunk_or =
      EncryptedPolynomial::Encrypt(Polynomial(), pir_keys.public_key, pir_ctx);
  ASSERT_TRUE(valid_chunk_or.ok());

  // Negative num_buckets with chunks rejected.
  PIRResponse neg_resp;
  neg_resp.num_buckets = -1;
  neg_resp.encrypted_chunks.push_back(*valid_chunk_or);
  EXPECT_EQ(
      PIRClient::ExtractResponse(neg_resp, pir_keys.private_key, pir_ctx)
          .status()
          .code(),
      absl::StatusCode::kInvalidArgument);

  // Zero num_buckets with non-empty chunks rejected.
  PIRResponse zero_resp;
  zero_resp.num_buckets = 0;
  zero_resp.encrypted_chunks.push_back(*valid_chunk_or);
  EXPECT_EQ(
      PIRClient::ExtractResponse(zero_resp, pir_keys.private_key, pir_ctx)
          .status()
          .code(),
      absl::StatusCode::kInvalidArgument);

  // Null PrivateKey rejected.
  PIRResponse ok_shape_resp;
  ok_shape_resp.num_buckets = 1;
  ok_shape_resp.encrypted_chunks.push_back(*valid_chunk_or);
  EXPECT_EQ(PIRClient::ExtractResponse(ok_shape_resp, PrivateKey{}, pir_ctx)
                .status()
                .code(),
            absl::StatusCode::kInvalidArgument);

  // Out-of-range byte > 255 in decrypted chunk rejected.
  auto bad_byte_chunk_or = EncryptedPolynomial::Encrypt(
      Polynomial({256, 0, 0, 0}), pir_keys.public_key, pir_ctx);
  ASSERT_TRUE(bad_byte_chunk_or.ok());
  PIRResponse bad_byte_resp;
  bad_byte_resp.num_buckets = 1;
  bad_byte_resp.encrypted_chunks.push_back(*bad_byte_chunk_or);
  EXPECT_EQ(
      PIRClient::ExtractResponse(bad_byte_resp, pir_keys.private_key, pir_ctx)
          .status()
          .code(),
      absl::StatusCode::kInternal);

  // Truncated framing: header declares 1 entry of length 200 inside a single
  // 64-byte chunk (only 48 payload bytes available after the 16B header).
  std::vector<int64_t> truncated_slots(RingParams::kDegree, 0);
  truncated_slots[0] = 1;    // count = 1
  truncated_slots[12] = 200; // len = 200 > remaining bytes
  auto trunc_chunk_or = EncryptedPolynomial::Encrypt(
      Polynomial(truncated_slots), pir_keys.public_key, pir_ctx);
  ASSERT_TRUE(trunc_chunk_or.ok());
  PIRResponse trunc_resp;
  trunc_resp.num_buckets = 1;
  trunc_resp.encrypted_chunks.push_back(*trunc_chunk_or);
  EXPECT_EQ(
      PIRClient::ExtractResponse(trunc_resp, pir_keys.private_key, pir_ctx)
          .status()
          .code(),
      absl::StatusCode::kInvalidArgument);

  // Direct framing helper check for < 4 bytes.
  EXPECT_EQ(pir_encoding::DecodeBytesToMailboxEntries({1, 2, 3}).status().code(),
            absl::StatusCode::kInvalidArgument);
}

TEST(PIRTest, SingleBucketRoundtrip) {
  auto routing_ctx_or = FHEContext::Create();
  ASSERT_TRUE(routing_ctx_or.ok());
  const FHEContext& routing_ctx = *routing_ctx_or;
  auto routing_keys_or = routing_ctx.GenerateKeyPair();
  ASSERT_TRUE(routing_keys_or.ok());
  const FHEKeyPair& routing_keys = *routing_keys_or;

  auto pir_ctx_or = FHEContext::CreateWithDepth(1);
  ASSERT_TRUE(pir_ctx_or.ok());
  const FHEContext& pir_ctx = *pir_ctx_or;
  auto pir_keys_or = pir_ctx.GenerateKeyPair();
  ASSERT_TRUE(pir_keys_or.ok());
  const FHEKeyPair& pir_keys = *pir_keys_or;

  auto storage_or = EncryptedMailboxStorage::Create(1);
  ASSERT_TRUE(storage_or.ok());
  EncryptedMailboxStorage& storage = *storage_or;

  const Polynomial msg = MakeMessagePoly(77);
  auto ct_or =
      EncryptedPolynomial::Encrypt(msg, routing_keys.public_key, routing_ctx);
  ASSERT_TRUE(ct_or.ok());
  ASSERT_TRUE(storage.Store(0, *ct_or, routing_ctx, /*epoch=*/55).ok());

  auto query_or =
      PIRClient::GenerateQuery(0, 1, pir_keys.public_key, pir_ctx);
  ASSERT_TRUE(query_or.ok()) << query_or.status();
  EXPECT_EQ(query_or->num_buckets, 1);
  ASSERT_EQ(query_or->selectors.size(), 1U);

  auto resp_or = PIRServer::ProcessQuery(*query_or, storage, pir_ctx);
  ASSERT_TRUE(resp_or.ok()) << resp_or.status();
  EXPECT_EQ(resp_or->num_buckets, 1);

  auto entries_or =
      PIRClient::ExtractResponse(*resp_or, pir_keys.private_key, pir_ctx);
  ASSERT_TRUE(entries_or.ok()) << entries_or.status();
  ASSERT_EQ(entries_or->size(), 1U);
  EXPECT_EQ((*entries_or)[0].epoch, 55);

  auto cts_or = PIRClient::ExtractCiphertexts(
      *resp_or, pir_keys.private_key, pir_ctx, routing_ctx);
  ASSERT_TRUE(cts_or.ok()) << cts_or.status();
  ASSERT_EQ(cts_or->size(), 1U);

  auto dec_or = (*cts_or)[0].Decrypt(routing_keys.private_key, routing_ctx);
  ASSERT_TRUE(dec_or.ok());
  EXPECT_EQ(*dec_or, msg);
}

}  // namespace
}  // namespace f2chat
