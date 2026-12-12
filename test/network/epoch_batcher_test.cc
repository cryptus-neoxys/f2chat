// test/network/epoch_batcher_test.cc

#include "lib/network/epoch_batcher.h"

#include <algorithm>
#include <cstdint>
#include <string>
#include <vector>

#include "absl/status/status.h"
#include "lib/crypto/aead_envelope.h"
#include "lib/crypto/encrypted_polynomial.h"
#include "lib/crypto/fhe_context.h"
#include "lib/crypto/polynomial.h"
#include "lib/network/encrypted_mailbox.h"
#include "lib/network/pir_client.h"
#include "lib/network/pir_server.h"
#include <gtest/gtest.h>

namespace f2chat {
namespace {

TEST(EpochBatcherTest, FlushEpochPadsBucketsUniformlyWithCoverFHE) {
  auto ctx_or = FHEContext::Create();
  ASSERT_TRUE(ctx_or.ok());
  const FHEContext& ctx = *ctx_or;
  auto keys_or = ctx.GenerateKeyPair();
  ASSERT_TRUE(keys_or.ok());
  const FHEKeyPair& keys = *keys_or;

  constexpr int64_t kNumBuckets = 4;
  constexpr size_t kMinPerBucket = 2;
  auto batcher_or = EpochDeliveryBatcher::Create(kNumBuckets, kMinPerBucket);
  ASSERT_TRUE(batcher_or.ok());
  EpochDeliveryBatcher& batcher = *batcher_or;

  const Polynomial msg({72, 101, 108, 108, 111});
  auto enc_msg = EncryptedPolynomial::Encrypt(msg, keys.public_key, ctx);
  ASSERT_TRUE(enc_msg.ok());
  ASSERT_TRUE(batcher.EnqueueFHE(2, *enc_msg, ctx).ok());
  EXPECT_EQ(batcher.PendingCount(), 1U);

  auto storage_or = EncryptedMailboxStorage::Create(kNumBuckets);
  ASSERT_TRUE(storage_or.ok());
  EncryptedMailboxStorage& storage = *storage_or;

  auto stats_or =
      batcher.FlushEpochFHE(/*epoch=*/10, storage, keys.public_key, ctx);
  ASSERT_TRUE(stats_or.ok()) << stats_or.status();
  EXPECT_EQ(stats_or->entries_per_bucket, 2U);
  EXPECT_EQ(stats_or->real_entries_flushed, 1U);
  EXPECT_EQ(stats_or->cover_entries_added, 7U);
  EXPECT_EQ(batcher.PendingCount(), 0U);

  for (int64_t b = 0; b < kNumBuckets; ++b) {
    auto entries_or = storage.GetBucketEntries(b);
    ASSERT_TRUE(entries_or.ok());
    EXPECT_EQ(entries_or->size(), 2U);
  }
}

TEST(EpochBatcherTest, FlushEpochCompactWithSingleChunkPIRRecovery) {
  auto pir_ctx_or = FHEContext::CreateWithDepth(1);
  ASSERT_TRUE(pir_ctx_or.ok());
  const FHEContext& pir_ctx = *pir_ctx_or;
  auto pir_keys_or = pir_ctx.GeneratePIRKeyPair();
  ASSERT_TRUE(pir_keys_or.ok());
  const FHEKeyPair& pir_keys = *pir_keys_or;

  constexpr int64_t kNumBuckets = 4;
  constexpr int64_t kEpoch = 77;
  auto batcher_or = EpochDeliveryBatcher::Create(kNumBuckets, 2);
  ASSERT_TRUE(batcher_or.ok());
  EpochDeliveryBatcher& batcher = *batcher_or;

  auto key_or = AeadEnvelope::DeriveEpochKey("bob-shared-seed", kEpoch);
  ASSERT_TRUE(key_or.ok());
  const std::string plaintext(32, 'B');
  auto sealed_or = AeadEnvelope::Seal(*key_or, plaintext, "compact");
  ASSERT_TRUE(sealed_or.ok());

  ASSERT_TRUE(batcher.EnqueueSerialized(1, *sealed_or).ok());

  auto storage_or = EncryptedMailboxStorage::Create(kNumBuckets);
  ASSERT_TRUE(storage_or.ok());
  EncryptedMailboxStorage& storage = *storage_or;

  auto stats_or = batcher.FlushEpochCompact(kEpoch, storage, plaintext.size());
  ASSERT_TRUE(stats_or.ok()) << stats_or.status();
  EXPECT_EQ(stats_or->entries_per_bucket, 2U);
  EXPECT_EQ(stats_or->cover_entries_added, 7U);

  auto query_or =
      PIRClient::GenerateQuery(1, kNumBuckets, pir_keys.public_key, pir_ctx);
  ASSERT_TRUE(query_or.ok());
  auto resp_or = PIRServer::ProcessQuery(*query_or, storage, pir_ctx);
  ASSERT_TRUE(resp_or.ok());
  // Compact ~84B envelopes fit in a SINGLE PIR ciphertext chunk!
  EXPECT_EQ(resp_or->encrypted_chunks.size(), 1U);

  auto entries_or =
      PIRClient::ExtractResponse(*resp_or, pir_keys.private_key, pir_ctx);
  ASSERT_TRUE(entries_or.ok());
  ASSERT_EQ(entries_or->size(), 2U);

  // One of the two shuffled entries authenticates & decrypts to `plaintext`.
  int recovered = 0;
  for (const auto& entry : *entries_or) {
    auto open_or =
        AeadEnvelope::Open(*key_or, entry.serialized_ciphertext, "compact");
    if (open_or.ok()) {
      EXPECT_EQ(*open_or, plaintext);
      ++recovered;
    }
  }
  EXPECT_EQ(recovered, 1);
}

}  // namespace
}  // namespace f2chat
