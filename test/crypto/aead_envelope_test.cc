// test/crypto/aead_envelope_test.cc

#include "lib/crypto/aead_envelope.h"

#include <cstdint>
#include <string>
#include <vector>

#include "absl/status/status.h"
#include "lib/crypto/sha256.h"
#include <gtest/gtest.h>

namespace f2chat {
namespace {

TEST(AeadEnvelopeTest, SealAndOpenRoundtrip) {
  auto key_or = AeadEnvelope::DeriveEpochKey("shared-contact-seed", 42);
  ASSERT_TRUE(key_or.ok()) << key_or.status();
  EXPECT_EQ(key_or->size(), 32U);

  const std::string plaintext = "Hello, blind routing over PIR!";
  const std::string aad = "epoch:42:mode:compact";

  auto sealed_or = AeadEnvelope::Seal(*key_or, plaintext, aad);
  ASSERT_TRUE(sealed_or.ok()) << sealed_or.status();
  EXPECT_EQ(sealed_or->size(), AeadEnvelope::kOverheadBytes + plaintext.size());

  auto opened_or = AeadEnvelope::Open(*key_or, *sealed_or, aad);
  ASSERT_TRUE(opened_or.ok()) << opened_or.status();
  EXPECT_EQ(*opened_or, plaintext);
}

TEST(AeadEnvelopeTest, RandomizedNoncesAndIntegrityRejections) {
  auto k1 = AeadEnvelope::DeriveEpochKey("seed-1", 10);
  auto k2 = AeadEnvelope::DeriveEpochKey("seed-1", 11);
  ASSERT_TRUE(k1.ok() && k2.ok());
  EXPECT_NE(*k1, *k2);

  const std::string msg = "Secret ephemeral sk capsule";
  auto s1 = AeadEnvelope::Seal(*k1, msg, "aad-1");
  auto s2 = AeadEnvelope::Seal(*k1, msg, "aad-1");
  ASSERT_TRUE(s1.ok() && s2.ok());
  EXPECT_NE(*s1, *s2);  // Distinct random nonces produce distinct envelopes.

  // Wrong key rejected.
  EXPECT_EQ(AeadEnvelope::Open(*k2, *s1, "aad-1").status().code(),
            absl::StatusCode::kPermissionDenied);

  // Wrong AAD rejected.
  EXPECT_EQ(AeadEnvelope::Open(*k1, *s1, "aad-2").status().code(),
            absl::StatusCode::kPermissionDenied);

  // Tampered ciphertext rejected.
  std::string tampered_ct = *s1;
  tampered_ct[AeadEnvelope::kMagicSize + AeadEnvelope::kNonceSize] ^= 0x01;
  EXPECT_EQ(AeadEnvelope::Open(*k1, tampered_ct, "aad-1").status().code(),
            absl::StatusCode::kPermissionDenied);

  // Tampered MAC rejected.
  std::string tampered_mac = *s1;
  tampered_mac.back() ^= 0x80;
  EXPECT_EQ(AeadEnvelope::Open(*k1, tampered_mac, "aad-1").status().code(),
            absl::StatusCode::kPermissionDenied);

  // Truncated / bad magic rejected.
  EXPECT_EQ(AeadEnvelope::Open(*k1, "short", "aad-1").status().code(),
            absl::StatusCode::kInvalidArgument);
  std::string bad_magic = *s1;
  bad_magic[0] = 'X';
  EXPECT_EQ(AeadEnvelope::Open(*k1, bad_magic, "aad-1").status().code(),
            absl::StatusCode::kInvalidArgument);
}

TEST(AeadEnvelopeTest, PackAndUnpackFrameRoundtrip) {
  const std::string header = "sealed-ephemeral-sk";
  const std::string payload = "serialized-routed-ciphertext";
  auto packed_or = AeadEnvelope::PackFrame(header, payload);
  ASSERT_TRUE(packed_or.ok());

  std::string out_h;
  std::string out_p;
  ASSERT_TRUE(AeadEnvelope::UnpackFrame(*packed_or, &out_h, &out_p).ok());
  EXPECT_EQ(out_h, header);
  EXPECT_EQ(out_p, payload);
}

TEST(AeadEnvelopeTest, Pbkdf2HmacSha256Rfc6070Vector) {
  // RFC 6070 / RFC 7914 Test Vector 1: P="password", S="salt", c=1, dkLen=32.
  const std::vector<uint8_t> salt = {'s', 'a', 'l', 't'};
  const std::vector<uint8_t> dk = Pbkdf2HmacSha256("password", salt, 1, 32);
  ASSERT_EQ(dk.size(), 32U);
  const std::vector<uint8_t> expected = {
      0x12, 0x0f, 0xb6, 0xcf, 0xfc, 0xf8, 0xb3, 0x2c,
      0x43, 0xe7, 0x22, 0x52, 0x56, 0xc4, 0xf8, 0x37,
      0xa8, 0x65, 0x48, 0xc9, 0x2c, 0xcc, 0x35, 0x48,
      0x08, 0x05, 0x98, 0x7c, 0xb7, 0x0b, 0xe1, 0x7b,
  };
  EXPECT_EQ(dk, expected);
}

}  // namespace
}  // namespace f2chat
