// test/crypto/polynomial_identity_test.cc
#include "lib/crypto/polynomial_identity.h"

#include <sys/stat.h>

#include <cstdio>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

#include "absl/status/status.h"
#include "absl/strings/str_cat.h"
#include <gtest/gtest.h>

namespace f2chat {
namespace {

TEST(PolynomialIdentityTest, CreateSuccess) {
  auto result = PolynomialIdentity::Create("alice@example.com", "password123");
  ASSERT_TRUE(result.ok()) << result.status();

  auto identity = std::move(result).value();

  EXPECT_EQ(identity.real_identity(), "alice@example.com");

  // Polynomial ID should be non-zero
  auto poly = identity.polynomial_id();
  auto coeffs = poly.Decode();

  bool has_nonzero = false;
  for (auto coeff : coeffs) {
    if (coeff != 0) {
      has_nonzero = true;
      break;
    }
  }
  EXPECT_TRUE(has_nonzero) << "Polynomial ID should be non-zero (random)";
}

TEST(PolynomialIdentityTest, CreateEmptyIdentityFails) {
  auto result = PolynomialIdentity::Create("", "password");

  EXPECT_FALSE(result.ok());
  EXPECT_EQ(result.status().code(), absl::StatusCode::kInvalidArgument);
}

TEST(PolynomialIdentityTest, CreateEmptyPasswordFails) {
  auto result = PolynomialIdentity::Create("alice", "");

  EXPECT_FALSE(result.ok());
  EXPECT_EQ(result.status().code(), absl::StatusCode::kInvalidArgument);
}

TEST(PolynomialIdentityTest, PolynomialIDIsUnlinkable) {
  auto identity1 = PolynomialIdentity::Create("alice", "pw").value();
  auto identity2 = PolynomialIdentity::Create("alice", "pw").value();

  // Same real identity, different polynomial IDs (unlinkable)
  EXPECT_NE(identity1.polynomial_id(), identity2.polynomial_id());
}

TEST(PolynomialIdentityTest, RotatePolynomialID) {
  auto identity = PolynomialIdentity::Create("alice", "pw").value();

  auto old_poly = identity.polynomial_id();

  ASSERT_TRUE(identity.RotatePolynomialID().ok());

  auto new_poly = identity.polynomial_id();

  // Old and new should be different (unlinkable)
  EXPECT_NE(old_poly, new_poly);
}

TEST(PolynomialIdentityTest, AddContact) {
  auto alice = PolynomialIdentity::Create("alice", "pw").value();
  auto bob = PolynomialIdentity::Create("bob", "pw").value();

  // Alice adds Bob's polynomial as contact
  ASSERT_TRUE(alice.AddContact("Bob", bob.polynomial_id()).ok());

  // Lookup should succeed
  auto lookup = alice.LookupContactPolynomial("Bob");
  ASSERT_TRUE(lookup.ok());

  EXPECT_EQ(lookup.value(), bob.polynomial_id());
}

TEST(PolynomialIdentityTest, AddContactEmptyNameFails) {
  auto alice = PolynomialIdentity::Create("alice", "pw").value();
  Polynomial dummy({1, 2, 3});

  auto result = alice.AddContact("", dummy);

  EXPECT_FALSE(result.ok());
  EXPECT_EQ(result.code(), absl::StatusCode::kInvalidArgument);
}

TEST(PolynomialIdentityTest, LookupContactNotFound) {
  auto alice = PolynomialIdentity::Create("alice", "pw").value();

  auto result = alice.LookupContactPolynomial("Bob");

  EXPECT_FALSE(result.ok());
  EXPECT_EQ(result.status().code(), absl::StatusCode::kNotFound);
}

TEST(PolynomialIdentityTest, RemoveContact) {
  auto alice = PolynomialIdentity::Create("alice", "pw").value();
  Polynomial bob_poly({1, 2, 3});

  ASSERT_TRUE(alice.AddContact("Bob", bob_poly).ok());

  // Should exist
  EXPECT_TRUE(alice.LookupContactPolynomial("Bob").ok());

  // Remove
  ASSERT_TRUE(alice.RemoveContact("Bob").ok());

  // Should not exist
  EXPECT_FALSE(alice.LookupContactPolynomial("Bob").ok());
}

TEST(PolynomialIdentityTest, RemoveContactNotFoundFails) {
  auto alice = PolynomialIdentity::Create("alice", "pw").value();

  auto result = alice.RemoveContact("Bob");

  EXPECT_FALSE(result.ok());
  EXPECT_EQ(result.code(), absl::StatusCode::kNotFound);
}

TEST(PolynomialIdentityTest, ListContacts) {
  auto alice = PolynomialIdentity::Create("alice", "pw").value();

  // Initially empty
  EXPECT_EQ(alice.ListContacts().size(), 0);

  // Add contacts
  ASSERT_TRUE(alice.AddContact("Bob", Polynomial({1})).ok());
  ASSERT_TRUE(alice.AddContact("Carol", Polynomial({2})).ok());
  ASSERT_TRUE(alice.AddContact("Dave", Polynomial({3})).ok());

  auto contacts = alice.ListContacts();
  EXPECT_EQ(contacts.size(), 3);

  // Should contain all names (order may vary)
  bool has_bob = false, has_carol = false, has_dave = false;
  for (const auto& name : contacts) {
    if (name == "Bob") has_bob = true;
    if (name == "Carol") has_carol = true;
    if (name == "Dave") has_dave = true;
  }

  EXPECT_TRUE(has_bob);
  EXPECT_TRUE(has_carol);
  EXPECT_TRUE(has_dave);
}

TEST(PolynomialIdentityTest, OverwriteContact) {
  auto alice = PolynomialIdentity::Create("alice", "pw").value();

  Polynomial poly1({1, 2, 3});
  Polynomial poly2({4, 5, 6});

  ASSERT_TRUE(alice.AddContact("Bob", poly1).ok());

  // Overwrite with new polynomial
  ASSERT_TRUE(alice.AddContact("Bob", poly2).ok());

  auto lookup = alice.LookupContactPolynomial("Bob");
  ASSERT_TRUE(lookup.ok());

  EXPECT_EQ(lookup.value(), poly2);
}

TEST(PolynomialIdentityTest, SaveAndLoadEncryptedKeystoreRoundtrip) {
  auto alice = PolynomialIdentity::Create("alice@example.com", "pw").value();
  Polynomial bob_poly({11, 22, 33});
  Polynomial carol_poly({44, 55, 66});
  ASSERT_TRUE(alice.AddContact("Bob", bob_poly).ok());
  ASSERT_TRUE(alice.AddContact("Carol", carol_poly).ok());
  ASSERT_TRUE(alice.SetRotationSeed("alice-self-rotation-seed").ok());
  ASSERT_TRUE(alice.AddContactSeed("Carol", "seed-carol").ok());
  ASSERT_TRUE(alice.AddContactSeed("Bob", "seed-bob").ok());

  const std::string ks_path =
      absl::StrCat(::testing::TempDir(), "/alice_keystore.f2ks");
  std::remove(ks_path.c_str());

  ASSERT_TRUE(
      alice.SaveEncrypted(ks_path, "keystore-secret-pass", /*kdf_iterations=*/1000)
          .ok());

  struct stat st {};
  ASSERT_EQ(::stat(ks_path.c_str(), &st), 0);
  EXPECT_EQ(st.st_mode & 0777, 0600);

  auto loaded_or =
      PolynomialIdentity::LoadEncrypted(ks_path, "keystore-secret-pass");
  ASSERT_TRUE(loaded_or.ok()) << loaded_or.status();
  const auto& loaded = *loaded_or;

  EXPECT_EQ(loaded.real_identity(), "alice@example.com");
  EXPECT_EQ(loaded.polynomial_id(), alice.polynomial_id());
  EXPECT_TRUE(loaded.has_rotation_seed());
  EXPECT_EQ(loaded.rotation_seed(), "alice-self-rotation-seed");

  EXPECT_EQ(loaded.LookupContactPolynomial("Bob").value(), bob_poly);
  EXPECT_EQ(loaded.LookupContactPolynomial("Carol").value(), carol_poly);
  EXPECT_EQ(loaded.ListContactSeeds(),
            (std::vector<std::string>{"Bob", "Carol"}));
  EXPECT_EQ(loaded.LookupContactSeed("Bob").value(), "seed-bob");
  EXPECT_EQ(loaded.LookupContactSeed("Carol").value(), "seed-carol");

  // Re-saving overwrites atomically cleanly.
  ASSERT_TRUE(alice.RotatePolynomialID().ok());
  ASSERT_TRUE(
      alice.SaveEncrypted(ks_path, "new-pass", /*kdf_iterations=*/1000).ok());
  auto reloaded = PolynomialIdentity::LoadEncrypted(ks_path, "new-pass");
  ASSERT_TRUE(reloaded.ok()) << reloaded.status();
  EXPECT_EQ(reloaded->polynomial_id(), alice.polynomial_id());

  std::remove(ks_path.c_str());
}

TEST(PolynomialIdentityTest, LoadEncryptedRejectsWrongPassword) {
  auto alice = PolynomialIdentity::Create("alice@example.com", "pw").value();
  const std::string ks_path =
      absl::StrCat(::testing::TempDir(), "/wrong_pw.f2ks");
  std::remove(ks_path.c_str());

  ASSERT_TRUE(alice.SaveEncrypted(ks_path, "correct-password", 1000).ok());

  auto wrong = PolynomialIdentity::LoadEncrypted(ks_path, "wrong-password");
  EXPECT_FALSE(wrong.ok());
  EXPECT_EQ(wrong.status().code(), absl::StatusCode::kPermissionDenied);

  std::remove(ks_path.c_str());
}

TEST(PolynomialIdentityTest, LoadEncryptedRejectsTamperedOrTruncatedFiles) {
  auto alice = PolynomialIdentity::Create("alice@example.com", "pw").value();
  const std::string ks_path =
      absl::StrCat(::testing::TempDir(), "/tamper.f2ks");
  std::remove(ks_path.c_str());

  ASSERT_TRUE(alice.SaveEncrypted(ks_path, "secret-pw", 1000).ok());

  std::ifstream in(ks_path, std::ios::binary);
  std::string raw((std::istreambuf_iterator<char>(in)),
                  std::istreambuf_iterator<char>());
  in.close();
  ASSERT_GT(raw.size(), 60u);

  // Tamper salt byte (AAD header tampering).
  {
    std::string bad_header = raw;
    bad_header[12] ^= 0x01;
    std::ofstream out(ks_path, std::ios::binary | std::ios::trunc);
    out.write(bad_header.data(), static_cast<std::streamsize>(bad_header.size()));
    out.close();
    auto res = PolynomialIdentity::LoadEncrypted(ks_path, "secret-pw");
    EXPECT_FALSE(res.ok());
    EXPECT_EQ(res.status().code(), absl::StatusCode::kPermissionDenied);
  }

  // Tamper ciphertext/tag byte.
  {
    std::string bad_body = raw;
    bad_body.back() ^= 0x80;
    std::ofstream out(ks_path, std::ios::binary | std::ios::trunc);
    out.write(bad_body.data(), static_cast<std::streamsize>(bad_body.size()));
    out.close();
    auto res = PolynomialIdentity::LoadEncrypted(ks_path, "secret-pw");
    EXPECT_FALSE(res.ok());
    EXPECT_EQ(res.status().code(), absl::StatusCode::kPermissionDenied);
  }

  // Truncated file.
  {
    std::string truncated = raw.substr(0, 30);
    std::ofstream out(ks_path, std::ios::binary | std::ios::trunc);
    out.write(truncated.data(), static_cast<std::streamsize>(truncated.size()));
    out.close();
    auto res = PolynomialIdentity::LoadEncrypted(ks_path, "secret-pw");
    EXPECT_FALSE(res.ok());
    EXPECT_EQ(res.status().code(), absl::StatusCode::kInvalidArgument);
  }

  std::remove(ks_path.c_str());
  auto missing = PolynomialIdentity::LoadEncrypted(ks_path, "secret-pw");
  EXPECT_FALSE(missing.ok());
  EXPECT_EQ(missing.status().code(), absl::StatusCode::kNotFound);
}

TEST(PolynomialIdentityTest, KeystoreAndSeedValidation) {
  auto alice = PolynomialIdentity::Create("alice", "pw").value();
  EXPECT_EQ(alice.SaveEncrypted("", "pw", 1000).code(),
            absl::StatusCode::kInvalidArgument);
  EXPECT_EQ(alice.SaveEncrypted("/tmp/unused.f2ks", "", 1000).code(),
            absl::StatusCode::kInvalidArgument);
  EXPECT_EQ(alice.SaveEncrypted("/tmp/unused.f2ks", "pw", 0).code(),
            absl::StatusCode::kInvalidArgument);

  EXPECT_EQ(alice.SetRotationSeed("").code(),
            absl::StatusCode::kInvalidArgument);
  EXPECT_EQ(alice.AddContactSeed("", "s").code(),
            absl::StatusCode::kInvalidArgument);
  EXPECT_EQ(alice.AddContactSeed("Bob", "").code(),
            absl::StatusCode::kInvalidArgument);
  EXPECT_EQ(alice.RemoveContactSeed("Missing").code(),
            absl::StatusCode::kNotFound);

  ASSERT_TRUE(alice.AddContactSeed("Bob", "seed1").ok());
  ASSERT_TRUE(alice.RemoveContactSeed("Bob").ok());
  EXPECT_FALSE(alice.LookupContactSeed("Bob").ok());
}

}  // namespace
}  // namespace f2chat
