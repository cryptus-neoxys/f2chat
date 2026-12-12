// lib/crypto/polynomial_identity.h
//
// Device-held polynomial identities for metadata privacy.
//
// Only the device knows the mapping: real_identity ↔ polynomial.
// Server sees polynomials only (cannot link to real identities).
//
// Key Properties:
// - Unlinkable: polynomial ID is cryptographically random
// - Rotatable: periodic rotation prevents tracking over time
// - Local-only mapping: contact names ↔ polynomial IDs
//
// Author: bon-cdp (shakilflynn@gmail.com)
// Date: 2025-11-11

#ifndef F2CHAT_LIB_CRYPTO_POLYNOMIAL_IDENTITY_H_
#define F2CHAT_LIB_CRYPTO_POLYNOMIAL_IDENTITY_H_

#include <cstdint>
#include <string>
#include <vector>
#include "lib/crypto/polynomial.h"
#include "absl/status/statusor.h"
#include "absl/status/status.h"
#include "absl/container/flat_hash_map.h"
#include "absl/time/time.h"

namespace f2chat {

// Polynomial identity for a user.
//
// Thread Safety: NOT thread-safe. Use external locking.
//
// Storage: Device-local encrypted keystore via PBKDF2-HMAC-SHA256 + AEAD.
class PolynomialIdentity {
 public:
  // Creates identity manager for a user.
  //
  // Generates a cryptographically random polynomial ID that is
  // unlinkable to the real identity.
  //
  // Args:
  //   real_identity: Phone number, email, or username (never sent to server)
  //   password: Device encryption password (for future local storage)
  //
  // Returns:
  //   PolynomialIdentity instance with fresh polynomial ID
  //   Error if real_identity is empty
  //
  // Performance: ~10ms (generates random polynomial)
  static constexpr uint32_t kDefaultKeystoreIterations = 600000;

  static absl::StatusOr<PolynomialIdentity> Create(
      const std::string& real_identity,
      const std::string& password);

  ~PolynomialIdentity();
  PolynomialIdentity(const PolynomialIdentity&);
  PolynomialIdentity& operator=(const PolynomialIdentity&);
  PolynomialIdentity(PolynomialIdentity&&) noexcept;
  PolynomialIdentity& operator=(PolynomialIdentity&&) noexcept;

  // Encrypts and atomically saves this identity, its contacts, and any
  // configured rotation seeds to |path| with 0600 permissions.
  absl::Status SaveEncrypted(
      const std::string& path,
      const std::string& password,
      uint32_t kdf_iterations = kDefaultKeystoreIterations) const;

  // Loads and authenticates an encrypted keystore from |path|.
  static absl::StatusOr<PolynomialIdentity> LoadEncrypted(
      const std::string& path,
      const std::string& password);

  // Stores or retrieves this client's epoch-rotating shared seed (device-local).
  absl::Status SetRotationSeed(const std::string& seed);
  const std::string& rotation_seed() const { return rotation_seed_; }
  bool has_rotation_seed() const { return !rotation_seed_.empty(); }

  // Stores, looks up, removes, or lists per-contact epoch-rotation seeds.
  absl::Status AddContactSeed(const std::string& contact_name,
                              const std::string& seed);
  absl::StatusOr<std::string> LookupContactSeed(
      const std::string& contact_name) const;
  absl::Status RemoveContactSeed(const std::string& contact_name);
  std::vector<std::string> ListContactSeeds() const;

  // Getters.

  const std::string& real_identity() const { return real_identity_; }
  const Polynomial& polynomial_id() const { return polynomial_id_; }

  absl::Time created_at() const { return created_at_; }

  // Rotates polynomial ID (for unlinkability over time).
  //
  // Generates a new cryptographically random polynomial ID.
  // Old ID is discarded (cannot be linked to new ID).
  //
  // Note: In production, would need cryptographic proof that
  // old/new IDs belong to same real identity (zero-knowledge proof).
  //
  // Returns:
  //   Success status
  //   Error if rotation fails
  //
  // Performance: ~10ms
  absl::Status RotatePolynomialID();

  // Contact management (device-local only).

  // Looks up contact's polynomial ID.
  //
  // Args:
  //   contact_name: Human-readable name (e.g., "Bob")
  //
  // Returns:
  //   Contact's polynomial ID
  //   Error if contact not found
  absl::StatusOr<Polynomial> LookupContactPolynomial(
      const std::string& contact_name) const;

  // Adds contact to local mapping.
  //
  // Args:
  //   contact_name: Human-readable name
  //   their_polynomial: Contact's polynomial ID (exchanged via QR, etc.)
  //
  // Returns:
  //   Success status
  //   Error if contact_name empty
  absl::Status AddContact(
      const std::string& contact_name,
      const Polynomial& their_polynomial);

  // Removes contact from local mapping.
  //
  // Args:
  //   contact_name: Name to remove
  //
  // Returns:
  //   Success status
  //   Error if contact not found
  absl::Status RemoveContact(const std::string& contact_name);

  // Lists all contacts.
  //
  // Returns:
  //   Vector of contact names
  std::vector<std::string> ListContacts() const;

 private:
  PolynomialIdentity(const std::string& real_identity,
                     const Polynomial& initial_polynomial,
                     absl::Time created_at = absl::Now());

  void ClearSensitiveSeeds();

  // Generates a cryptographically random polynomial ID.
  static Polynomial GenerateRandomPolynomial();

  std::string real_identity_;        // Never sent to server
  Polynomial polynomial_id_;         // Current unlinkable ID
  absl::Time created_at_;            // When ID was created/rotated

  // Contact mapping: name → polynomial (device-local only)
  absl::flat_hash_map<std::string, Polynomial> contacts_;

  // Optional epoch-rotation seeds (encrypted at rest, wiped on destruction).
  std::string rotation_seed_;
  absl::flat_hash_map<std::string, std::string> contact_seeds_;
};

// Epoch-based deterministic rotating polynomial identity (PRF-driven).
//
// Derives unlinkable per-epoch identities from a shared secret seed using
// HMAC-SHA256, supports clock-drift tolerance windows across adjacent epochs,
// and provides one-way forward ratcheting via SHA-256.
//
// Thread Safety: Immutable after construction (thread-safe).
class RotatingPolynomialIdentity {
 public:
  // Maximum clock-drift tolerance window (half-width in epochs) accepted by
  // GetAcceptedIdentities() to bound memory allocation.
  static constexpr int64_t kMaxToleranceEpochs = 100000;

  // Creates a rotating identity from a non-empty PRF seed.
  static absl::StatusOr<RotatingPolynomialIdentity> Create(
      const std::string& seed);

  // Deterministically derives the polynomial identity for |epoch| using
  // HMAC-SHA256(seed_, "f2chat-epoch:" + epoch + ":" + block).
  Polynomial GetIdentityForEpoch(int64_t epoch) const;

  // Returns accepted identities for [epoch - tolerance_epochs,
  // epoch + tolerance_epochs] to mitigate NTP clock drift.
  // Returns an empty vector if |tolerance_epochs| < 0, and clamps values
  // exceeding kMaxToleranceEpochs (100000).
  std::vector<Polynomial> GetAcceptedIdentities(
      int64_t epoch, int64_t tolerance_epochs = 1) const;

  // Forward-ratchets the seed: next_seed = SHA256("f2chat-ratchet:" + seed_).
  absl::StatusOr<RotatingPolynomialIdentity> Ratchet() const;

  // Computes the current discrete epoch from wall-clock time.
  // Defaults to a 1-second epoch duration if |epoch_duration| <= 0.
  static int64_t CurrentEpoch(absl::Duration epoch_duration);

  const std::string& seed() const { return seed_; }

 private:
  explicit RotatingPolynomialIdentity(std::string seed);

  std::string seed_;
};

}  // namespace f2chat

#endif  // F2CHAT_LIB_CRYPTO_POLYNOMIAL_IDENTITY_H_
