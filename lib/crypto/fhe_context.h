// lib/crypto/fhe_context.h
//
// FHE crypto context management for blind polynomial routing.
//
// Wraps OpenFHE's BGV scheme to provide:
// - Crypto context initialization (ring parameters, security level)
// - Key pair generation (public/private keys)
// - Encryption/decryption of polynomial coefficients
// - Depth-0 operations (addition, subtraction, rotation)
//
// Key Properties:
// - BGV scheme for integer arithmetic (matches polynomial coefficients)
// - Ring dimension matched to PolynomialParams
// - Depth-0 operations only (no bootstrapping needed!)
//
// Author: bon-cdp (shakilflynn@gmail.com)
// Date: 2025-11-11

#ifndef F2CHAT_LIB_CRYPTO_FHE_CONTEXT_H_
#define F2CHAT_LIB_CRYPTO_FHE_CONTEXT_H_

#include <cstdint>
#include <memory>
#include <string>
#include <vector>
#include "lib/crypto/polynomial_params.h"
#include "absl/status/statusor.h"
#include "absl/status/status.h"

// OpenFHE headers for BGV scheme
#include "openfhe.h"

namespace f2chat {

// Real OpenFHE types for BGV scheme
using CryptoContext = lbcrypto::CryptoContext<lbcrypto::DCRTPoly>;
using Ciphertext = lbcrypto::Ciphertext<lbcrypto::DCRTPoly>;
using Plaintext = lbcrypto::Plaintext;
using PublicKey = lbcrypto::PublicKey<lbcrypto::DCRTPoly>;
using PrivateKey = lbcrypto::PrivateKey<lbcrypto::DCRTPoly>;
using KeyPair = lbcrypto::KeyPair<lbcrypto::DCRTPoly>;

// FHE key pair for a user (public key shared, private key device-held).
struct FHEKeyPair {
  PublicKey public_key;    // Shared with contacts (for encryption)
  PrivateKey private_key;  // Device-held only (for decryption)
};

// FHE crypto context manager.
//
// This class manages the OpenFHE crypto context and provides
// high-level operations for encrypting/decrypting polynomials.
//
// Thread Safety: Thread-safe after initialization (immutable context).
//
// Performance:
// - Encryption: O(n log n) where n = ring dimension
// - Decryption: O(n log n)
// - Homomorphic Add/Sub: O(n) (depth-0!)
// - Homomorphic Rotate: O(n log n) (depth-0!)
class FHEContext {
 public:
  // Creates FHE context with default parameters (multiplicative depth 0).
  //
  // Initializes OpenFHE BGV scheme with:
  // - Ring dimension: determined by OpenFHE for 128-bit security
  // - Batch size: RingParams::kDegree
  // - Modulus: matched to RingParams::kModulus
  // - Security level: 128-bit (HEStd_128_classic)
  // - Multiplicative depth: 0 (depth-0 operations only!)
  //
  // Returns:
  //   FHEContext instance ready for key generation and encryption
  //   Error if OpenFHE initialization fails
  //
  // Performance: ~10ms (one-time setup)
  static absl::StatusOr<FHEContext> Create();

  // Creates FHE context with the specified multiplicative depth.
  //
  // Args:
  //   multiplicative_depth: Non-negative multiplicative depth (0 for depth-0,
  //                         >= 1 for plaintext-ciphertext multiplication)
  //
  // Returns:
  //   FHEContext instance ready for key generation and encryption
  //   InvalidArgumentError if multiplicative_depth < 0
  //   InternalError if OpenFHE initialization fails
  static absl::StatusOr<FHEContext> CreateWithDepth(int multiplicative_depth);

  // Generates a new FHE key pair.
  //
  // Creates:
  // - Public key: For encryption by contacts
  // - Private key: For decryption (device-held only)
  // - Evaluation keys: For homomorphic operations (rotation, and multiplication
  //   when multiplicative_depth() > 0)
  //
  // Args:
  //   full_rotations: If true (or RingParams::kDegree <= 256), generates all
  //                   rotation keys ±1..±(kDegree-1). Otherwise generates
  //                   ±1..±(kNumCharacters-1) plus power-of-2 shifts < kDegree.
  //
  // Returns:
  //   FHEKeyPair with public/private keys
  //   Error if key generation fails
  //
  // Performance: ~50ms
  absl::StatusOr<FHEKeyPair> GenerateKeyPair(bool full_rotations = false) const;

  // Generates a lightweight key pair for PIR (skips rotation key generation).
  absl::StatusOr<FHEKeyPair> GeneratePIRKeyPair() const;

  // Encrypts polynomial coefficients.
  //
  // Encrypts a vector of integers (polynomial coefficients) using
  // the recipient's public key. Result is a ciphertext that can be
  // operated on homomorphically.
  //
  // Args:
  //   coefficients: Polynomial coefficients to encrypt
  //   public_key: Recipient's public key
  //
  // Returns:
  //   Ciphertext (encrypted polynomial)
  //   Error if encryption fails, coefficients is empty, or
  //   coefficients.size() > RingParams::kDegree
  //
  // Performance: O(n log n) where n = ring dimension
  absl::StatusOr<Ciphertext> Encrypt(
      const std::vector<int64_t>& coefficients,
      const PublicKey& public_key) const;

  // Decrypts polynomial coefficients.
  //
  // Decrypts a ciphertext using the private key, recovering the
  // original polynomial coefficients.
  //
  // Args:
  //   ciphertext: Encrypted polynomial
  //   private_key: Decryption key (device-held)
  //
  // Returns:
  //   Decrypted polynomial coefficients
  //   Error if decryption fails
  //
  // Performance: O(n log n)
  absl::StatusOr<std::vector<int64_t>> Decrypt(
      const Ciphertext& ciphertext,
      const PrivateKey& private_key) const;

  // Homomorphic operations (depth-0).

  // Homomorphic addition: Enc(a) + Enc(b) → Enc(a + b).
  //
  // Args:
  //   ct1: Encrypted polynomial a
  //   ct2: Encrypted polynomial b
  //
  // Returns:
  //   Encrypted sum Enc(a + b)
  //   Error if operation fails
  //
  // Performance: O(n), depth-0
  absl::StatusOr<Ciphertext> HomomorphicAdd(
      const Ciphertext& ct1,
      const Ciphertext& ct2) const;

  // Homomorphic subtraction: Enc(a) - Enc(b) → Enc(a - b).
  //
  // Args:
  //   ct1: Encrypted polynomial a
  //   ct2: Encrypted polynomial b
  //
  // Returns:
  //   Encrypted difference Enc(a - b)
  //   Error if operation fails
  //
  // Performance: O(n), depth-0
  absl::StatusOr<Ciphertext> HomomorphicSubtract(
      const Ciphertext& ct1,
      const Ciphertext& ct2) const;

  // Homomorphic scalar multiplication: k * Enc(a) → Enc(k * a).
  //
  // Multiplies encrypted polynomial by a plaintext scalar.
  //
  // Args:
  //   ciphertext: Encrypted polynomial a
  //   scalar: Plaintext scalar k
  //
  // Returns:
  //   Encrypted product Enc(k * a)
  //   Error if operation fails
  //
  // Performance: O(n), depth-0
  absl::StatusOr<Ciphertext> HomomorphicMultiplyScalar(
      const Ciphertext& ciphertext,
      int64_t scalar) const;

  // Homomorphic rotation: Enc(a) → Enc(rotated(a)).
  //
  // Rotates encrypted polynomial coefficients cyclically.
  // Requires rotation keys to be generated.
  //
  // Args:
  //   ciphertext: Encrypted polynomial
  //   positions: Number of positions to rotate
  //
  // Returns:
  //   Encrypted rotated polynomial
  //   Error if operation fails or rotation keys not generated
  //
  // Performance: O(n log n), depth-0
  absl::StatusOr<Ciphertext> HomomorphicRotate(
      const Ciphertext& ciphertext,
      int positions) const;

  // Plaintext-ciphertext homomorphic operations.

  // Homomorphic plaintext addition: Enc(a) + pt → Enc(a + pt).
  //
  // Args:
  //   ct: Encrypted polynomial a
  //   plaintext_slots: Plaintext slot values (size <= RingParams::kDegree)
  //
  // Returns:
  //   Encrypted sum Enc(a + pt)
  //   Error if operation fails, plaintext_slots is empty, or
  //   plaintext_slots.size() > RingParams::kDegree
  //
  // Performance: O(n), depth-0
  absl::StatusOr<Ciphertext> HomomorphicAddPlaintext(
      const Ciphertext& ct,
      const std::vector<int64_t>& plaintext_slots) const;

  // Homomorphic plaintext multiplication: Enc(a) * pt → Enc(a * pt) slot-wise.
  //
  // Requires multiplicative_depth() >= 1.
  //
  // Args:
  //   ct: Encrypted polynomial a
  //   plaintext_slots: Plaintext slot values (size <= RingParams::kDegree)
  //
  // Returns:
  //   Encrypted slot-wise product Enc(a * pt)
  //   FailedPreconditionError if multiplicative_depth() < 1
  //   Error if operation fails, plaintext_slots is empty, or
  //   plaintext_slots.size() > RingParams::kDegree
  //
  // Performance: O(n), depth-1
  absl::StatusOr<Ciphertext> HomomorphicMultiplyPlaintext(
      const Ciphertext& ct,
      const std::vector<int64_t>& plaintext_slots) const;

  // Full-slot raw packed operations (up to slot_capacity() == ring_dimension()).
  // Used by PIR to pack payloads across all available ring slots without
  // cyclic kDegree replication.
  absl::StatusOr<Ciphertext> EncryptRawSlots(
      const std::vector<int64_t>& slots,
      const PublicKey& public_key) const;
  absl::StatusOr<std::vector<int64_t>> DecryptRawSlots(
      const Ciphertext& ciphertext,
      const PrivateKey& private_key) const;
  absl::StatusOr<Ciphertext> HomomorphicMultiplyRawPlaintext(
      const Ciphertext& ct,
      const std::vector<int64_t>& slots) const;
  absl::StatusOr<Ciphertext> HomomorphicMultiplyCiphertexts(
      const Ciphertext& ct1,
      const Ciphertext& ct2) const;

  // Binary serialization helpers (using OpenFHE / cereal binary format).

  absl::StatusOr<std::string> SerializeCiphertext(const Ciphertext& ct) const;
  absl::StatusOr<Ciphertext> DeserializeCiphertext(
      const std::string& bytes) const;
  absl::StatusOr<std::string> SerializePublicKey(const PublicKey& pk) const;
  absl::StatusOr<PublicKey> DeserializePublicKey(
      const std::string& bytes) const;

  // Client-side only: serializes/deserializes PrivateKey (used for ephemeral
  // session key wrapping and encrypted local keystores; never called on server).
  absl::StatusOr<std::string> SerializePrivateKey(const PrivateKey& sk) const;
  absl::StatusOr<PrivateKey> DeserializePrivateKey(
      const std::string& bytes) const;

  // Accessors.

  CryptoContext crypto_context() const { return crypto_context_; }

  // Ring parameters.
  int ring_dimension() const;
  int slot_capacity() const { return ring_dimension(); }
  int64_t modulus() const;
  int batch_size() const { return RingParams::kDegree; }
  int multiplicative_depth() const { return multiplicative_depth_; }

 private:
  FHEContext(CryptoContext crypto_context, int multiplicative_depth);

  // OpenFHE crypto context (manages all FHE operations)
  CryptoContext crypto_context_;
  int multiplicative_depth_ = 0;
};

}  // namespace f2chat

#endif  // F2CHAT_LIB_CRYPTO_FHE_CONTEXT_H_
