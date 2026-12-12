// lib/crypto/fhe_context.cc
//
// Implementation of FHE crypto context management.

#include "lib/crypto/fhe_context.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include "absl/strings/str_format.h"
#include "ciphertext-ser.h"
#include "cryptocontext-ser.h"
#include "key/key-ser.h"
#include "scheme/bgvrns/bgvrns-ser.h"

namespace f2chat {

namespace {

template <typename T>
absl::StatusOr<std::string> SerializeBinaryObject(
    const T& obj,
    const CryptoContext& crypto_context,
    const char* label) {
  if (!crypto_context) {
    return absl::FailedPreconditionError("Crypto context not initialized");
  }
  if (!obj) {
    return absl::InvalidArgumentError(absl::StrFormat("%s is null", label));
  }
  try {
    std::ostringstream oss(std::ios::out | std::ios::binary);
    lbcrypto::Serial::Serialize(obj, oss, lbcrypto::SerType::BINARY);
    return oss.str();
  } catch (const std::exception& e) {
    return absl::InternalError(
        absl::StrFormat("Failed to serialize %s: %s", label, e.what()));
  }
}

template <typename T>
absl::StatusOr<T> DeserializeBinaryObject(
    const std::string& bytes,
    const CryptoContext& crypto_context,
    const char* label) {
  if (!crypto_context) {
    return absl::FailedPreconditionError("Crypto context not initialized");
  }
  if (bytes.empty()) {
    return absl::InvalidArgumentError(
        absl::StrFormat("Serialized %s bytes cannot be empty", label));
  }
  try {
    std::istringstream iss(bytes, std::ios::in | std::ios::binary);
    T obj;
    lbcrypto::Serial::Deserialize(obj, iss, lbcrypto::SerType::BINARY);
    if (!obj) {
      return absl::InternalError(
          absl::StrFormat("Deserialized %s is null", label));
    }
    return obj;
  } catch (const std::exception& e) {
    return absl::InternalError(
        absl::StrFormat("Failed to deserialize %s: %s", label, e.what()));
  }
}

// Expands a degree-N vector across the ring's packed SIMD slots so that
// OpenFHE's cyclic half-ring automorphisms wrap modulo RingParams::kDegree.
std::vector<int64_t> ExpandToRingSlots(const std::vector<int64_t>& values,
                                       const CryptoContext& crypto_context) {
  const size_t deg = static_cast<size_t>(RingParams::kDegree);
  std::vector<int64_t> block(deg, 0);
  const size_t copy_len = std::min(deg, values.size());
  for (size_t i = 0; i < copy_len; ++i) {
    block[i] = values[i];
  }

  const size_t ring_dim =
      crypto_context ? static_cast<size_t>(crypto_context->GetRingDimension())
                     : 0;
  // In power-of-2 cyclotomic BGV, PackedEncoding splits slots into two halves
  // of size ring_dim / 2. Replicating across all ring_dim slots makes
  // EvalRotate wrap cleanly modulo kDegree whenever (ring_dim / 2) % deg == 0.
  if (ring_dim >= 2 * deg && ((ring_dim / 2) % deg == 0)) {
    std::vector<int64_t> expanded(ring_dim);
    for (size_t i = 0; i < ring_dim; ++i) {
      expanded[i] = block[i % deg];
    }
    return expanded;
  }
  return block;
}

}  // namespace

// Static factory methods
absl::StatusOr<FHEContext> FHEContext::Create() {
  return CreateWithDepth(0);
}

absl::StatusOr<FHEContext> FHEContext::CreateWithDepth(
    int multiplicative_depth) {
  if (multiplicative_depth < 0) {
    return absl::InvalidArgumentError(absl::StrFormat(
        "Multiplicative depth must be non-negative, got %d",
        multiplicative_depth));
  }

  try {
    lbcrypto::CCParams<lbcrypto::CryptoContextBGVRNS> parameters;
    parameters.SetMultiplicativeDepth(multiplicative_depth);
    parameters.SetPlaintextModulus(RingParams::kModulus);
    parameters.SetBatchSize(RingParams::kDegree);
    parameters.SetSecurityLevel(lbcrypto::HEStd_128_classic);

    CryptoContext cc = lbcrypto::GenCryptoContext(parameters);
    const uint32_t min_ring_dim =
        static_cast<uint32_t>(RingParams::kDegree) * 2U;
    if (cc && cc->GetRingDimension() < min_ring_dim) {
      // BGV PackedEncoding rotates each half-ring of size ring_dim / 2; bump
      // ring_dim upward so (ring_dim / 2) >= kDegree and EvalRotate wraps mod
      // kDegree across every slot.
      uint32_t target_ring_dim = cc->GetRingDimension();
      while (target_ring_dim < min_ring_dim) {
        target_ring_dim *= 2U;
      }
      parameters.SetRingDim(target_ring_dim);
      cc = lbcrypto::GenCryptoContext(parameters);
    }

    cc->Enable(lbcrypto::PKE);
    cc->Enable(lbcrypto::KEYSWITCH);
    cc->Enable(lbcrypto::LEVELEDSHE);

    return FHEContext(std::move(cc), multiplicative_depth);
  } catch (const std::exception& e) {
    return absl::InternalError(
        absl::StrFormat("Failed to create FHE context: %s", e.what()));
  }
}

absl::StatusOr<FHEKeyPair> FHEContext::GenerateKeyPair(
    bool full_rotations) const {
  if (!crypto_context_) {
    return absl::FailedPreconditionError("Crypto context not initialized");
  }

  try {
    KeyPair kp = crypto_context_->KeyGen();

    if (multiplicative_depth_ > 0) {
      crypto_context_->EvalMultKeyGen(kp.secretKey);
    }

    std::vector<int32_t> rotations;
    if (full_rotations || RingParams::kDegree <= 256) {
      rotations.reserve(2 * (RingParams::kDegree - 1));
      for (int i = 1; i < RingParams::kDegree; ++i) {
        rotations.push_back(i);
        rotations.push_back(-i);
      }
    } else {
      for (int i = 1; i < RingParams::kNumCharacters; ++i) {
        rotations.push_back(i);
        rotations.push_back(-i);
      }
      for (int shift = 1; shift < RingParams::kDegree; shift <<= 1) {
        if (shift >= RingParams::kNumCharacters) {
          rotations.push_back(shift);
          rotations.push_back(-shift);
        }
      }
    }
    if (!rotations.empty()) {
      crypto_context_->EvalRotateKeyGen(kp.secretKey, rotations);
    }

    return FHEKeyPair{kp.publicKey, kp.secretKey};
  } catch (const std::exception& e) {
    return absl::InternalError(
        absl::StrFormat("Failed to generate key pair: %s", e.what()));
  }
}

absl::StatusOr<FHEKeyPair> FHEContext::GeneratePIRKeyPair() const {
  if (!crypto_context_) {
    return absl::FailedPreconditionError("Crypto context not initialized");
  }

  try {
    KeyPair kp = crypto_context_->KeyGen();
    if (multiplicative_depth_ > 0) {
      crypto_context_->EvalMultKeyGen(kp.secretKey);
    }
    return FHEKeyPair{kp.publicKey, kp.secretKey};
  } catch (const std::exception& e) {
    return absl::InternalError(
        absl::StrFormat("Failed to generate PIR key pair: %s", e.what()));
  }
}

absl::StatusOr<Ciphertext> FHEContext::Encrypt(
    const std::vector<int64_t>& coefficients,
    const PublicKey& public_key) const {
  if (!crypto_context_) {
    return absl::FailedPreconditionError("Crypto context not initialized");
  }
  if (!public_key) {
    return absl::InvalidArgumentError("Public key is null");
  }
  if (coefficients.empty()) {
    return absl::InvalidArgumentError("Coefficients cannot be empty");
  }
  if (coefficients.size() > static_cast<size_t>(RingParams::kDegree)) {
    return absl::InvalidArgumentError(absl::StrFormat(
        "Too many coefficients: %zu (max: %d)",
        coefficients.size(), RingParams::kDegree));
  }

  try {
    // Replicate across cyclotomic ring slots so rotations wrap mod kDegree.
    const std::vector<int64_t> packed_slots =
        ExpandToRingSlots(coefficients, crypto_context_);
    Plaintext pt = crypto_context_->MakePackedPlaintext(packed_slots);
    
    // Encrypt using the public key
    Ciphertext ct = crypto_context_->Encrypt(public_key, pt);
    
    return ct;
  } catch (const std::exception& e) {
    return absl::InternalError(
        absl::StrFormat("Encryption failed: %s", e.what()));
  }
}

absl::StatusOr<std::vector<int64_t>> FHEContext::Decrypt(
    const Ciphertext& ciphertext,
    const PrivateKey& private_key) const {
  if (!crypto_context_) {
    return absl::FailedPreconditionError("Crypto context not initialized");
  }
  if (!ciphertext || !private_key) {
    return absl::InvalidArgumentError("Ciphertext or private key is null");
  }

  try {
    Plaintext pt;
    const lbcrypto::DecryptResult dec_res =
        crypto_context_->Decrypt(private_key, ciphertext, &pt);
    if (!pt || !dec_res.isValid) {
      return absl::InternalError(
          "Decryption failed: invalid plaintext or decrypt result");
    }

    // Get the packed values - these are the polynomial coefficients
    std::vector<int64_t> result = pt->GetPackedValue();
    
    // Resize to match our expected degree
    if (result.size() > static_cast<size_t>(RingParams::kDegree)) {
      result.resize(RingParams::kDegree);
    }
    
    return result;
  } catch (const std::exception& e) {
    return absl::InternalError(
        absl::StrFormat("Decryption failed: %s", e.what()));
  }
}

// Homomorphic operations

absl::StatusOr<Ciphertext> FHEContext::HomomorphicAdd(
    const Ciphertext& ct1,
    const Ciphertext& ct2) const {
  if (!crypto_context_) {
    return absl::FailedPreconditionError("Crypto context not initialized");
  }
  if (!ct1 || !ct2) {
    return absl::InvalidArgumentError("Input ciphertext is null");
  }

  try {
    // Homomorphic addition - depth-0 operation!
    Ciphertext result = crypto_context_->EvalAdd(ct1, ct2);
    return result;
  } catch (const std::exception& e) {
    return absl::InternalError(
        absl::StrFormat("Homomorphic addition failed: %s", e.what()));
  }
}

absl::StatusOr<Ciphertext> FHEContext::HomomorphicSubtract(
    const Ciphertext& ct1,
    const Ciphertext& ct2) const {
  if (!crypto_context_) {
    return absl::FailedPreconditionError("Crypto context not initialized");
  }
  if (!ct1 || !ct2) {
    return absl::InvalidArgumentError("Input ciphertext is null");
  }

  try {
    // Homomorphic subtraction - depth-0 operation!
    Ciphertext result = crypto_context_->EvalSub(ct1, ct2);
    return result;
  } catch (const std::exception& e) {
    return absl::InternalError(
        absl::StrFormat("Homomorphic subtraction failed: %s", e.what()));
  }
}

// Since this is depth-0 BGV (no multiplicative depth available),
// true homomorphic multiplication (EvalMult) isn't possible without consuming depth.
// For depth-0 BGV, we use repeated addition via binary decomposition.
absl::StatusOr<Ciphertext> FHEContext::HomomorphicMultiplyScalar(
    const Ciphertext& ciphertext,
    int64_t scalar) const {
  if (!crypto_context_) {
    return absl::FailedPreconditionError("Crypto context not initialized");
  }
  if (!ciphertext) {
    return absl::InvalidArgumentError("Ciphertext is null");
  }

  try {
    // Reduce scalar mod RingParams::kModulus into balanced [-(p-1)/2, (p-1)/2].
    // Eliminates INT64_MIN negation UB and halves additions for large values.
    const int64_t p = RingParams::kModulus;
    int64_t r = ((scalar % p) + p) % p;
    if (r > p / 2) {
      r -= p;
    }

    if (r == 0) {
      return crypto_context_->EvalAdd(
          ciphertext, crypto_context_->EvalNegate(ciphertext));
    }

    if (r == 1) {
      return ciphertext;
    }

    const bool negate = r < 0;
    int64_t abs_scalar = negate ? -r : r;

    // Binary method for efficiency: O(log p) additions instead of O(p).
    Ciphertext result = ciphertext;
    Ciphertext accumulator = ciphertext;
    abs_scalar--;  // One copy is already in result.

    while (abs_scalar > 0) {
      if (abs_scalar & 1) {
        result = crypto_context_->EvalAdd(result, accumulator);
      }
      abs_scalar >>= 1;
      if (abs_scalar > 0) {
        accumulator = crypto_context_->EvalAdd(accumulator, accumulator);
      }
    }

    if (negate) {
      result = crypto_context_->EvalNegate(result);
    }

    return result;
  } catch (const std::exception& e) {
    return absl::InternalError(
        absl::StrFormat("Homomorphic scalar multiplication failed: %s", e.what()));
  }
}

absl::StatusOr<Ciphertext> FHEContext::HomomorphicRotate(
    const Ciphertext& ciphertext,
    int positions) const {
  if (!crypto_context_) {
    return absl::FailedPreconditionError("Crypto context not initialized");
  }
  if (!ciphertext) {
    return absl::InvalidArgumentError("Ciphertext is null");
  }

  try {
    // Homomorphic rotation - depth-0 operation!
    // Uses automorphisms, not multiplications
    Ciphertext result = crypto_context_->EvalRotate(ciphertext, positions);
    return result;
  } catch (const std::exception& e) {
    return absl::InternalError(
        absl::StrFormat("Homomorphic rotation failed: %s", e.what()));
  }
}

absl::StatusOr<Ciphertext> FHEContext::HomomorphicAddPlaintext(
    const Ciphertext& ct,
    const std::vector<int64_t>& plaintext_slots) const {
  if (!crypto_context_) {
    return absl::FailedPreconditionError("Crypto context not initialized");
  }
  if (!ct) {
    return absl::InvalidArgumentError("Ciphertext is null");
  }
  if (plaintext_slots.empty()) {
    return absl::InvalidArgumentError("Plaintext slots cannot be empty");
  }
  if (plaintext_slots.size() > static_cast<size_t>(RingParams::kDegree)) {
    return absl::InvalidArgumentError(absl::StrFormat(
        "Too many plaintext slots: %zu (max: %d)",
        plaintext_slots.size(), RingParams::kDegree));
  }

  try {
    const std::vector<int64_t> packed_slots =
        ExpandToRingSlots(plaintext_slots, crypto_context_);
    Plaintext pt = crypto_context_->MakePackedPlaintext(packed_slots);
    return crypto_context_->EvalAdd(ct, pt);
  } catch (const std::exception& e) {
    return absl::InternalError(
        absl::StrFormat("Homomorphic plaintext addition failed: %s", e.what()));
  }
}

absl::StatusOr<Ciphertext> FHEContext::HomomorphicMultiplyPlaintext(
    const Ciphertext& ct,
    const std::vector<int64_t>& plaintext_slots) const {
  if (!crypto_context_) {
    return absl::FailedPreconditionError("Crypto context not initialized");
  }
  if (multiplicative_depth_ < 1) {
    return absl::FailedPreconditionError(
        "HomomorphicMultiplyPlaintext requires multiplicative_depth >= 1");
  }
  if (!ct) {
    return absl::InvalidArgumentError("Ciphertext is null");
  }
  if (plaintext_slots.empty()) {
    return absl::InvalidArgumentError("Plaintext slots cannot be empty");
  }
  if (plaintext_slots.size() > static_cast<size_t>(RingParams::kDegree)) {
    return absl::InvalidArgumentError(absl::StrFormat(
        "Too many plaintext slots: %zu (max: %d)",
        plaintext_slots.size(), RingParams::kDegree));
  }

  try {
    const std::vector<int64_t> packed_slots =
        ExpandToRingSlots(plaintext_slots, crypto_context_);
    Plaintext pt = crypto_context_->MakePackedPlaintext(packed_slots);
    return crypto_context_->EvalMult(ct, pt);
  } catch (const std::exception& e) {
    return absl::InternalError(absl::StrFormat(
        "Homomorphic plaintext multiplication failed: %s", e.what()));
  }
}

absl::StatusOr<Ciphertext> FHEContext::EncryptRawSlots(
    const std::vector<int64_t>& slots,
    const PublicKey& public_key) const {
  if (!crypto_context_) {
    return absl::FailedPreconditionError("Crypto context not initialized");
  }
  if (!public_key) {
    return absl::InvalidArgumentError("Public key is null");
  }
  if (slots.empty()) {
    return absl::InvalidArgumentError("Slots cannot be empty");
  }
  const size_t cap = static_cast<size_t>(slot_capacity());
  if (slots.size() > cap) {
    return absl::InvalidArgumentError(absl::StrFormat(
        "Too many raw slots: %zu (max: %zu)", slots.size(), cap));
  }

  try {
    Plaintext pt = crypto_context_->MakePackedPlaintext(slots);
    return crypto_context_->Encrypt(public_key, pt);
  } catch (const std::exception& e) {
    return absl::InternalError(
        absl::StrFormat("Raw slot encryption failed: %s", e.what()));
  }
}

absl::StatusOr<std::vector<int64_t>> FHEContext::DecryptRawSlots(
    const Ciphertext& ciphertext,
    const PrivateKey& private_key) const {
  if (!crypto_context_) {
    return absl::FailedPreconditionError("Crypto context not initialized");
  }
  if (!ciphertext || !private_key) {
    return absl::InvalidArgumentError("Ciphertext or private key is null");
  }

  try {
    Plaintext pt;
    const lbcrypto::DecryptResult dec_res =
        crypto_context_->Decrypt(private_key, ciphertext, &pt);
    if (!pt || !dec_res.isValid) {
      return absl::InternalError(
          "Raw slot decryption failed: invalid plaintext or decrypt result");
    }

    std::vector<int64_t> result = pt->GetPackedValue();
    const size_t cap = static_cast<size_t>(slot_capacity());
    if (result.size() > cap) {
      result.resize(cap);
    }
    return result;
  } catch (const std::exception& e) {
    return absl::InternalError(
        absl::StrFormat("Raw slot decryption failed: %s", e.what()));
  }
}

absl::StatusOr<Ciphertext> FHEContext::HomomorphicMultiplyRawPlaintext(
    const Ciphertext& ct,
    const std::vector<int64_t>& slots) const {
  if (!crypto_context_) {
    return absl::FailedPreconditionError("Crypto context not initialized");
  }
  if (multiplicative_depth_ < 1) {
    return absl::FailedPreconditionError(
        "HomomorphicMultiplyRawPlaintext requires multiplicative_depth >= 1");
  }
  if (!ct) {
    return absl::InvalidArgumentError("Ciphertext is null");
  }
  if (slots.empty()) {
    return absl::InvalidArgumentError("Raw slots cannot be empty");
  }
  const size_t cap = static_cast<size_t>(slot_capacity());
  if (slots.size() > cap) {
    return absl::InvalidArgumentError(absl::StrFormat(
        "Too many raw slots: %zu (max: %zu)", slots.size(), cap));
  }

  try {
    Plaintext pt = crypto_context_->MakePackedPlaintext(slots);
    return crypto_context_->EvalMult(ct, pt);
  } catch (const std::exception& e) {
    return absl::InternalError(absl::StrFormat(
        "Homomorphic raw plaintext multiplication failed: %s", e.what()));
  }
}

absl::StatusOr<Ciphertext> FHEContext::HomomorphicMultiplyCiphertexts(
    const Ciphertext& ct1,
    const Ciphertext& ct2) const {
  if (!crypto_context_) {
    return absl::FailedPreconditionError("Crypto context not initialized");
  }
  if (multiplicative_depth_ < 1) {
    return absl::FailedPreconditionError(
        "HomomorphicMultiplyCiphertexts requires multiplicative_depth >= 1");
  }
  if (!ct1 || !ct2) {
    return absl::InvalidArgumentError("Input ciphertext is null");
  }

  try {
    return crypto_context_->EvalMult(ct1, ct2);
  } catch (const std::exception& e) {
    return absl::InternalError(absl::StrFormat(
        "Homomorphic ciphertext multiplication failed: %s", e.what()));
  }
}

absl::StatusOr<std::string> FHEContext::SerializeCiphertext(
    const Ciphertext& ct) const {
  return SerializeBinaryObject(ct, crypto_context_, "Ciphertext");
}

absl::StatusOr<Ciphertext> FHEContext::DeserializeCiphertext(
    const std::string& bytes) const {
  return DeserializeBinaryObject<Ciphertext>(
      bytes, crypto_context_, "Ciphertext");
}

absl::StatusOr<std::string> FHEContext::SerializePublicKey(
    const PublicKey& pk) const {
  return SerializeBinaryObject(pk, crypto_context_, "PublicKey");
}

absl::StatusOr<PublicKey> FHEContext::DeserializePublicKey(
    const std::string& bytes) const {
  return DeserializeBinaryObject<PublicKey>(
      bytes, crypto_context_, "PublicKey");
}

absl::StatusOr<std::string> FHEContext::SerializePrivateKey(
    const PrivateKey& sk) const {
  return SerializeBinaryObject(sk, crypto_context_, "PrivateKey");
}

absl::StatusOr<PrivateKey> FHEContext::DeserializePrivateKey(
    const std::string& bytes) const {
  return DeserializeBinaryObject<PrivateKey>(
      bytes, crypto_context_, "PrivateKey");
}

// Accessors

int FHEContext::ring_dimension() const {
  return crypto_context_
             ? static_cast<int>(crypto_context_->GetRingDimension())
             : 0;
}

int64_t FHEContext::modulus() const {
  return RingParams::kModulus;
}

// Private constructor
FHEContext::FHEContext(CryptoContext crypto_context, int multiplicative_depth)
    : crypto_context_(std::move(crypto_context)),
      multiplicative_depth_(multiplicative_depth) {}

}  // namespace f2chat
