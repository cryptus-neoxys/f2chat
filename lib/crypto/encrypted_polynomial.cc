// lib/crypto/encrypted_polynomial.cc
//
// Implementation of encrypted polynomial wrapper.

#include "lib/crypto/encrypted_polynomial.h"

#include <cstddef>
#include <cstdint>
#include <exception>
#include <string>
#include <utility>
#include <vector>

#include "absl/strings/str_format.h"
#include "lib/crypto/modular_math.h"

namespace f2chat {

namespace {

// Pre-combines n^{-1} * omega^(j*k) mod p and balances into
// [-(p-1)/2, (p-1)/2] so homomorphic noise scales by <= (p-1)/2.
int64_t ComputeProjectionCoeff(int j,
                               int k,
                               int64_t omega,
                               int64_t n_inv,
                               int64_t modulus) {
  const int64_t chi_jk =
      ModPowP(omega, static_cast<int64_t>(j) * k, modulus);
  return CenterModP(ModMulP(n_inv, chi_jk, modulus), modulus);
}

}  // namespace

// Static factory: Encrypt plaintext polynomial
absl::StatusOr<EncryptedPolynomial> EncryptedPolynomial::Encrypt(
    const Polynomial& polynomial,
    const PublicKey& public_key,
    const FHEContext& fhe_context) {
  // Encrypt polynomial coefficients using FHE context
  auto ciphertext_or = fhe_context.Encrypt(polynomial.coefficients(), public_key);
  if (!ciphertext_or.ok()) {
    return ciphertext_or.status();
  }

  return EncryptedPolynomial(std::move(ciphertext_or).value());
}

// Decrypt to plaintext polynomial
absl::StatusOr<Polynomial> EncryptedPolynomial::Decrypt(
    const PrivateKey& private_key,
    const FHEContext& fhe_context) const {
  // Decrypt ciphertext using FHE context
  auto coefficients_or = fhe_context.Decrypt(ciphertext_, private_key);
  if (!coefficients_or.ok()) {
    return coefficients_or.status();
  }

  // Construct polynomial from decrypted coefficients
  return Polynomial(std::move(coefficients_or).value());
}

// Homomorphic operations

absl::StatusOr<EncryptedPolynomial> EncryptedPolynomial::Add(
    const EncryptedPolynomial& other,
    const FHEContext& fhe_context) const {
  // Homomorphic addition: Enc(a) + Enc(b) → Enc(a + b)
  auto result_ct_or = fhe_context.HomomorphicAdd(ciphertext_, other.ciphertext_);
  if (!result_ct_or.ok()) {
    return result_ct_or.status();
  }

  return EncryptedPolynomial(std::move(result_ct_or).value());
}

absl::StatusOr<EncryptedPolynomial> EncryptedPolynomial::Subtract(
    const EncryptedPolynomial& other,
    const FHEContext& fhe_context) const {
  // Homomorphic subtraction: Enc(a) - Enc(b) → Enc(a - b)
  auto result_ct_or = fhe_context.HomomorphicSubtract(ciphertext_, other.ciphertext_);
  if (!result_ct_or.ok()) {
    return result_ct_or.status();
  }

  return EncryptedPolynomial(std::move(result_ct_or).value());
}

absl::StatusOr<EncryptedPolynomial> EncryptedPolynomial::MultiplyScalar(
    int64_t scalar,
    const FHEContext& fhe_context) const {
  // Homomorphic scalar multiplication: k * Enc(a) → Enc(k * a)
  auto result_ct_or = fhe_context.HomomorphicMultiplyScalar(ciphertext_, scalar);
  if (!result_ct_or.ok()) {
    return result_ct_or.status();
  }

  return EncryptedPolynomial(std::move(result_ct_or).value());
}

absl::StatusOr<EncryptedPolynomial> EncryptedPolynomial::Rotate(
    int positions,
    const FHEContext& fhe_context) const {
  // Homomorphic rotation: Enc(a) → Enc(rotated(a))
  auto result_ct_or = fhe_context.HomomorphicRotate(ciphertext_, positions);
  if (!result_ct_or.ok()) {
    return result_ct_or.status();
  }

  return EncryptedPolynomial(std::move(result_ct_or).value());
}

absl::StatusOr<EncryptedPolynomial> EncryptedPolynomial::Negate(
    const FHEContext& fhe_context) const {
  // Homomorphic negation: Enc(a) → Enc(-a)
  // Implemented as scalar multiplication by -1
  return MultiplyScalar(-1, fhe_context);
}

absl::StatusOr<EncryptedPolynomial> EncryptedPolynomial::AddPlaintext(
    const Polynomial& plaintext,
    const FHEContext& fhe_context) const {
  auto result_ct_or = fhe_context.HomomorphicAddPlaintext(
      ciphertext_, plaintext.coefficients());
  if (!result_ct_or.ok()) {
    return result_ct_or.status();
  }

  return EncryptedPolynomial(std::move(result_ct_or).value());
}

absl::StatusOr<EncryptedPolynomial> EncryptedPolynomial::MultiplyPlaintext(
    const Polynomial& plaintext,
    const FHEContext& fhe_context) const {
  auto result_ct_or = fhe_context.HomomorphicMultiplyPlaintext(
      ciphertext_, plaintext.coefficients());
  if (!result_ct_or.ok()) {
    return result_ct_or.status();
  }

  return EncryptedPolynomial(std::move(result_ct_or).value());
}

absl::StatusOr<std::string> EncryptedPolynomial::Serialize(
    const FHEContext& fhe_context) const {
  return fhe_context.SerializeCiphertext(ciphertext_);
}

absl::StatusOr<EncryptedPolynomial> EncryptedPolynomial::Deserialize(
    const std::string& bytes,
    const FHEContext& fhe_context) {
  auto ct_or = fhe_context.DeserializeCiphertext(bytes);
  if (!ct_or.ok()) {
    return ct_or.status();
  }

  return EncryptedPolynomial(std::move(ct_or).value());
}

// Character projection (homomorphic DFT)
absl::StatusOr<EncryptedPolynomial> EncryptedPolynomial::ProjectToCharacter(
    int character_index,
    const FHEContext& fhe_context) const {
  if (character_index < 0 || character_index >= RingParams::kNumCharacters) {
    return absl::InvalidArgumentError(absl::StrFormat(
        "Invalid character index: %d (must be 0 to %d)",
        character_index, RingParams::kNumCharacters - 1));
  }

  try {
    const int n = RingParams::kNumCharacters;
    const int64_t modulus = RingParams::kModulus;
    const int64_t omega = FindRootOfUnity(n, modulus);
    const int64_t n_inv = ModInverseP(n, modulus);

    const int64_t coeff_0 = CenterModP(n_inv, modulus);
    auto result_or = MultiplyScalar(coeff_0, fhe_context);
    if (!result_or.ok()) return result_or.status();
    EncryptedPolynomial result = std::move(result_or).value();

    for (int k = 1; k < n; ++k) {
      const int64_t coeff_k =
          ComputeProjectionCoeff(character_index, k, omega, n_inv, modulus);
      if (coeff_k == 0) {
        continue;
      }

      auto rotated_or = Rotate(k, fhe_context);
      if (!rotated_or.ok()) return rotated_or.status();

      auto scaled_or = rotated_or.value().MultiplyScalar(coeff_k, fhe_context);
      if (!scaled_or.ok()) return scaled_or.status();

      auto sum_or = result.Add(scaled_or.value(), fhe_context);
      if (!sum_or.ok()) return sum_or.status();

      result = std::move(sum_or).value();
    }

    return result;
  } catch (const std::exception& e) {
    return absl::InternalError(
        absl::StrFormat("Character projection failed: %s", e.what()));
  }
}

absl::StatusOr<std::vector<EncryptedPolynomial>>
EncryptedPolynomial::ProjectToAllCharacters(
    const FHEContext& fhe_context) const {
  const int n = RingParams::kNumCharacters;
  const int64_t modulus = RingParams::kModulus;
  const int64_t omega = FindRootOfUnity(n, modulus);
  const int64_t n_inv = ModInverseP(n, modulus);

  // Compute each rotation Rotate(k) once and reuse across all characters.
  std::vector<EncryptedPolynomial> rotated;
  rotated.reserve(n);
  rotated.push_back(*this);
  for (int k = 1; k < n; ++k) {
    auto rot_or = Rotate(k, fhe_context);
    if (!rot_or.ok()) {
      return rot_or.status();
    }
    rotated.push_back(std::move(rot_or).value());
  }

  std::vector<EncryptedPolynomial> projections;
  projections.reserve(n);
  const int64_t coeff_0 = CenterModP(n_inv, modulus);

  for (int j = 0; j < n; ++j) {
    auto acc_or = rotated[0].MultiplyScalar(coeff_0, fhe_context);
    if (!acc_or.ok()) {
      return acc_or.status();
    }
    EncryptedPolynomial acc = std::move(acc_or).value();

    for (int k = 1; k < n; ++k) {
      const int64_t coeff_k =
          ComputeProjectionCoeff(j, k, omega, n_inv, modulus);
      if (coeff_k == 0) {
        continue;
      }

      auto scaled_or = rotated[k].MultiplyScalar(coeff_k, fhe_context);
      if (!scaled_or.ok()) {
        return scaled_or.status();
      }
      auto sum_or = acc.Add(scaled_or.value(), fhe_context);
      if (!sum_or.ok()) {
        return sum_or.status();
      }
      acc = std::move(sum_or).value();
    }
    projections.push_back(std::move(acc));
  }

  return projections;
}

// Static raw ciphertext wrapper
EncryptedPolynomial EncryptedPolynomial::FromCiphertext(Ciphertext ciphertext) {
  return EncryptedPolynomial(std::move(ciphertext));
}

// Debug string (does NOT decrypt!)
std::string EncryptedPolynomial::DebugString() const {
  return absl::StrFormat(
      "EncryptedPolynomial{ciphertext_ptr=%p}",
      ciphertext_.get());
}

// Private constructor
EncryptedPolynomial::EncryptedPolynomial(Ciphertext ciphertext)
    : ciphertext_(std::move(ciphertext)) {}

}  // namespace f2chat
