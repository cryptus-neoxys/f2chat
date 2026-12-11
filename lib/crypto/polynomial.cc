// lib/crypto/polynomial.cc
#include "lib/crypto/polynomial.h"

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <numbers>
#include <utility>
#include <vector>

#include "absl/strings/str_cat.h"
#include "lib/crypto/modular_math.h"

namespace f2chat {

namespace {
// Helper: Next power of 2 (for FFT).
inline int NextPowerOf2(int n) {
  int power = 1;
  while (power < n) power *= 2;
  return power;
}
}  // namespace

Polynomial::Polynomial() : coefficients_(RingParams::kDegree, 0) {}

Polynomial::Polynomial(const std::vector<int64_t>& coefficients) {
  coefficients_.reserve(static_cast<size_t>(RingParams::kDegree));

  // Copy coefficients and reduce mod p.
  for (int64_t coeff : coefficients) {
    coefficients_.push_back(ReduceMod(coeff));
  }

  // Pad with zeros if needed.
  while (coefficients_.size() < static_cast<size_t>(RingParams::kDegree)) {
    coefficients_.push_back(0);
  }

  // Reduce mod (x^n + 1) if degree too high.
  if (coefficients_.size() > static_cast<size_t>(RingParams::kDegree)) {
    ReduceModXn();
  }
}

int64_t Polynomial::ReduceMod(int64_t value) {
  return ModP(value, RingParams::kModulus);
}

void Polynomial::ReduceModXn() {
  // Reduce mod (x^n + 1): x^n ≡ -1
  // For coefficients [c₀, ..., c_{n-1}, c_n, ..., c_{2n-1}]:
  // Result: [c₀ - c_n, c₁ - c_{n+1}, ..., c_{n-1} - c_{2n-1}]

  constexpr size_t kDegree = static_cast<size_t>(RingParams::kDegree);
  while (coefficients_.size() > kDegree) {
    std::vector<int64_t> reduced(kDegree, 0);

    for (size_t i = 0; i < coefficients_.size(); ++i) {
      const size_t pos = i % kDegree;
      const size_t cycle = i / kDegree;

      if (cycle % 2 == 0) {
        // Even cycle: add
        reduced[pos] = ReduceMod(reduced[pos] + coefficients_[i]);
      } else {
        // Odd cycle: subtract (because x^n ≡ -1)
        reduced[pos] = ReduceMod(reduced[pos] - coefficients_[i]);
      }
    }

    coefficients_ = std::move(reduced);
  }
}

Polynomial Polynomial::Add(const Polynomial& other) const {
  std::vector<int64_t> result(RingParams::kDegree);

  for (int i = 0; i < RingParams::kDegree; ++i) {
    result[i] = ReduceMod(coefficients_[i] + other.coefficients_[i]);
  }

  return Polynomial(result);
}

Polynomial Polynomial::Subtract(const Polynomial& other) const {
  std::vector<int64_t> result(RingParams::kDegree);

  for (int i = 0; i < RingParams::kDegree; ++i) {
    result[i] = ReduceMod(coefficients_[i] - other.coefficients_[i]);
  }

  return Polynomial(result);
}

Polynomial Polynomial::Multiply(const Polynomial& other) const {
  // Polynomial multiplication via FFT (O(n log n)).
  // Convert coefficients to complex, perform FFT, pointwise multiply,
  // inverse FFT, and reduce mod p.

  int n = NextPowerOf2(2 * RingParams::kDegree);

  // Convert to complex vectors.
  std::vector<std::complex<double>> a_complex(n, 0.0);
  std::vector<std::complex<double>> b_complex(n, 0.0);

  for (int i = 0; i < RingParams::kDegree; ++i) {
    a_complex[i] = std::complex<double>(coefficients_[i], 0.0);
    b_complex[i] = std::complex<double>(other.coefficients_[i], 0.0);
  }

  // FFT.
  auto a_fft = FFT(a_complex);
  auto b_fft = FFT(b_complex);

  // Pointwise multiplication.
  std::vector<std::complex<double>> product_fft(n);
  for (int i = 0; i < n; ++i) {
    product_fft[i] = a_fft[i] * b_fft[i];
  }

  // Inverse FFT.
  auto product = IFFT(product_fft);

  // Convert back to integers and reduce mod (x^n + 1, p).
  std::vector<int64_t> result_coeffs;
  result_coeffs.reserve(product.size());
  for (const auto& c : product) {
    result_coeffs.push_back(static_cast<int64_t>(std::round(c.real())));
  }

  return Polynomial(result_coeffs);
}

Polynomial Polynomial::MultiplyScalar(int64_t scalar) const {
  std::vector<int64_t> result(RingParams::kDegree);

  for (int i = 0; i < RingParams::kDegree; ++i) {
    result[i] = ModMulP(coefficients_[i], scalar, RingParams::kModulus);
  }

  return Polynomial(result);
}

Polynomial Polynomial::Rotate(int positions) const {
  // Cyclic left slot rotation matching OpenFHE packed-slot EvalRotate(ct, positions).
  std::vector<int64_t> result(RingParams::kDegree);
  int n = RingParams::kDegree;

  // Normalize positions to [0, n).
  int shift = ((positions % n) + n) % n;

  for (int i = 0; i < n; ++i) {
    result[i] = coefficients_[(i + shift) % n];
  }

  return Polynomial(result);
}

Polynomial Polynomial::Negate() const {
  std::vector<int64_t> result(RingParams::kDegree);

  for (int i = 0; i < RingParams::kDegree; ++i) {
    result[i] = ReduceMod(-coefficients_[i]);
  }

  return Polynomial(result);
}

absl::StatusOr<Polynomial> Polynomial::Encode(
    const std::vector<int64_t>& values) {
  if (values.size() > static_cast<size_t>(RingParams::kDegree)) {
    return absl::InvalidArgumentError(absl::StrCat(
        "Too many values to encode: ", values.size(),
        " > ", RingParams::kDegree));
  }

  return Polynomial(values);
}

std::vector<int64_t> Polynomial::Decode() const {
  return coefficients_;
}

absl::StatusOr<Polynomial> Polynomial::ProjectToCharacter(
    int character_index) const {
  if (character_index < 0 || character_index >= RingParams::kNumCharacters) {
    return absl::InvalidArgumentError(absl::StrCat(
        "Character index out of range: ", character_index,
        " (must be 0-", RingParams::kNumCharacters - 1, ")"));
  }

  // Exact modular DFT over Z_p (p = RingParams::kModulus, n = RingParams::kNumCharacters).
  // Primitive n-th root of unity: omega = 3^((p-1)/n) mod p (g = 3 generates Z_p^*).
  // Proj_j(poly)[slot] = (n^{-1} * sum_{k=0}^{n-1} omega^(j*k) * coefficients_[(slot + k) % kDegree]) mod p.
  const int n = RingParams::kNumCharacters;
  const int64_t modulus = RingParams::kModulus;
  const int64_t omega = FindRootOfUnity(n, modulus);
  const int64_t n_inv = ModInverseP(n, modulus);

  std::vector<int64_t> chi(n);
  const int64_t omega_j = ModPowP(omega, character_index, modulus);
  chi[0] = 1;
  for (int k = 1; k < n; ++k) {
    chi[k] = ModMulP(chi[k - 1], omega_j, modulus);
  }

  std::vector<int64_t> projection(RingParams::kDegree, 0);
  for (int slot = 0; slot < RingParams::kDegree; ++slot) {
    int64_t acc = 0;
    for (int k = 0; k < n; ++k) {
      int coeff_idx = (slot + k) % RingParams::kDegree;
      acc = ModP(acc + ModMulP(chi[k], coefficients_[coeff_idx], modulus),
                 modulus);
    }
    projection[slot] = ModMulP(n_inv, acc, modulus);
  }

  return Polynomial(projection);
}

std::vector<Polynomial> Polynomial::ProjectToAllCharacters() const {
  std::vector<Polynomial> projections;
  projections.reserve(RingParams::kNumCharacters);

  for (int j = 0; j < RingParams::kNumCharacters; ++j) {
    auto proj = ProjectToCharacter(j);
    if (proj.ok()) {
      projections.push_back(std::move(proj).value());
    }
  }

  return projections;
}

bool Polynomial::operator==(const Polynomial& other) const {
  return coefficients_ == other.coefficients_;
}

bool Polynomial::operator!=(const Polynomial& other) const {
  return !(*this == other);
}

// FFT implementation (Cooley-Tukey algorithm).
std::vector<std::complex<double>> Polynomial::FFT(
    const std::vector<std::complex<double>>& input) {
  int n = input.size();
  if (n <= 1) return input;

  // Divide: even and odd indices.
  std::vector<std::complex<double>> even, odd;
  even.reserve(n / 2);
  odd.reserve(n / 2);

  for (int i = 0; i < n; i += 2) {
    even.push_back(input[i]);
    if (i + 1 < n) odd.push_back(input[i + 1]);
  }

  // Conquer: recursive FFT.
  auto even_fft = FFT(even);
  auto odd_fft = FFT(odd);

  // Combine.
  std::vector<std::complex<double>> result(n);
  for (int k = 0; k < n / 2; ++k) {
    double angle = -2.0 * std::numbers::pi * k / n;
    std::complex<double> omega(std::cos(angle), std::sin(angle));
    std::complex<double> t = omega * odd_fft[k];

    result[k] = even_fft[k] + t;
    result[k + n / 2] = even_fft[k] - t;
  }

  return result;
}

// Inverse FFT.
std::vector<std::complex<double>> Polynomial::IFFT(
    const std::vector<std::complex<double>>& input) {
  int n = input.size();

  // Conjugate input.
  std::vector<std::complex<double>> conjugated(n);
  for (int i = 0; i < n; ++i) {
    conjugated[i] = std::conj(input[i]);
  }

  // Apply FFT.
  auto result = FFT(conjugated);

  // Conjugate output and scale.
  for (int i = 0; i < n; ++i) {
    result[i] = std::conj(result[i]) / static_cast<double>(n);
  }

  return result;
}

}  // namespace f2chat
