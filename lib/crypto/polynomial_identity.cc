// lib/crypto/polynomial_identity.cc
#include "lib/crypto/polynomial_identity.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <limits>
#include <random>
#include <string>
#include <utility>
#include <vector>

#include "absl/strings/str_cat.h"
#include "absl/strings/string_view.h"
#include "absl/time/clock.h"
#include "lib/crypto/sha256.h"

namespace f2chat {
namespace {

// Expands a 256-bit key into RingParams::kDegree unbiased coefficients in
// [0, RingParams::kModulus - 1] via HMAC-SHA256 counter mode and rejection
// sampling.
Polynomial DerivePolynomialFromKey(const std::string& key,
                                   absl::string_view prefix) {
  std::vector<int64_t> coefficients;
  coefficients.reserve(static_cast<size_t>(RingParams::kDegree));

  constexpr uint64_t kModulus = static_cast<uint64_t>(RingParams::kModulus);
  // 2^64 mod kModulus computed without 64-bit overflow; accepting draws >=
  // kMinValid yields an exact multiple of kModulus values with zero modulo bias.
  constexpr uint64_t kMinValid =
      (std::numeric_limits<uint64_t>::max() - kModulus + 1ULL) % kModulus;

  uint64_t block = 0;
  while (coefficients.size() < static_cast<size_t>(RingParams::kDegree)) {
    const std::string label = absl::StrCat(prefix, block++);
    const std::array<uint8_t, 32> digest = HmacSha256(key, label);
    for (size_t offset = 0;
         offset < digest.size() &&
         coefficients.size() < static_cast<size_t>(RingParams::kDegree);
         offset += 8) {
      const uint64_t sample = ReadBigEndian64(digest.data() + offset);
      if (sample < kMinValid) {
        continue;
      }
      coefficients.push_back(static_cast<int64_t>(sample % kModulus));
    }
  }

  return Polynomial(coefficients);
}

}  // namespace

absl::StatusOr<PolynomialIdentity> PolynomialIdentity::Create(
    const std::string& real_identity,
    const std::string& password) {
  if (real_identity.empty()) {
    return absl::InvalidArgumentError("Real identity cannot be empty");
  }
  if (password.empty()) {
    return absl::InvalidArgumentError("Password cannot be empty");
  }

  Polynomial initial_polynomial = GenerateRandomPolynomial();
  return PolynomialIdentity(real_identity, password, initial_polynomial);
}

PolynomialIdentity::PolynomialIdentity(const std::string& real_identity,
                                       const std::string& password,
                                       const Polynomial& initial_polynomial)
    : real_identity_(real_identity),
      password_(password),
      polynomial_id_(initial_polynomial),
      created_at_(absl::Now()) {}

Polynomial PolynomialIdentity::GenerateRandomPolynomial() {
  // Gather 256 bits of CSPRNG seed material from std::random_device and mix
  // with /dev/urandom, then expand via HMAC-SHA256 + unbiased rejection sampling.
  std::array<uint32_t, 8> seed_words{};
  std::random_device rd;
  for (uint32_t& word : seed_words) {
    word = static_cast<uint32_t>(rd());
  }

  std::array<uint8_t, 32> seed_bytes{};
  std::memcpy(seed_bytes.data(), seed_words.data(), seed_bytes.size());

  if (std::ifstream urandom("/dev/urandom", std::ios::in | std::ios::binary);
      urandom.is_open()) {
    std::array<uint8_t, 32> urandom_bytes{};
    urandom.read(reinterpret_cast<char*>(urandom_bytes.data()),
                 static_cast<std::streamsize>(urandom_bytes.size()));
    if (urandom.gcount() ==
        static_cast<std::streamsize>(urandom_bytes.size())) {
      for (size_t i = 0; i < seed_bytes.size(); ++i) {
        seed_bytes[i] ^= urandom_bytes[i];
      }
    }
  }

  const std::string key(reinterpret_cast<const char*>(seed_bytes.data()),
                        seed_bytes.size());
  return DerivePolynomialFromKey(key, "f2chat-random:");
}

absl::Status PolynomialIdentity::RotatePolynomialID() {
  polynomial_id_ = GenerateRandomPolynomial();
  created_at_ = absl::Now();

  // TODO: Generate cryptographic proof that old/new IDs belong to same
  // real identity. This would use a zero-knowledge proof or signature-based
  // proof so contacts can verify the rotation is legitimate.

  return absl::OkStatus();
}

absl::StatusOr<Polynomial> PolynomialIdentity::LookupContactPolynomial(
    const std::string& contact_name) const {
  auto it = contacts_.find(contact_name);
  if (it == contacts_.end()) {
    return absl::NotFoundError(
        absl::StrCat("Contact not found: ", contact_name));
  }
  return it->second;
}

absl::Status PolynomialIdentity::AddContact(
    const std::string& contact_name,
    const Polynomial& their_polynomial) {
  if (contact_name.empty()) {
    return absl::InvalidArgumentError("Contact name cannot be empty");
  }

  contacts_[contact_name] = their_polynomial;
  return absl::OkStatus();
}

absl::Status PolynomialIdentity::RemoveContact(
    const std::string& contact_name) {
  if (contacts_.erase(contact_name) == 0) {
    return absl::NotFoundError(
        absl::StrCat("Contact not found: ", contact_name));
  }
  return absl::OkStatus();
}

std::vector<std::string> PolynomialIdentity::ListContacts() const {
  std::vector<std::string> names;
  names.reserve(contacts_.size());

  for (const auto& [name, _] : contacts_) {
    names.push_back(name);
  }

  return names;
}

absl::StatusOr<RotatingPolynomialIdentity> RotatingPolynomialIdentity::Create(
    const std::string& seed) {
  if (seed.empty()) {
    return absl::InvalidArgumentError("Seed cannot be empty");
  }
  return RotatingPolynomialIdentity(seed);
}

RotatingPolynomialIdentity::RotatingPolynomialIdentity(std::string seed)
    : seed_(std::move(seed)) {}

Polynomial RotatingPolynomialIdentity::GetIdentityForEpoch(
    int64_t epoch) const {
  return DerivePolynomialFromKey(seed_, absl::StrCat("f2chat-epoch:", epoch, ":"));
}

std::vector<Polynomial> RotatingPolynomialIdentity::GetAcceptedIdentities(
    int64_t epoch, int64_t tolerance_epochs) const {
  if (tolerance_epochs < 0) {
    return {};
  }
  const int64_t bounded_tolerance =
      std::min(tolerance_epochs, kMaxToleranceEpochs);

  const int64_t min_epoch =
      (epoch < std::numeric_limits<int64_t>::min() + bounded_tolerance)
          ? std::numeric_limits<int64_t>::min()
          : epoch - bounded_tolerance;
  const int64_t max_epoch =
      (epoch > std::numeric_limits<int64_t>::max() - bounded_tolerance)
          ? std::numeric_limits<int64_t>::max()
          : epoch + bounded_tolerance;

  std::vector<Polynomial> identities;
  const uint64_t span =
      static_cast<uint64_t>(max_epoch) - static_cast<uint64_t>(min_epoch);
  identities.reserve(static_cast<size_t>(span + 1));

  for (int64_t e = min_epoch;; ++e) {
    identities.push_back(GetIdentityForEpoch(e));
    if (e == max_epoch) {
      break;
    }
  }
  return identities;
}

absl::StatusOr<RotatingPolynomialIdentity>
RotatingPolynomialIdentity::Ratchet() const {
  const std::string input = absl::StrCat("f2chat-ratchet:", seed_);
  const std::array<uint8_t, 32> digest = Sha256(input);
  std::string next_seed(reinterpret_cast<const char*>(digest.data()),
                        digest.size());
  return Create(next_seed);
}

int64_t RotatingPolynomialIdentity::CurrentEpoch(
    absl::Duration epoch_duration) {
  int64_t duration_ns = absl::ToInt64Nanoseconds(epoch_duration);
  if (duration_ns <= 0) {
    duration_ns = 1'000'000'000LL;  // Default to 1 second.
  }
  const int64_t now_ns = absl::ToUnixNanos(absl::Now());
  return now_ns / duration_ns;
}

}  // namespace f2chat
