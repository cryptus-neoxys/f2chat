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
#include "lib/crypto/aead_envelope.h"
#include "lib/crypto/polynomial_params.h"
#include "lib/crypto/sha256.h"

#include <sys/stat.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <utility>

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
  return PolynomialIdentity(real_identity, initial_polynomial, absl::Now());
}

PolynomialIdentity::PolynomialIdentity(const std::string& real_identity,
                                       const Polynomial& initial_polynomial,
                                       absl::Time created_at)
    : real_identity_(real_identity),
      polynomial_id_(initial_polynomial),
      created_at_(created_at) {}

PolynomialIdentity::~PolynomialIdentity() { ClearSensitiveSeeds(); }

PolynomialIdentity::PolynomialIdentity(const PolynomialIdentity&) = default;
PolynomialIdentity& PolynomialIdentity::operator=(const PolynomialIdentity&) =
    default;

PolynomialIdentity::PolynomialIdentity(PolynomialIdentity&& other) noexcept
    : real_identity_(std::move(other.real_identity_)),
      polynomial_id_(std::move(other.polynomial_id_)),
      created_at_(other.created_at_),
      contacts_(std::move(other.contacts_)),
      rotation_seed_(std::move(other.rotation_seed_)),
      contact_seeds_(std::move(other.contact_seeds_)) {
  other.ClearSensitiveSeeds();
}

PolynomialIdentity& PolynomialIdentity::operator=(
    PolynomialIdentity&& other) noexcept {
  if (this != &other) {
    ClearSensitiveSeeds();
    real_identity_ = std::move(other.real_identity_);
    polynomial_id_ = std::move(other.polynomial_id_);
    created_at_ = other.created_at_;
    contacts_ = std::move(other.contacts_);
    rotation_seed_ = std::move(other.rotation_seed_);
    contact_seeds_ = std::move(other.contact_seeds_);
    other.ClearSensitiveSeeds();
  }
  return *this;
}

void PolynomialIdentity::ClearSensitiveSeeds() {
  if (!rotation_seed_.empty()) {
    SecureZero(rotation_seed_.data(), rotation_seed_.size());
    rotation_seed_.clear();
  }
  for (auto& [_, seed] : contact_seeds_) {
    if (!seed.empty()) {
      SecureZero(seed.data(), seed.size());
    }
  }
  contact_seeds_.clear();
}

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

absl::Status PolynomialIdentity::SetRotationSeed(const std::string& seed) {
  if (seed.empty()) {
    return absl::InvalidArgumentError("Rotation seed cannot be empty");
  }
  if (!rotation_seed_.empty()) {
    SecureZero(rotation_seed_.data(), rotation_seed_.size());
  }
  rotation_seed_ = seed;
  return absl::OkStatus();
}

absl::Status PolynomialIdentity::AddContactSeed(
    const std::string& contact_name,
    const std::string& seed) {
  if (contact_name.empty()) {
    return absl::InvalidArgumentError("Contact name cannot be empty");
  }
  if (seed.empty()) {
    return absl::InvalidArgumentError("Contact seed cannot be empty");
  }
  auto it = contact_seeds_.find(contact_name);
  if (it != contact_seeds_.end() && !it->second.empty()) {
    SecureZero(it->second.data(), it->second.size());
  }
  contact_seeds_[contact_name] = seed;
  return absl::OkStatus();
}

absl::StatusOr<std::string> PolynomialIdentity::LookupContactSeed(
    const std::string& contact_name) const {
  auto it = contact_seeds_.find(contact_name);
  if (it == contact_seeds_.end()) {
    return absl::NotFoundError(
        absl::StrCat("Contact seed not found: ", contact_name));
  }
  return it->second;
}

absl::Status PolynomialIdentity::RemoveContactSeed(
    const std::string& contact_name) {
  auto it = contact_seeds_.find(contact_name);
  if (it == contact_seeds_.end()) {
    return absl::NotFoundError(
        absl::StrCat("Contact seed not found: ", contact_name));
  }
  if (!it->second.empty()) {
    SecureZero(it->second.data(), it->second.size());
  }
  contact_seeds_.erase(it);
  return absl::OkStatus();
}

std::vector<std::string> PolynomialIdentity::ListContactSeeds() const {
  std::vector<std::string> names;
  names.reserve(contact_seeds_.size());
  for (const auto& [name, _] : contact_seeds_) {
    names.push_back(name);
  }
  std::sort(names.begin(), names.end());
  return names;
}

namespace {

constexpr char kKeystoreMagic[4] = {'F', '2', 'K', 'S'};
constexpr uint16_t kKeystoreVersion = 1;
constexpr size_t kSaltBytes = 16;
constexpr size_t kKeystoreHeaderBytes = 4 + 2 + 4 + kSaltBytes;
constexpr uint32_t kMaxKeystoreIterations = 10'000'000;
constexpr char kInnerMagic[4] = {'K', 'S', '0', '1'};
constexpr uint32_t kMaxSerializedEntries = 1'000'000;
constexpr size_t kDerivedKeyBytes = 32;

void AppendUint16BE(std::string& out, uint16_t v) {
  out.push_back(static_cast<char>((v >> 8) & 0xFFu));
  out.push_back(static_cast<char>(v & 0xFFu));
}

void AppendUint32BE(std::string& out, uint32_t v) {
  out.push_back(static_cast<char>((v >> 24) & 0xFFu));
  out.push_back(static_cast<char>((v >> 16) & 0xFFu));
  out.push_back(static_cast<char>((v >> 8) & 0xFFu));
  out.push_back(static_cast<char>(v & 0xFFu));
}

void AppendUint64BE(std::string& out, uint64_t v) {
  for (int shift = 56; shift >= 0; shift -= 8) {
    out.push_back(static_cast<char>((v >> shift) & 0xFFu));
  }
}

void AppendLengthPrefixed(std::string& out, const std::string& s) {
  AppendUint32BE(out, static_cast<uint32_t>(s.size()));
  out.append(s);
}

void AppendPolynomial(std::string& out, const Polynomial& poly) {
  const std::vector<int64_t> coeffs = poly.Decode();
  AppendUint32BE(out, static_cast<uint32_t>(coeffs.size()));
  for (int64_t c : coeffs) {
    int64_t norm = c % static_cast<int64_t>(RingParams::kModulus);
    if (norm < 0) norm += static_cast<int64_t>(RingParams::kModulus);
    AppendUint32BE(out, static_cast<uint32_t>(norm));
  }
}

bool ReadUint16BE(const std::string& buf, size_t* pos, uint16_t* out) {
  if (*pos + 2 > buf.size()) return false;
  *out = (static_cast<uint16_t>(static_cast<uint8_t>(buf[*pos])) << 8) |
         static_cast<uint16_t>(static_cast<uint8_t>(buf[*pos + 1]));
  *pos += 2;
  return true;
}

bool ReadUint32BE(const std::string& buf, size_t* pos, uint32_t* out) {
  if (*pos + 4 > buf.size()) return false;
  *out = (static_cast<uint32_t>(static_cast<uint8_t>(buf[*pos])) << 24) |
         (static_cast<uint32_t>(static_cast<uint8_t>(buf[*pos + 1])) << 16) |
         (static_cast<uint32_t>(static_cast<uint8_t>(buf[*pos + 2])) << 8) |
         static_cast<uint32_t>(static_cast<uint8_t>(buf[*pos + 3]));
  *pos += 4;
  return true;
}

bool ReadUint64BE(const std::string& buf, size_t* pos, uint64_t* out) {
  if (*pos + 8 > buf.size()) return false;
  uint64_t v = 0;
  for (size_t i = 0; i < 8; ++i) {
    v = (v << 8) | static_cast<uint64_t>(static_cast<uint8_t>(buf[*pos + i]));
  }
  *pos += 8;
  *out = v;
  return true;
}

bool ReadLengthPrefixed(const std::string& buf, size_t* pos, std::string* out) {
  uint32_t len = 0;
  if (!ReadUint32BE(buf, pos, &len)) return false;
  if (len > buf.size() - *pos) return false;
  out->assign(buf, *pos, len);
  *pos += len;
  return true;
}

absl::StatusOr<Polynomial> ReadPolynomial(const std::string& buf, size_t* pos) {
  uint32_t count = 0;
  if (!ReadUint32BE(buf, pos, &count)) {
    return absl::InvalidArgumentError("Truncated polynomial coefficient count");
  }
  if (count != RingParams::kDegree) {
    return absl::InvalidArgumentError(
        "Mismatched polynomial degree in keystore");
  }
  if (static_cast<uint64_t>(count) * 4 > buf.size() - *pos) {
    return absl::InvalidArgumentError("Truncated polynomial coefficients");
  }
  std::vector<int64_t> coeffs(count, 0);
  for (uint32_t i = 0; i < count; ++i) {
    uint32_t c = 0;
    if (!ReadUint32BE(buf, pos, &c) || c >= RingParams::kModulus) {
      return absl::InvalidArgumentError(
          "Out-of-range polynomial coefficient in keystore");
    }
    coeffs[i] = static_cast<int64_t>(c);
  }
  return Polynomial(coeffs);
}

std::string RandomHexSuffix() {
  std::array<uint8_t, 8> bytes{};
  FillRandomBytes(bytes.data(), bytes.size());
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(16);
  for (uint8_t b : bytes) {
    out.push_back(kHex[(b >> 4) & 0x0Fu]);
    out.push_back(kHex[b & 0x0Fu]);
  }
  return out;
}

}  // namespace

absl::Status PolynomialIdentity::SaveEncrypted(
    const std::string& path,
    const std::string& password,
    uint32_t kdf_iterations) const {
  if (path.empty()) {
    return absl::InvalidArgumentError("Keystore path cannot be empty");
  }
  if (password.empty()) {
    return absl::InvalidArgumentError("Password cannot be empty");
  }
  if (kdf_iterations == 0 || kdf_iterations > kMaxKeystoreIterations) {
    return absl::InvalidArgumentError("Invalid PBKDF2 iteration count");
  }

  std::vector<uint8_t> salt(kSaltBytes, 0);
  FillRandomBytes(salt.data(), salt.size());

  std::string header;
  header.reserve(kKeystoreHeaderBytes);
  header.append(kKeystoreMagic, 4);
  AppendUint16BE(header, kKeystoreVersion);
  AppendUint32BE(header, kdf_iterations);
  header.append(reinterpret_cast<const char*>(salt.data()), salt.size());

  std::vector<uint8_t> dk =
      Pbkdf2HmacSha256(password, salt, kdf_iterations, kDerivedKeyBytes);
  std::string key(reinterpret_cast<const char*>(dk.data()), dk.size());
  SecureZero(dk.data(), dk.size());

  // Serialize identity state deterministically (sorted maps).
  std::string plaintext;
  plaintext.append(kInnerMagic, 4);
  AppendLengthPrefixed(plaintext, real_identity_);
  AppendUint64BE(plaintext,
                 static_cast<uint64_t>(absl::ToUnixNanos(created_at_)));
  AppendPolynomial(plaintext, polynomial_id_);

  std::vector<std::string> contact_names = ListContacts();
  std::sort(contact_names.begin(), contact_names.end());
  AppendUint32BE(plaintext, static_cast<uint32_t>(contact_names.size()));
  for (const std::string& name : contact_names) {
    AppendLengthPrefixed(plaintext, name);
    AppendPolynomial(plaintext, contacts_.at(name));
  }

  AppendLengthPrefixed(plaintext, rotation_seed_);

  std::vector<std::string> seed_names = ListContactSeeds();
  AppendUint32BE(plaintext, static_cast<uint32_t>(seed_names.size()));
  for (const std::string& name : seed_names) {
    AppendLengthPrefixed(plaintext, name);
    AppendLengthPrefixed(plaintext, contact_seeds_.at(name));
  }

  auto envelope_or = AeadEnvelope::Seal(key, plaintext, header);
  SecureZero(key.data(), key.size());
  SecureZero(plaintext.data(), plaintext.size());
  if (!envelope_or.ok()) {
    return envelope_or.status();
  }

  const std::string tmp_path = absl::StrCat(path, ".tmp.", RandomHexSuffix());
  {
    std::ofstream out(tmp_path, std::ios::binary | std::ios::trunc);
    if (!out.is_open()) {
      return absl::PermissionDeniedError(
          absl::StrCat("Unable to open keystore temp file: ", tmp_path));
    }
    out.write(header.data(), static_cast<std::streamsize>(header.size()));
    out.write(envelope_or->data(),
              static_cast<std::streamsize>(envelope_or->size()));
    out.flush();
    if (!out.good()) {
      out.close();
      std::remove(tmp_path.c_str());
      return absl::InternalError("Failed writing encrypted keystore");
    }
  }

  if (::chmod(tmp_path.c_str(), 0600) != 0) {
    std::remove(tmp_path.c_str());
    return absl::InternalError("Failed setting restrictive keystore permissions");
  }
  if (std::rename(tmp_path.c_str(), path.c_str()) != 0) {
    std::remove(tmp_path.c_str());
    return absl::InternalError("Failed finalizing encrypted keystore file");
  }

  return absl::OkStatus();
}

absl::StatusOr<PolynomialIdentity> PolynomialIdentity::LoadEncrypted(
    const std::string& path,
    const std::string& password) {
  if (path.empty()) {
    return absl::InvalidArgumentError("Keystore path cannot be empty");
  }
  if (password.empty()) {
    return absl::InvalidArgumentError("Password cannot be empty");
  }

  std::ifstream in(path, std::ios::binary);
  if (!in.is_open()) {
    return absl::NotFoundError(
        absl::StrCat("Unable to open keystore file: ", path));
  }
  std::string raw((std::istreambuf_iterator<char>(in)),
                  std::istreambuf_iterator<char>());
  if (in.bad()) {
    return absl::InternalError("Error reading encrypted keystore file");
  }

  if (raw.size() < kKeystoreHeaderBytes + AeadEnvelope::kOverheadBytes) {
    return absl::InvalidArgumentError("Encrypted keystore file truncated");
  }
  if (!std::equal(kKeystoreMagic, kKeystoreMagic + 4, raw.data())) {
    return absl::InvalidArgumentError("Invalid keystore magic header");
  }

  size_t hdr_pos = 4;
  uint16_t version = 0;
  uint32_t iterations = 0;
  if (!ReadUint16BE(raw, &hdr_pos, &version) ||
      !ReadUint32BE(raw, &hdr_pos, &iterations)) {
    return absl::InvalidArgumentError("Corrupt keystore header");
  }
  if (version != kKeystoreVersion) {
    return absl::InvalidArgumentError("Unsupported keystore version");
  }
  if (iterations == 0 || iterations > kMaxKeystoreIterations) {
    return absl::InvalidArgumentError("Invalid keystore iteration count");
  }

  std::vector<uint8_t> salt(raw.begin() + static_cast<std::ptrdiff_t>(hdr_pos),
                            raw.begin() + static_cast<std::ptrdiff_t>(
                                              kKeystoreHeaderBytes));
  const std::string aad = raw.substr(0, kKeystoreHeaderBytes);
  const std::string envelope = raw.substr(kKeystoreHeaderBytes);

  std::vector<uint8_t> dk =
      Pbkdf2HmacSha256(password, salt, iterations, kDerivedKeyBytes);
  std::string key(reinterpret_cast<const char*>(dk.data()), dk.size());
  SecureZero(dk.data(), dk.size());

  auto plaintext_or = AeadEnvelope::Open(key, envelope, aad);
  SecureZero(key.data(), key.size());
  if (!plaintext_or.ok()) {
    return plaintext_or.status();
  }

  std::string& pt = *plaintext_or;
  auto zero_pt = [&pt]() { SecureZero(pt.data(), pt.size()); };

  if (pt.size() < 4 || !std::equal(kInnerMagic, kInnerMagic + 4, pt.data())) {
    zero_pt();
    return absl::InvalidArgumentError("Corrupt decrypted keystore payload");
  }

  size_t pos = 4;
  std::string real_id;
  uint64_t created_ns = 0;
  if (!ReadLengthPrefixed(pt, &pos, &real_id) || real_id.empty() ||
      !ReadUint64BE(pt, &pos, &created_ns)) {
    zero_pt();
    return absl::InvalidArgumentError("Corrupt identity fields in keystore");
  }

  auto poly_or = ReadPolynomial(pt, &pos);
  if (!poly_or.ok()) {
    zero_pt();
    return poly_or.status();
  }

  PolynomialIdentity loaded(
      real_id, *poly_or,
      absl::FromUnixNanos(static_cast<int64_t>(created_ns)));

  uint32_t num_contacts = 0;
  if (!ReadUint32BE(pt, &pos, &num_contacts) ||
      num_contacts > kMaxSerializedEntries) {
    zero_pt();
    return absl::InvalidArgumentError("Corrupt contacts table in keystore");
  }
  for (uint32_t i = 0; i < num_contacts; ++i) {
    std::string name;
    if (!ReadLengthPrefixed(pt, &pos, &name)) {
      zero_pt();
      return absl::InvalidArgumentError("Truncated contact entry in keystore");
    }
    auto contact_poly_or = ReadPolynomial(pt, &pos);
    if (!contact_poly_or.ok()) {
      zero_pt();
      return contact_poly_or.status();
    }
    auto st = loaded.AddContact(name, *contact_poly_or);
    if (!st.ok()) {
      zero_pt();
      return st;
    }
  }

  std::string rot_seed;
  if (!ReadLengthPrefixed(pt, &pos, &rot_seed)) {
    zero_pt();
    return absl::InvalidArgumentError("Truncated rotation seed in keystore");
  }
  if (!rot_seed.empty()) {
    auto st = loaded.SetRotationSeed(rot_seed);
    SecureZero(rot_seed.data(), rot_seed.size());
    if (!st.ok()) {
      zero_pt();
      return st;
    }
  }

  uint32_t num_seeds = 0;
  if (!ReadUint32BE(pt, &pos, &num_seeds) ||
      num_seeds > kMaxSerializedEntries) {
    zero_pt();
    return absl::InvalidArgumentError("Corrupt contact seeds in keystore");
  }
  for (uint32_t i = 0; i < num_seeds; ++i) {
    std::string name;
    std::string seed;
    if (!ReadLengthPrefixed(pt, &pos, &name) ||
        !ReadLengthPrefixed(pt, &pos, &seed)) {
      SecureZero(seed.data(), seed.size());
      zero_pt();
      return absl::InvalidArgumentError("Truncated contact seed in keystore");
    }
    auto st = loaded.AddContactSeed(name, seed);
    SecureZero(seed.data(), seed.size());
    if (!st.ok()) {
      zero_pt();
      return st;
    }
  }

  if (pos != pt.size()) {
    zero_pt();
    return absl::InvalidArgumentError("Unexpected trailing data in keystore");
  }

  zero_pt();
  return loaded;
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
