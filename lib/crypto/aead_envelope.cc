// lib/crypto/aead_envelope.cc

#include "lib/crypto/aead_envelope.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "absl/status/status.h"
#include "absl/strings/str_cat.h"
#include "lib/crypto/sha256.h"

namespace f2chat {
namespace {

constexpr char kMagic[4] = {'F', '2', 'E', '1'};

void AppendUint32BE(std::string& out, uint32_t value) {
  out.push_back(static_cast<char>((value >> 24) & 0xFFu));
  out.push_back(static_cast<char>((value >> 16) & 0xFFu));
  out.push_back(static_cast<char>((value >> 8) & 0xFFu));
  out.push_back(static_cast<char>(value & 0xFFu));
}

std::string DeriveSubkey(const std::string& key,
                         const char* domain,
                         const std::string& nonce,
                         const std::string& aad) {
  std::string msg;
  msg.reserve(32 + nonce.size() + 4 + aad.size());
  msg.append(domain);
  msg.append(nonce);
  AppendUint32BE(msg, static_cast<uint32_t>(aad.size()));
  msg.append(aad);
  const std::array<uint8_t, 32> digest = HmacSha256(key, msg);
  SecureZero(msg.data(), msg.size());
  return std::string(reinterpret_cast<const char*>(digest.data()),
                     digest.size());
}

void ApplySha256CtrStream(const std::string& k_enc,
                          const uint8_t* input,
                          uint8_t* output,
                          size_t len) {
  uint32_t counter = 0;
  size_t offset = 0;
  std::string block_input;
  block_input.resize(k_enc.size() + 4);
  std::copy(k_enc.begin(), k_enc.end(), block_input.begin());

  while (offset < len) {
    block_input[k_enc.size()] = static_cast<char>((counter >> 24) & 0xFFu);
    block_input[k_enc.size() + 1] = static_cast<char>((counter >> 16) & 0xFFu);
    block_input[k_enc.size() + 2] = static_cast<char>((counter >> 8) & 0xFFu);
    block_input[k_enc.size() + 3] = static_cast<char>(counter & 0xFFu);

    std::array<uint8_t, 32> keystream =
        Sha256(reinterpret_cast<const uint8_t*>(block_input.data()),
               block_input.size());
    const size_t take = std::min<size_t>(32, len - offset);
    for (size_t i = 0; i < take; ++i) {
      output[offset + i] = input[offset + i] ^ keystream[i];
    }
    SecureZero(keystream.data(), keystream.size());
    offset += take;
    ++counter;
  }
  SecureZero(block_input.data(), block_input.size());
}

std::array<uint8_t, 32> ComputeTag(const std::string& k_mac,
                                   const std::string& aad,
                                   const std::string& nonce,
                                   const std::string& ciphertext) {
  std::string mac_input;
  mac_input.reserve(24 + aad.size() + nonce.size() + ciphertext.size());
  mac_input.append("f2chat-aead-tag-v1");
  AppendUint32BE(mac_input, static_cast<uint32_t>(aad.size()));
  mac_input.append(aad);
  mac_input.append(nonce);
  mac_input.append(ciphertext);
  const auto tag = HmacSha256(k_mac, mac_input);
  SecureZero(mac_input.data(), mac_input.size());
  return tag;
}

}  // namespace

absl::StatusOr<std::string> AeadEnvelope::DeriveEpochKey(
    const std::string& shared_seed,
    int64_t epoch) {
  if (shared_seed.empty()) {
    return absl::InvalidArgumentError("shared_seed cannot be empty");
  }
  const std::string msg = absl::StrCat("f2chat-epoch-aead-v1:", epoch);
  const std::array<uint8_t, 32> digest = HmacSha256(shared_seed, msg);
  return std::string(reinterpret_cast<const char*>(digest.data()),
                     digest.size());
}

absl::StatusOr<std::string> AeadEnvelope::Seal(
    const std::string& key,
    const std::string& plaintext,
    const std::string& aad) {
  if (key.empty()) {
    return absl::InvalidArgumentError("AEAD key cannot be empty");
  }

  std::string nonce(kNonceSize, '\0');
  FillRandomBytes(reinterpret_cast<uint8_t*>(nonce.data()), kNonceSize);

  std::string k_enc = DeriveSubkey(key, "f2chat-aead-enc-v1:", nonce, aad);
  std::string k_mac = DeriveSubkey(key, "f2chat-aead-mac-v1:", nonce, aad);

  std::string ciphertext(plaintext.size(), '\0');
  if (!plaintext.empty()) {
    ApplySha256CtrStream(
        k_enc,
        reinterpret_cast<const uint8_t*>(plaintext.data()),
        reinterpret_cast<uint8_t*>(ciphertext.data()),
        plaintext.size());
  }

  std::array<uint8_t, 32> tag = ComputeTag(k_mac, aad, nonce, ciphertext);

  std::string out;
  out.reserve(kOverheadBytes + ciphertext.size());
  out.append(kMagic, kMagicSize);
  out.append(nonce);
  out.append(ciphertext);
  out.append(reinterpret_cast<const char*>(tag.data()), tag.size());

  SecureZero(k_enc.data(), k_enc.size());
  SecureZero(k_mac.data(), k_mac.size());
  SecureZero(tag.data(), tag.size());
  return out;
}

absl::StatusOr<std::string> AeadEnvelope::Open(
    const std::string& key,
    const std::string& envelope,
    const std::string& aad) {
  if (key.empty()) {
    return absl::InvalidArgumentError("AEAD key cannot be empty");
  }
  if (envelope.size() < kOverheadBytes) {
    return absl::InvalidArgumentError("Envelope truncated");
  }
  if (!std::equal(kMagic, kMagic + kMagicSize, envelope.data())) {
    return absl::InvalidArgumentError("Invalid envelope magic header");
  }

  const std::string nonce = envelope.substr(kMagicSize, kNonceSize);
  const size_t ct_len = envelope.size() - kOverheadBytes;
  const std::string ciphertext =
      envelope.substr(kMagicSize + kNonceSize, ct_len);
  const uint8_t* expected_tag =
      reinterpret_cast<const uint8_t*>(envelope.data() + kMagicSize + kNonceSize + ct_len);

  std::string k_enc = DeriveSubkey(key, "f2chat-aead-enc-v1:", nonce, aad);
  std::string k_mac = DeriveSubkey(key, "f2chat-aead-mac-v1:", nonce, aad);
  std::array<uint8_t, 32> computed_tag =
      ComputeTag(k_mac, aad, nonce, ciphertext);

  const bool mac_ok =
      ConstantTimeEqual(expected_tag, computed_tag.data(), kTagSize);
  SecureZero(k_mac.data(), k_mac.size());
  SecureZero(computed_tag.data(), computed_tag.size());

  if (!mac_ok) {
    SecureZero(k_enc.data(), k_enc.size());
    return absl::PermissionDeniedError("AEAD envelope authentication failed");
  }

  std::string plaintext(ct_len, '\0');
  if (ct_len > 0) {
    ApplySha256CtrStream(
        k_enc,
        reinterpret_cast<const uint8_t*>(ciphertext.data()),
        reinterpret_cast<uint8_t*>(plaintext.data()),
        ct_len);
  }
  SecureZero(k_enc.data(), k_enc.size());
  return plaintext;
}

absl::StatusOr<std::string> AeadEnvelope::CreateDummyEnvelope(
    size_t plaintext_size) {
  std::array<uint8_t, 32> dummy_key{};
  FillRandomBytes(dummy_key.data(), dummy_key.size());
  const std::string key_str(reinterpret_cast<const char*>(dummy_key.data()),
                            dummy_key.size());
  const std::string zeros(plaintext_size, '\0');
  auto env = Seal(key_str, zeros, "");
  SecureZero(dummy_key.data(), dummy_key.size());
  return env;
}

absl::StatusOr<std::string> AeadEnvelope::PackFrame(
    const std::string& header,
    const std::string& payload) {
  if (header.size() > 0xFFFFFFFFu) {
    return absl::InvalidArgumentError("Header exceeds uint32 capacity");
  }
  std::string out;
  out.reserve(4 + header.size() + payload.size());
  AppendUint32BE(out, static_cast<uint32_t>(header.size()));
  out.append(header);
  out.append(payload);
  return out;
}

absl::Status AeadEnvelope::UnpackFrame(const std::string& framed,
                                       std::string* out_header,
                                       std::string* out_payload) {
  if (out_header == nullptr || out_payload == nullptr) {
    return absl::InvalidArgumentError("Output pointers cannot be null");
  }
  if (framed.size() < 4) {
    return absl::InvalidArgumentError("Framed payload too short");
  }
  const uint32_t header_len =
      (static_cast<uint32_t>(static_cast<uint8_t>(framed[0])) << 24) |
      (static_cast<uint32_t>(static_cast<uint8_t>(framed[1])) << 16) |
      (static_cast<uint32_t>(static_cast<uint8_t>(framed[2])) << 8) |
      static_cast<uint32_t>(static_cast<uint8_t>(framed[3]));
  if (static_cast<size_t>(header_len) > framed.size() - 4) {
    return absl::InvalidArgumentError("Framed header length exceeds buffer");
  }
  *out_header = framed.substr(4, header_len);
  *out_payload = framed.substr(4 + header_len);
  return absl::OkStatus();
}

}  // namespace f2chat
