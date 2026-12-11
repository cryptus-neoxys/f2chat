// lib/network/pir_client.cc
//
// Implementation of OpenFHE-native Depth-1 PIR client and framing helpers.

#include "lib/network/pir_client.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <utility>
#include <vector>

#include "absl/status/status.h"
#include "absl/strings/str_format.h"
#include "lib/crypto/polynomial_params.h"

namespace f2chat {
namespace pir_encoding {
namespace {

void AppendUint32LE(std::vector<uint8_t>& out, uint32_t value) {
  for (int i = 0; i < 4; ++i) {
    out.push_back(static_cast<uint8_t>((value >> (8 * i)) & 0xFF));
  }
}

void AppendUint64LE(std::vector<uint8_t>& out, uint64_t value) {
  for (int i = 0; i < 8; ++i) {
    out.push_back(static_cast<uint8_t>((value >> (8 * i)) & 0xFF));
  }
}

uint32_t ReadUint32LE(const uint8_t* data) {
  uint32_t value = 0;
  for (int i = 0; i < 4; ++i) {
    value |= static_cast<uint32_t>(data[i]) << (8 * i);
  }
  return value;
}

uint64_t ReadUint64LE(const uint8_t* data) {
  uint64_t value = 0;
  for (int i = 0; i < 8; ++i) {
    value |= static_cast<uint64_t>(data[i]) << (8 * i);
  }
  return value;
}

}  // namespace

absl::StatusOr<std::vector<Polynomial>> EncodeBucketToPolynomialChunks(
    const std::vector<MailboxEntry>& entries) {
  if (entries.empty()) {
    return std::vector<Polynomial>{};
  }

  if (entries.size() > std::numeric_limits<uint32_t>::max()) {
    return absl::InvalidArgumentError(
        "Bucket entry count exceeds uint32_t capacity");
  }

  size_t total_bytes = 4;
  for (const auto& entry : entries) {
    if (entry.serialized_ciphertext.size() >
        std::numeric_limits<uint32_t>::max()) {
      return absl::InvalidArgumentError(
          "MailboxEntry serialized ciphertext exceeds uint32_t capacity");
    }
    const size_t entry_bytes = 12 + entry.serialized_ciphertext.size();
    if (entry_bytes > std::numeric_limits<size_t>::max() - total_bytes) {
      return absl::InvalidArgumentError("Encoded bucket size overflows size_t");
    }
    total_bytes += entry_bytes;
  }

  std::vector<uint8_t> raw_bytes;
  raw_bytes.reserve(total_bytes);
  AppendUint32LE(raw_bytes, static_cast<uint32_t>(entries.size()));
  for (const auto& entry : entries) {
    AppendUint64LE(raw_bytes, static_cast<uint64_t>(entry.epoch));
    AppendUint32LE(raw_bytes,
                   static_cast<uint32_t>(entry.serialized_ciphertext.size()));
    raw_bytes.insert(raw_bytes.end(), entry.serialized_ciphertext.begin(),
                     entry.serialized_ciphertext.end());
  }

  const size_t chunk_size = static_cast<size_t>(RingParams::kDegree);
  const size_t num_chunks = (raw_bytes.size() + chunk_size - 1) / chunk_size;
  std::vector<Polynomial> chunks;
  chunks.reserve(num_chunks);

  for (size_t c = 0; c < num_chunks; ++c) {
    const size_t start = c * chunk_size;
    const size_t count = std::min(chunk_size, raw_bytes.size() - start);
    std::vector<int64_t> slots(chunk_size, 0);
    for (size_t i = 0; i < count; ++i) {
      slots[i] = static_cast<int64_t>(raw_bytes[start + i]);
    }
    chunks.emplace_back(slots);
  }

  return chunks;
}

absl::StatusOr<std::vector<MailboxEntry>> DecodeBytesToMailboxEntries(
    const std::vector<uint8_t>& raw_bytes) {
  if (raw_bytes.empty()) {
    return std::vector<MailboxEntry>{};
  }

  if (raw_bytes.size() < 4) {
    return absl::InvalidArgumentError(
        "Truncated PIR response: missing entry count");
  }

  const uint32_t count = ReadUint32LE(raw_bytes.data());
  size_t offset = 4;

  // Each entry requires at least a 12-byte header (8B epoch + 4B length).
  if (static_cast<uint64_t>(count) * 12 > raw_bytes.size() - offset) {
    return absl::InvalidArgumentError(absl::StrFormat(
        "Malformed PIR response: entry count %u exceeds buffer size %zu",
        count, raw_bytes.size()));
  }

  std::vector<MailboxEntry> entries;
  entries.reserve(count);

  for (uint32_t i = 0; i < count; ++i) {
    if (raw_bytes.size() - offset < 12) {
      return absl::InvalidArgumentError(
          "Truncated PIR response: incomplete entry header");
    }

    const uint64_t raw_epoch = ReadUint64LE(raw_bytes.data() + offset);
    const uint32_t len = ReadUint32LE(raw_bytes.data() + offset + 8);
    offset += 12;

    if (static_cast<size_t>(len) > raw_bytes.size() - offset) {
      return absl::InvalidArgumentError(absl::StrFormat(
          "Truncated PIR response: entry %u length %u exceeds remaining %zu",
          i, len, raw_bytes.size() - offset));
    }

    std::string serialized_ct(
        raw_bytes.begin() + static_cast<std::ptrdiff_t>(offset),
        raw_bytes.begin() + static_cast<std::ptrdiff_t>(offset + len));
    offset += len;

    entries.push_back(
        MailboxEntry{std::move(serialized_ct), static_cast<int64_t>(raw_epoch)});
  }

  return entries;
}

}  // namespace pir_encoding

absl::StatusOr<PIRQuery> PIRClient::GenerateQuery(int64_t target_bucket,
                                                  int64_t num_buckets,
                                                  const PublicKey& pir_pk,
                                                  const FHEContext& pir_ctx) {
  if (num_buckets <= 0) {
    return absl::InvalidArgumentError(absl::StrFormat(
        "num_buckets must be positive, got %d", num_buckets));
  }
  if (target_bucket < 0 || target_bucket >= num_buckets) {
    return absl::InvalidArgumentError(absl::StrFormat(
        "target_bucket %d out of range [0, %d)", target_bucket, num_buckets));
  }
  if (pir_ctx.multiplicative_depth() < 1) {
    return absl::FailedPreconditionError(
        "PIR query generation requires multiplicative_depth >= 1");
  }
  if (!pir_pk) {
    return absl::InvalidArgumentError("PIR public key is null");
  }

  const Polynomial one_poly(std::vector<int64_t>(RingParams::kDegree, 1));
  const Polynomial zero_poly;

  PIRQuery query;
  query.num_buckets = num_buckets;
  query.selectors.reserve(static_cast<size_t>(num_buckets));

  for (int64_t b = 0; b < num_buckets; ++b) {
    const Polynomial& selector_pt =
        (b == target_bucket) ? one_poly : zero_poly;
    auto enc_or = EncryptedPolynomial::Encrypt(selector_pt, pir_pk, pir_ctx);
    if (!enc_or.ok()) {
      return enc_or.status();
    }
    query.selectors.push_back(std::move(enc_or).value());
  }

  return query;
}

absl::StatusOr<std::vector<MailboxEntry>> PIRClient::ExtractResponse(
    const PIRResponse& response,
    const PrivateKey& pir_sk,
    const FHEContext& pir_ctx) {
  if (response.num_buckets < 0) {
    return absl::InvalidArgumentError(absl::StrFormat(
        "num_buckets must be non-negative, got %d", response.num_buckets));
  }
  if (!response.encrypted_chunks.empty() && response.num_buckets <= 0) {
    return absl::InvalidArgumentError(absl::StrFormat(
        "num_buckets must be positive when encrypted_chunks is non-empty, got %d",
        response.num_buckets));
  }
  if (!pir_sk) {
    return absl::InvalidArgumentError("PIR private key is null");
  }
  if (response.encrypted_chunks.empty()) {
    return std::vector<MailboxEntry>{};
  }

  std::vector<uint8_t> raw_bytes;
  raw_bytes.reserve(response.encrypted_chunks.size() *
                    static_cast<size_t>(RingParams::kDegree));

  for (const auto& chunk : response.encrypted_chunks) {
    auto poly_or = chunk.Decrypt(pir_sk, pir_ctx);
    if (!poly_or.ok()) {
      return poly_or.status();
    }

    for (int64_t coeff : poly_or.value().coefficients()) {
      if (coeff < 0 || coeff > 255) {
        return absl::InternalError(absl::StrFormat(
            "Decrypted PIR slot value out of byte range [0, 255]: %d", coeff));
      }
      raw_bytes.push_back(static_cast<uint8_t>(coeff));
    }
  }

  return pir_encoding::DecodeBytesToMailboxEntries(raw_bytes);
}

absl::StatusOr<std::vector<EncryptedPolynomial>>
PIRClient::ExtractCiphertexts(const PIRResponse& response,
                                const PrivateKey& pir_sk,
                                const FHEContext& pir_ctx,
                                const FHEContext& routing_ctx) {
  auto entries_or = ExtractResponse(response, pir_sk, pir_ctx);
  if (!entries_or.ok()) {
    return entries_or.status();
  }

  std::vector<EncryptedPolynomial> ciphertexts;
  ciphertexts.reserve(entries_or.value().size());

  for (const auto& entry : entries_or.value()) {
    auto ct_or = EncryptedPolynomial::Deserialize(entry.serialized_ciphertext,
                                                  routing_ctx);
    if (!ct_or.ok()) {
      return ct_or.status();
    }
    ciphertexts.push_back(std::move(ct_or).value());
  }

  return ciphertexts;
}

}  // namespace f2chat
