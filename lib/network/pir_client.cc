// lib/network/pir_client.cc
//
// Implementation of OpenFHE-native PIR client and 2-byte full-slot framing.

#include "lib/network/pir_client.h"

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <utility>
#include <vector>

#include "absl/status/status.h"
#include "absl/strings/str_format.h"
#include "lib/crypto/modular_math.h"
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

absl::StatusOr<std::vector<uint8_t>> SerializeEntriesBytes(
    const std::vector<MailboxEntry>& entries) {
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
  return raw_bytes;
}

}  // namespace

absl::StatusOr<std::vector<Polynomial>> EncodeBucketToPolynomialChunks(
    const std::vector<MailboxEntry>& entries) {
  if (entries.empty()) {
    return std::vector<Polynomial>{};
  }

  auto raw_bytes_or = SerializeEntriesBytes(entries);
  if (!raw_bytes_or.ok()) {
    return raw_bytes_or.status();
  }
  const std::vector<uint8_t>& raw_bytes = *raw_bytes_or;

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

absl::StatusOr<std::vector<std::vector<int64_t>>> EncodeBucketToRawSlotChunks(
    const std::vector<MailboxEntry>& entries,
    int slot_capacity) {
  if (slot_capacity <= 0) {
    return absl::InvalidArgumentError(absl::StrFormat(
        "slot_capacity must be positive, got %d", slot_capacity));
  }
  if (entries.empty()) {
    return std::vector<std::vector<int64_t>>{};
  }

  auto payload_or = SerializeEntriesBytes(entries);
  if (!payload_or.ok()) {
    return payload_or.status();
  }
  const std::vector<uint8_t>& payload = *payload_or;
  if (payload.size() > std::numeric_limits<uint32_t>::max()) {
    return absl::InvalidArgumentError(
        "Serialized bucket payload exceeds uint32_t length");
  }

  // Frame: [uint32_t payload_size][payload...], packed 2 bytes (uint16_t) / slot.
  std::vector<uint8_t> framed;
  framed.reserve(4 + payload.size() + 1);
  AppendUint32LE(framed, static_cast<uint32_t>(payload.size()));
  framed.insert(framed.end(), payload.begin(), payload.end());
  if (framed.size() % 2 != 0) {
    framed.push_back(0);
  }

  const size_t num_words = framed.size() / 2;
  const size_t cap = static_cast<size_t>(slot_capacity);
  const size_t num_chunks = (num_words + cap - 1) / cap;
  std::vector<std::vector<int64_t>> chunks;
  chunks.reserve(num_chunks);

  for (size_t c = 0; c < num_chunks; ++c) {
    const size_t word_start = c * cap;
    const size_t word_count = std::min(cap, num_words - word_start);
    std::vector<int64_t> slots(cap, 0);
    for (size_t i = 0; i < word_count; ++i) {
      const size_t byte_idx = (word_start + i) * 2;
      const uint16_t word = static_cast<uint16_t>(framed[byte_idx]) |
                            (static_cast<uint16_t>(framed[byte_idx + 1]) << 8);
      slots[i] = static_cast<int64_t>(word);
    }
    chunks.push_back(std::move(slots));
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

absl::StatusOr<std::vector<MailboxEntry>> DecodeRawSlotsToMailboxEntries(
    const std::vector<std::vector<int64_t>>& slot_chunks) {
  if (slot_chunks.empty()) {
    return std::vector<MailboxEntry>{};
  }

  size_t total_slots = 0;
  for (const auto& chunk : slot_chunks) {
    total_slots += chunk.size();
  }
  std::vector<uint8_t> framed;
  framed.reserve(total_slots * 2);

  for (const auto& chunk : slot_chunks) {
    for (int64_t raw_word : chunk) {
      // OpenFHE BGV PackedEncoding::Decode returns balanced residues in
      // [-(p-1)/2, (p-1)/2]; map back to [0, p-1] before checking uint16 bounds.
      const int64_t word = ModP(raw_word, RingParams::kModulus);
      if (word < 0 || word > 65535) {
        return absl::InternalError(absl::StrFormat(
            "Decrypted PIR slot value out of uint16 range [0, 65535]: %d",
            word));
      }
      framed.push_back(static_cast<uint8_t>(word & 0xFF));
      framed.push_back(static_cast<uint8_t>((word >> 8) & 0xFF));
    }
  }

  if (framed.size() < 4) {
    return absl::InvalidArgumentError(
        "Truncated PIR response: missing framed payload length");
  }
  const uint32_t payload_bytes = ReadUint32LE(framed.data());
  if (payload_bytes == 0) {
    return std::vector<MailboxEntry>{};
  }
  if (static_cast<size_t>(payload_bytes) > framed.size() - 4) {
    return absl::InvalidArgumentError(absl::StrFormat(
        "Truncated PIR response: payload_bytes %u exceeds buffer %zu",
        payload_bytes, framed.size() - 4));
  }

  std::vector<uint8_t> payload(
      framed.begin() + 4,
      framed.begin() + 4 + static_cast<std::ptrdiff_t>(payload_bytes));
  return DecodeBytesToMailboxEntries(payload);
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

  const int slot_cap = pir_ctx.slot_capacity();
  if (slot_cap <= 0) {
    return absl::FailedPreconditionError("Invalid PIR slot capacity");
  }

  const std::vector<int64_t> all_ones(static_cast<size_t>(slot_cap), 1);
  const std::vector<int64_t> all_zeros(static_cast<size_t>(slot_cap), 0);

  PIRQuery query;
  query.num_buckets = num_buckets;
  query.selectors.reserve(static_cast<size_t>(num_buckets));

  for (int64_t b = 0; b < num_buckets; ++b) {
    const std::vector<int64_t>& slots =
        (b == target_bucket) ? all_ones : all_zeros;
    auto ct_or = pir_ctx.EncryptRawSlots(slots, pir_pk);
    if (!ct_or.ok()) {
      return ct_or.status();
    }
    query.selectors.push_back(
        EncryptedPolynomial::FromCiphertext(std::move(ct_or).value()));
  }

  return query;
}

absl::StatusOr<PIRHypercubeQuery> PIRClient::GenerateHypercubeQuery(
    int64_t target_bucket,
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
  if (pir_ctx.multiplicative_depth() < 2) {
    return absl::FailedPreconditionError(
        "2D Hypercube PIR query requires multiplicative_depth >= 2");
  }
  if (!pir_pk) {
    return absl::InvalidArgumentError("PIR public key is null");
  }

  const int slot_cap = pir_ctx.slot_capacity();
  if (slot_cap <= 0) {
    return absl::FailedPreconditionError("Invalid PIR slot capacity");
  }

  int64_t rows = static_cast<int64_t>(
      std::ceil(std::sqrt(static_cast<double>(num_buckets))));
  rows = std::max<int64_t>(1, rows);
  const int64_t cols = (num_buckets + rows - 1) / rows;
  const int64_t target_row = target_bucket / cols;
  const int64_t target_col = target_bucket % cols;

  const std::vector<int64_t> all_ones(static_cast<size_t>(slot_cap), 1);
  const std::vector<int64_t> all_zeros(static_cast<size_t>(slot_cap), 0);

  PIRHypercubeQuery query;
  query.num_buckets = num_buckets;
  query.rows = rows;
  query.cols = cols;
  query.row_selectors.reserve(static_cast<size_t>(rows));
  query.col_selectors.reserve(static_cast<size_t>(cols));

  for (int64_t r = 0; r < rows; ++r) {
    auto ct_or = pir_ctx.EncryptRawSlots(
        (r == target_row) ? all_ones : all_zeros, pir_pk);
    if (!ct_or.ok()) return ct_or.status();
    query.row_selectors.push_back(
        EncryptedPolynomial::FromCiphertext(std::move(ct_or).value()));
  }
  for (int64_t c = 0; c < cols; ++c) {
    auto ct_or = pir_ctx.EncryptRawSlots(
        (c == target_col) ? all_ones : all_zeros, pir_pk);
    if (!ct_or.ok()) return ct_or.status();
    query.col_selectors.push_back(
        EncryptedPolynomial::FromCiphertext(std::move(ct_or).value()));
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

  std::vector<std::vector<int64_t>> decrypted_chunks;
  decrypted_chunks.reserve(response.encrypted_chunks.size());

  for (const auto& chunk : response.encrypted_chunks) {
    auto slots_or = pir_ctx.DecryptRawSlots(chunk.ciphertext(), pir_sk);
    if (!slots_or.ok()) {
      return slots_or.status();
    }
    decrypted_chunks.push_back(std::move(slots_or).value());
  }

  return pir_encoding::DecodeRawSlotsToMailboxEntries(decrypted_chunks);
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
