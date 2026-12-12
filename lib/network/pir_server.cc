// lib/network/pir_server.cc
//
// Implementation of OpenFHE-native Depth-1 and Depth-2 2D Hypercube PIR server.

#include "lib/network/pir_server.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <utility>
#include <vector>

#include "absl/status/status.h"
#include "absl/strings/str_format.h"
#include "lib/crypto/encrypted_polynomial.h"

namespace f2chat {
namespace {

absl::StatusOr<std::vector<std::vector<std::vector<int64_t>>>>
EncodeStorageBuckets(const EncryptedMailboxStorage& storage,
                     int slot_capacity,
                     size_t* out_max_chunks) {
  const int64_t num_buckets = storage.num_buckets();
  std::vector<std::vector<std::vector<int64_t>>> bucket_chunks(
      static_cast<size_t>(num_buckets));
  size_t max_chunks = 0;

  for (int64_t b = 0; b < num_buckets; ++b) {
    auto entries_or = storage.GetBucketEntries(b);
    if (!entries_or.ok()) {
      return entries_or.status();
    }
    auto chunks_or = pir_encoding::EncodeBucketToRawSlotChunks(
        entries_or.value(), slot_capacity);
    if (!chunks_or.ok()) {
      return chunks_or.status();
    }
    max_chunks = std::max(max_chunks, chunks_or.value().size());
    bucket_chunks[static_cast<size_t>(b)] = std::move(chunks_or).value();
  }

  *out_max_chunks = max_chunks;
  return bucket_chunks;
}

}  // namespace

absl::StatusOr<PIRResponse> PIRServer::ProcessQuery(
    const PIRQuery& query,
    const EncryptedMailboxStorage& storage,
    const FHEContext& pir_ctx) {
  if (pir_ctx.multiplicative_depth() < 1) {
    return absl::FailedPreconditionError(
        "PIR query processing requires multiplicative_depth >= 1");
  }
  if (query.num_buckets <= 0) {
    return absl::InvalidArgumentError(absl::StrFormat(
        "query.num_buckets must be positive, got %d", query.num_buckets));
  }
  if (query.num_buckets != storage.num_buckets()) {
    return absl::InvalidArgumentError(absl::StrFormat(
        "Bucket count mismatch: query has %d, storage has %d",
        query.num_buckets, storage.num_buckets()));
  }
  if (static_cast<int64_t>(query.selectors.size()) != query.num_buckets) {
    return absl::InvalidArgumentError(absl::StrFormat(
        "Selector count %zu does not match num_buckets %d",
        query.selectors.size(), query.num_buckets));
  }
  for (int64_t b = 0; b < query.num_buckets; ++b) {
    if (!query.selectors[static_cast<size_t>(b)].ciphertext()) {
      return absl::InvalidArgumentError(absl::StrFormat(
          "Selector ciphertext at bucket %d is null", b));
    }
  }

  const int slot_cap = pir_ctx.slot_capacity();
  size_t max_chunks = 0;
  auto bucket_chunks_or =
      EncodeStorageBuckets(storage, slot_cap, &max_chunks);
  if (!bucket_chunks_or.ok()) {
    return bucket_chunks_or.status();
  }
  const auto& bucket_chunks = *bucket_chunks_or;

  PIRResponse response;
  response.num_buckets = query.num_buckets;
  if (max_chunks == 0) {
    return response;
  }

  response.encrypted_chunks.reserve(max_chunks);
  const std::vector<int64_t> zero_slots(static_cast<size_t>(slot_cap), 0);

  for (size_t c = 0; c < max_chunks; ++c) {
    const std::vector<int64_t>& pt0 =
        (c < bucket_chunks[0].size()) ? bucket_chunks[0][c] : zero_slots;
    auto acc_or = pir_ctx.HomomorphicMultiplyRawPlaintext(
        query.selectors[0].ciphertext(), pt0);
    if (!acc_or.ok()) {
      return acc_or.status();
    }
    Ciphertext acc = std::move(acc_or).value();

    for (int64_t b = 1; b < query.num_buckets; ++b) {
      const size_t bi = static_cast<size_t>(b);
      if (c >= bucket_chunks[bi].size()) {
        continue;
      }
      auto prod_or = pir_ctx.HomomorphicMultiplyRawPlaintext(
          query.selectors[bi].ciphertext(), bucket_chunks[bi][c]);
      if (!prod_or.ok()) {
        return prod_or.status();
      }
      auto sum_or = pir_ctx.HomomorphicAdd(acc, prod_or.value());
      if (!sum_or.ok()) {
        return sum_or.status();
      }
      acc = std::move(sum_or).value();
    }

    response.encrypted_chunks.push_back(
        EncryptedPolynomial::FromCiphertext(std::move(acc)));
  }

  return response;
}

absl::StatusOr<PIRResponse> PIRServer::ProcessHypercubeQuery(
    const PIRHypercubeQuery& query,
    const EncryptedMailboxStorage& storage,
    const FHEContext& pir_ctx) {
  if (pir_ctx.multiplicative_depth() < 2) {
    return absl::FailedPreconditionError(
        "2D Hypercube PIR processing requires multiplicative_depth >= 2");
  }
  if (query.num_buckets <= 0 || query.rows <= 0 || query.cols <= 0) {
    return absl::InvalidArgumentError(
        "Hypercube query dimensions and num_buckets must be positive");
  }
  if (query.num_buckets != storage.num_buckets()) {
    return absl::InvalidArgumentError(absl::StrFormat(
        "Bucket count mismatch: query has %d, storage has %d",
        query.num_buckets, storage.num_buckets()));
  }
  if (query.rows * query.cols < query.num_buckets) {
    return absl::InvalidArgumentError(
        "Hypercube rows * cols must cover num_buckets");
  }
  if (static_cast<int64_t>(query.row_selectors.size()) != query.rows ||
      static_cast<int64_t>(query.col_selectors.size()) != query.cols) {
    return absl::InvalidArgumentError(
        "Hypercube selector counts do not match rows/cols");
  }
  for (int64_t r = 0; r < query.rows; ++r) {
    if (!query.row_selectors[static_cast<size_t>(r)].ciphertext()) {
      return absl::InvalidArgumentError(absl::StrFormat(
          "Row selector ciphertext at %d is null", r));
    }
  }
  for (int64_t c = 0; c < query.cols; ++c) {
    if (!query.col_selectors[static_cast<size_t>(c)].ciphertext()) {
      return absl::InvalidArgumentError(absl::StrFormat(
          "Column selector ciphertext at %d is null", c));
    }
  }

  const int slot_cap = pir_ctx.slot_capacity();
  size_t max_chunks = 0;
  auto bucket_chunks_or =
      EncodeStorageBuckets(storage, slot_cap, &max_chunks);
  if (!bucket_chunks_or.ok()) {
    return bucket_chunks_or.status();
  }
  const auto& bucket_chunks = *bucket_chunks_or;

  PIRResponse response;
  response.num_buckets = query.num_buckets;
  if (max_chunks == 0) {
    return response;
  }

  response.encrypted_chunks.reserve(max_chunks);
  const std::vector<int64_t> zero_slots(static_cast<size_t>(slot_cap), 0);

  for (size_t chunk_idx = 0; chunk_idx < max_chunks; ++chunk_idx) {
    std::optional<Ciphertext> total_acc;

    for (int64_t col = 0; col < query.cols; ++col) {
      std::optional<Ciphertext> col_acc;
      for (int64_t row = 0; row < query.rows; ++row) {
        const int64_t bucket_id = row * query.cols + col;
        if (bucket_id >= query.num_buckets) {
          continue;
        }
        const size_t bi = static_cast<size_t>(bucket_id);
        if (chunk_idx >= bucket_chunks[bi].size()) {
          continue;
        }
        auto term_or = pir_ctx.HomomorphicMultiplyRawPlaintext(
            query.row_selectors[static_cast<size_t>(row)].ciphertext(),
            bucket_chunks[bi][chunk_idx]);
        if (!term_or.ok()) return term_or.status();
        if (!col_acc.has_value()) {
          col_acc = std::move(term_or).value();
        } else {
          auto sum_or = pir_ctx.HomomorphicAdd(*col_acc, term_or.value());
          if (!sum_or.ok()) return sum_or.status();
          col_acc = std::move(sum_or).value();
        }
      }

      if (!col_acc.has_value()) {
        continue;
      }

      // Depth-2 ct x ct multiplication with the column selector.
      auto selected_col_or = pir_ctx.HomomorphicMultiplyCiphertexts(
          *col_acc,
          query.col_selectors[static_cast<size_t>(col)].ciphertext());
      if (!selected_col_or.ok()) return selected_col_or.status();

      if (!total_acc.has_value()) {
        total_acc = std::move(selected_col_or).value();
      } else {
        auto sum_or =
            pir_ctx.HomomorphicAdd(*total_acc, selected_col_or.value());
        if (!sum_or.ok()) return sum_or.status();
        total_acc = std::move(sum_or).value();
      }
    }

    if (!total_acc.has_value()) {
      auto z_or = pir_ctx.HomomorphicMultiplyRawPlaintext(
          query.row_selectors[0].ciphertext(), zero_slots);
      if (!z_or.ok()) return z_or.status();
      auto zz_or = pir_ctx.HomomorphicMultiplyCiphertexts(
          z_or.value(), query.col_selectors[0].ciphertext());
      if (!zz_or.ok()) return zz_or.status();
      total_acc = std::move(zz_or).value();
    }

    response.encrypted_chunks.push_back(
        EncryptedPolynomial::FromCiphertext(std::move(*total_acc)));
  }

  return response;
}

}  // namespace f2chat
