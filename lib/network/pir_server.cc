// lib/network/pir_server.cc
//
// Implementation of OpenFHE-native Depth-1 PIR server.

#include "lib/network/pir_server.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <vector>

#include "absl/status/status.h"
#include "absl/strings/str_format.h"
#include "lib/crypto/encrypted_polynomial.h"
#include "lib/crypto/polynomial.h"

namespace f2chat {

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

  const int64_t num_buckets = storage.num_buckets();
  std::vector<std::vector<Polynomial>> bucket_chunks(
      static_cast<size_t>(num_buckets));
  size_t max_chunks = 0;

  for (int64_t b = 0; b < num_buckets; ++b) {
    auto entries_or = storage.GetBucketEntries(b);
    if (!entries_or.ok()) {
      return entries_or.status();
    }
    auto chunks_or =
        pir_encoding::EncodeBucketToPolynomialChunks(entries_or.value());
    if (!chunks_or.ok()) {
      return chunks_or.status();
    }
    max_chunks = std::max(max_chunks, chunks_or.value().size());
    bucket_chunks[static_cast<size_t>(b)] = std::move(chunks_or).value();
  }

  PIRResponse response;
  response.num_buckets = num_buckets;
  if (max_chunks == 0) {
    return response;
  }

  response.encrypted_chunks.reserve(max_chunks);
  const Polynomial zero_poly;

  for (size_t c = 0; c < max_chunks; ++c) {
    const Polynomial& pt0 =
        (c < bucket_chunks[0].size()) ? bucket_chunks[0][c] : zero_poly;
    auto acc_or = query.selectors[0].MultiplyPlaintext(pt0, pir_ctx);
    if (!acc_or.ok()) {
      return acc_or.status();
    }
    EncryptedPolynomial acc = std::move(acc_or).value();

    for (int64_t b = 1; b < num_buckets; ++b) {
      const size_t bi = static_cast<size_t>(b);
      const Polynomial& pt_b =
          (c < bucket_chunks[bi].size()) ? bucket_chunks[bi][c] : zero_poly;
      auto prod_or = query.selectors[bi].MultiplyPlaintext(pt_b, pir_ctx);
      if (!prod_or.ok()) {
        return prod_or.status();
      }
      auto sum_or = acc.Add(prod_or.value(), pir_ctx);
      if (!sum_or.ok()) {
        return sum_or.status();
      }
      acc = std::move(sum_or).value();
    }

    response.encrypted_chunks.push_back(std::move(acc));
  }

  return response;
}

}  // namespace f2chat
