// lib/network/pir_client.h
//
// OpenFHE-native Private Information Retrieval (PIR) client.
//
// Supports two server-blind query modes over full-ring-slot 2-byte-packed
// chunks (uint16_t per slot, up to FHEContext::slot_capacity() slots/chunk):
//   1. 1D Depth-1 (ct x pt): O(K) encrypted indicator selectors, zero ct-ct
//      multiplications, zero rotations.
//   2. 2D Hypercube Depth-2 (ct x pt + ct x ct): O(sqrt(K)) row + column
//      encrypted selectors (requires multiplicative_depth() >= 2).

#ifndef F2CHAT_LIB_NETWORK_PIR_CLIENT_H_
#define F2CHAT_LIB_NETWORK_PIR_CLIENT_H_

#include <cstdint>
#include <vector>

#include "absl/status/statusor.h"
#include "lib/crypto/encrypted_polynomial.h"
#include "lib/crypto/fhe_context.h"
#include "lib/crypto/polynomial.h"
#include "lib/network/encrypted_mailbox.h"

namespace f2chat {

// Encrypted 1D PIR query containing one full-slot selector ciphertext/bucket.
struct PIRQuery {
  std::vector<EncryptedPolynomial> selectors;
  int64_t num_buckets = 0;
};

// Encrypted 2D Hypercube PIR query containing O(sqrt(K)) row + col selectors.
struct PIRHypercubeQuery {
  std::vector<EncryptedPolynomial> row_selectors;
  std::vector<EncryptedPolynomial> col_selectors;
  int64_t num_buckets = 0;
  int64_t rows = 0;
  int64_t cols = 0;
};

// Encrypted PIR response containing full-slot chunked inner products.
struct PIRResponse {
  std::vector<EncryptedPolynomial> encrypted_chunks;
  int64_t num_buckets = 0;
};

// Shared bucket framing helpers between PIRClient and PIRServer.
//
// Legacy framing format (little-endian, 1 byte/slot over kDegree):
//   [uint32_t count][uint64_t epoch_0][uint32_t len_0][bytes_0]...
//
// Full-slot 2-byte framing format (little-endian, uint16_t/slot over slot_cap):
//   [uint32_t payload_bytes][uint32_t count][uint64_t epoch_0][uint32_t len_0]...
namespace pir_encoding {

// Encodes a bucket's entries into legacy kDegree 1-byte/slot Polynomial chunks.
absl::StatusOr<std::vector<Polynomial>> EncodeBucketToPolynomialChunks(
    const std::vector<MailboxEntry>& entries);

// Encodes a bucket's entries into raw full-slot 2-byte/slot chunks
// (uint16_t in [0, 65535] per slot across `slot_capacity` slots).
absl::StatusOr<std::vector<std::vector<int64_t>>> EncodeBucketToRawSlotChunks(
    const std::vector<MailboxEntry>& entries,
    int slot_capacity);

// Parses a length-prefixed MailboxEntry list from unpacked response bytes.
absl::StatusOr<std::vector<MailboxEntry>> DecodeBytesToMailboxEntries(
    const std::vector<uint8_t>& raw_bytes);

// Decodes 2-byte/slot decrypted slot chunks into MailboxEntry objects.
absl::StatusOr<std::vector<MailboxEntry>> DecodeRawSlotsToMailboxEntries(
    const std::vector<std::vector<int64_t>>& slot_chunks);

}  // namespace pir_encoding

// Client-side PIR query generation and response extraction.
class PIRClient {
 public:
  // Generates a 1D Depth-1 one-hot PIR query for `target_bucket` in
  // `[0, num_buckets)`. Requires `pir_ctx.multiplicative_depth() >= 1`.
  static absl::StatusOr<PIRQuery> GenerateQuery(int64_t target_bucket,
                                                int64_t num_buckets,
                                                const PublicKey& pir_pk,
                                                const FHEContext& pir_ctx);

  // Generates a 2D Depth-2 hypercube PIR query with O(sqrt(num_buckets))
  // ciphertexts. Requires `pir_ctx.multiplicative_depth() >= 2`.
  static absl::StatusOr<PIRHypercubeQuery> GenerateHypercubeQuery(
      int64_t target_bucket,
      int64_t num_buckets,
      const PublicKey& pir_pk,
      const FHEContext& pir_ctx);

  // Decrypts `response` with `pir_sk` under `pir_ctx` and unpacks the
  // target bucket's MailboxEntry list.
  static absl::StatusOr<std::vector<MailboxEntry>> ExtractResponse(
      const PIRResponse& response,
      const PrivateKey& pir_sk,
      const FHEContext& pir_ctx);

  // Extracts `response` entries and deserializes each inner ciphertext using
  // `routing_ctx`.
  static absl::StatusOr<std::vector<EncryptedPolynomial>> ExtractCiphertexts(
      const PIRResponse& response,
      const PrivateKey& pir_sk,
      const FHEContext& pir_ctx,
      const FHEContext& routing_ctx);
};

}  // namespace f2chat

#endif  // F2CHAT_LIB_NETWORK_PIR_CLIENT_H_
