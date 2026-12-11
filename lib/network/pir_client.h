// lib/network/pir_client.h
//
// OpenFHE-native Depth-1 Private Information Retrieval (PIR) client.
//
// Query encrypts an indicator vector over M buckets: Enc(1...1) at
// `target_bucket` and Enc(0...0) at all other buckets, under a Depth-1
// FHEContext. Server multiplies each bucket's plaintext byte-packed polynomial
// chunks by the corresponding selector and sums across buckets (zero ct-ct
// multiplications, zero rotations, zero bootstrapping).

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

// Encrypted PIR query containing one selector ciphertext per bucket.
struct PIRQuery {
  std::vector<EncryptedPolynomial> selectors;
  int64_t num_buckets = 0;
};

// Encrypted PIR response containing chunked polynomial dot products.
struct PIRResponse {
  std::vector<EncryptedPolynomial> encrypted_chunks;
  int64_t num_buckets = 0;
};

// Shared bucket framing helpers between PIRClient and PIRServer.
//
// Framing format (little-endian):
//   [uint32_t count][uint64_t epoch_0][uint32_t len_0][bytes_0]...
// Packed 1 byte (0..255) per Polynomial slot (RingParams::kDegree bytes/chunk).
namespace pir_encoding {

// Encodes a bucket's entries into zero-padded Polynomial chunks.
// Returns an empty vector if `entries` is empty.
absl::StatusOr<std::vector<Polynomial>> EncodeBucketToPolynomialChunks(
    const std::vector<MailboxEntry>& entries);

// Parses a length-prefixed MailboxEntry list from unpacked response bytes.
absl::StatusOr<std::vector<MailboxEntry>> DecodeBytesToMailboxEntries(
    const std::vector<uint8_t>& raw_bytes);

}  // namespace pir_encoding

// Client-side PIR query generation and response extraction.
class PIRClient {
 public:
  // Generates an encrypted one-hot PIR query for `target_bucket` in
  // `[0, num_buckets)`. Requires `pir_ctx.multiplicative_depth() >= 1`.
  static absl::StatusOr<PIRQuery> GenerateQuery(int64_t target_bucket,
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
