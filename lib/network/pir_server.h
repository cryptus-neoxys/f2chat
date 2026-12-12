// lib/network/pir_server.h
//
// OpenFHE-native Depth-1 and Depth-2 2D Hypercube PIR server.
//
// Evaluates encrypted PIR queries against EncryptedMailboxStorage using full
// ring-slot 2-byte-packed chunks without ever holding PrivateKey.

#ifndef F2CHAT_LIB_NETWORK_PIR_SERVER_H_
#define F2CHAT_LIB_NETWORK_PIR_SERVER_H_

#include "absl/status/statusor.h"
#include "lib/crypto/fhe_context.h"
#include "lib/network/encrypted_mailbox.h"
#include "lib/network/pir_client.h"

namespace f2chat {

// Server-side blind PIR query processor.
class PIRServer {
 public:
  // Evaluates a 1D Depth-1 (ct x pt) `query` homomorphically across all buckets
  // of `storage` under `pir_ctx` (requires `pir_ctx.multiplicative_depth() >= 1`).
  static absl::StatusOr<PIRResponse> ProcessQuery(
      const PIRQuery& query,
      const EncryptedMailboxStorage& storage,
      const FHEContext& pir_ctx);

  // Evaluates a 2D Depth-2 (ct x pt + ct x ct) hypercube query across all
  // buckets of `storage` under `pir_ctx` (requires `multiplicative_depth() >= 2`).
  static absl::StatusOr<PIRResponse> ProcessHypercubeQuery(
      const PIRHypercubeQuery& query,
      const EncryptedMailboxStorage& storage,
      const FHEContext& pir_ctx);
};

}  // namespace f2chat

#endif  // F2CHAT_LIB_NETWORK_PIR_SERVER_H_
