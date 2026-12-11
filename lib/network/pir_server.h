// lib/network/pir_server.h
//
// OpenFHE-native Depth-1 Private Information Retrieval (PIR) server.
//
// Processes PIRQuery against EncryptedMailboxStorage using only plaintext
// slot-wise multiplication (EvalMult(ct, pt)) and homomorphic addition.
// Never inspects target_bucket and never holds PrivateKey.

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
  // Evaluates `query` homomorphically across all buckets of `storage` under
  // `pir_ctx` (requires `pir_ctx.multiplicative_depth() >= 1`).
  static absl::StatusOr<PIRResponse> ProcessQuery(
      const PIRQuery& query,
      const EncryptedMailboxStorage& storage,
      const FHEContext& pir_ctx);
};

}  // namespace f2chat

#endif  // F2CHAT_LIB_NETWORK_PIR_SERVER_H_
