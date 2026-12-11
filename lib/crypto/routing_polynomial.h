// lib/crypto/routing_polynomial.h
//
// Algebraic routing via polynomial encoding.
//
// Encodes source → destination routing in polynomial coefficients.
// Server performs ring operations without seeing endpoints.
//
// Key Idea:
//   R(x) = f(P_source, P_dest, message)
//   Server applies φ(R(x)) using ring homomorphisms
//   Polynomial "routes itself" to correct mailbox
//
// Author: bon-cdp (shakilflynn@gmail.com)
// Date: 2025-11-11

#ifndef F2CHAT_LIB_CRYPTO_ROUTING_POLYNOMIAL_H_
#define F2CHAT_LIB_CRYPTO_ROUTING_POLYNOMIAL_H_

#include <cstdint>
#include <vector>
#include "absl/status/status.h"
#include "absl/status/statusor.h"
#include "lib/crypto/encrypted_polynomial.h"
#include "lib/crypto/fhe_context.h"
#include "lib/crypto/polynomial.h"

namespace f2chat {

// Wreath product routing weights.
//
// For each network position p and character j:
//   w[p][j] = weight for character χⱼ at position p
//
// This encodes position-dependent routing decisions.
struct RoutingWeights {
  // weights[position][character]
  std::vector<std::vector<double>> weights;

  // Number of positions (network hops)
  int num_positions() const { return static_cast<int>(weights.size()); }

  // Number of characters (DFT basis size)
  int num_characters() const {
    return weights.empty() ? 0 : static_cast<int>(weights[0].size());
  }
};

// Training example for learning routing weights.
struct RoutingExample {
  Polynomial source_poly;       // Source polynomial ID
  Polynomial destination_poly;  // Destination polynomial ID
  Polynomial message_poly;      // Message to route
  Polynomial expected_output;   // Expected routed polynomial
};

// Routing polynomial encoder/decoder.
//
// Thread Safety: All methods are thread-safe (stateless operations).
class RoutingPolynomial {
 public:
  // Number of polynomial slots reserved for the 64-bit mailbox ID
  // (4 bits per slot across 16 slots = 64 bits, leaving kDegree - 16 slots
  // for message coefficients).
  static constexpr int kMailboxIDSlots = 16;

  // Encodes routing information: source → destination.
  //
  // Strategy:
  //   - Reversible algebraic encoding: message + destination (mod p)
  //   - Destination is recovered by subtracting recipient's polynomial ID
  //
  // Args:
  //   source_poly: Sender's polynomial ID
  //   destination_poly: Receiver's polynomial ID
  //   message_poly: Message content polynomial
  //
  // Returns:
  //   Routing polynomial R(x) that encodes destination
  //
  // Performance: O(n)
  static Polynomial EncodeRoute(
      const Polynomial& source_poly,
      const Polynomial& destination_poly,
      const Polynomial& message_poly);

  // Extracts message from routed polynomial.
  //
  // Inverse of EncodeRoute. Recipient uses their polynomial ID
  // to extract the original message.
  //
  // Args:
  //   routed_poly: Polynomial that arrived at destination
  //   my_poly_id: Recipient's polynomial ID
  //
  // Returns:
  //   Original message polynomial
  //   Error if extraction fails
  //
  // Performance: O(n)
  static absl::StatusOr<Polynomial> ExtractMessage(
      const Polynomial& routed_poly,
      const Polynomial& my_poly_id);

  // Creates uniform identity routing weights (1.0 everywhere) so that
  // sum_j 1.0 * Proj_χⱼ(p) == p identically in Z_p.
  static RoutingWeights CreateIdentityWeights(int num_positions,
                                              int num_characters);

  // Learns routing weights from training examples.
  //
  // Uses Eigen::BDCSVD least-squares (with centered modular residuals in
  // [-p/2, p/2] and exact Z_p fallback when modular wrap-around occurs):
  //   w* = argmin ||A w - b||
  // where A = character projections at each slot s mapped to s % num_positions,
  // b = expected outputs.
  //
  // Args:
  //   examples: Training data (source, dest, message, expected)
  //   num_positions: Network depth (number of hops)
  //   num_characters: DFT basis size
  //
  // Returns:
  //   Learned routing weights
  //   Error if inputs are invalid or solve fails
  //
  // Performance: O(p * k * |examples|) where p=positions, k=characters
  static absl::StatusOr<RoutingWeights> LearnRoutingWeights(
      const std::vector<RoutingExample>& examples,
      int num_positions,
      int num_characters);

  // Applies routing weights to polynomial (wreath product attention).
  //
  // Applies across all RingParams::kDegree slots using position
  // pos = slot % num_positions:
  //   output[slot] = round(Σⱼ w[pos][j] * Proj_χⱼ(input)[slot]) mod p
  //
  // Args:
  //   input: Input polynomial
  //   weights: Learned routing weights
  //
  // Returns:
  //   Output polynomial after applying position-dependent weights
  //   (or input unchanged if weights fail validation)
  //
  // Performance: O(n * k) where n=degree, k=characters
  static Polynomial ApplyRoutingWeights(
      const Polynomial& input,
      const RoutingWeights& weights);

  // Extracts 64-bit destination mailbox ID from the first kMailboxIDSlots
  // coefficients (4 bits per slot).
  static int64_t ExtractMailboxID(const Polynomial& poly);

  // Embeds 64-bit mailbox ID into the first kMailboxIDSlots coefficients
  // (4 bits per slot) and places message coefficients in the remaining slots.
  static Polynomial EmbedMailboxID(int64_t mailbox_id, const Polynomial& message);

  // Homomorphic routing APIs (server-side blind routing over FHE ciphertexts).

  // Homomorphically encodes route: Enc(message) + Enc(destination) (depth-0).
  static absl::StatusOr<EncryptedPolynomial> HomomorphicEncodeRoute(
      const EncryptedPolynomial& enc_source,
      const EncryptedPolynomial& enc_destination,
      const EncryptedPolynomial& enc_message,
      const FHEContext& fhe_ctx);

  // Homomorphically extracts message: Enc(routed) - Enc(my_poly_id) (depth-0).
  static absl::StatusOr<EncryptedPolynomial> HomomorphicExtractMessage(
      const EncryptedPolynomial& enc_routed,
      const EncryptedPolynomial& enc_my_poly_id,
      const FHEContext& fhe_ctx);

  // Homomorphically applies routing weights to an encrypted polynomial.
  //
  // Returns InvalidArgumentError if weights are malformed or contain
  // non-finite (NaN/Inf) entries. If weights are position-uniform across all
  // rows (within 1e-9), executes strictly at depth-0 via MultiplyScalar + Add.
  // If weights are position-dependent, requires
  // fhe_ctx.multiplicative_depth() >= 1 and uses slot-wise plaintext mask
  // multiplication (MultiplyPlaintext + Add).
  static absl::StatusOr<EncryptedPolynomial> HomomorphicApplyRoutingWeights(
      const EncryptedPolynomial& input,
      const RoutingWeights& weights,
      const FHEContext& fhe_ctx);
};

}  // namespace f2chat

#endif  // F2CHAT_LIB_CRYPTO_ROUTING_POLYNOMIAL_H_
