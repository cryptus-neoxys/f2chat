// lib/network/protocol_types.h
//
// Wire-level packet structures exchanged between untrusted RelayServer and
// client endpoints. Contains NO secret keys, identities, or FHE internals.

#ifndef F2CHAT_LIB_NETWORK_PROTOCOL_TYPES_H_
#define F2CHAT_LIB_NETWORK_PROTOCOL_TYPES_H_

#include <cstdint>
#include <string>

namespace f2chat {

// Client-to-server submission for Mode 1 (Ephemeral Blind FHE Routing).
// The server evaluates SheafRouter::RouteFHE on the three FHE ciphertexts
// under the sender's fresh ephemeral EvalKey, then packs |sealed_ephemeral_sk|
// alongside the routed ciphertext without ever holding any PrivateKey.
struct BlindFHEPacket {
  int64_t target_bucket = -1;
  std::string sealed_ephemeral_sk;
  std::string serialized_enc_message;
  std::string serialized_enc_source;
  std::string serialized_enc_destination;
};

// Client-to-server submission for Mode 2 (Compact Fixed-Size AEAD Envelope).
// Fits inside a single PIR ciphertext chunk after EpochDeliveryBatcher padding.
struct CompactPacket {
  int64_t target_bucket = -1;
  std::string sealed_envelope;
};

}  // namespace f2chat

#endif  // F2CHAT_LIB_NETWORK_PROTOCOL_TYPES_H_
