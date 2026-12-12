# f2chat AI Coding Instructions

## Project Overview

`f2chat` is a metadata-private messaging system using **Fully Homomorphic Encryption (FHE)** (OpenFHE v1.2.1 BGV) and **Sheaf-Wreath Attention**.
The system combines two FHE layers so the server never holds a `PrivateKey` and never decrypts user data:

1. **Layer 1 — Depth-0 Blind Routing & Anonymity Buckets**:
   - Server performs homomorphic addition, subtraction, scalar multiplication, and cyclic slot rotation (`EncryptedPolynomial`, `RoutingPolynomial::HomomorphicEncodeRoute`, `SheafRouter::RouteFHE`, `EncryptedMailbox::ComputeMailboxID_FHE`) at **Depth-0** (no `ct × ct` multiplication, no bootstrapping).
   - Note: `RoutingPolynomial::HomomorphicApplyRoutingWeights` runs at **Depth-0** for position-uniform weights (`MultiplyScalar` + `Add`), and requires `multiplicative_depth >= 1` (`MultiplyPlaintext` + `Add`) when position-dependent weights are used.
   - Messages are stored as serialized ciphertext blobs in $k$-anonymity bucketed `EncryptedMailboxStorage` (`AnonymitySet`).
   - **Layer 2 — Depth-1 / Depth-2 `ct × pt` OpenFHE-Native PIR**:
     - `PIRClient::GenerateQuery` (`FHEContext::CreateWithDepth(1)`) encrypts a one-hot selector vector over $K$ buckets ($O(K)$ ciphertexts).
     - `PIRClient::GenerateHypercubeQuery` (`FHEContext::CreateWithDepth(2)`) arranges $K$ buckets as a $\lceil\sqrt{K}\rceil \times \lceil\sqrt{K}\rceil$ 2D hypercube (`rows + cols` selectors = $O(\sqrt{K})$ ciphertexts; e.g., $6$ selectors for $9$ buckets).
     - `PIRServer` packs each bucket's serialized `MailboxEntry` blobs across all `RingParams::kDegree` plaintext slots (2 bytes per `uint16_t` slot with normal `ModP` reduction in `[0, p-1]`) and evaluates bilinear/linear `MultiplyPlaintext` / `MultiplyCiphertexts` + `Add` without bootstrapping or rotations.
3. **Ephemeral Unlinkable Sessions, Epoch Mix-Batching & Trust Split**:
   - **Mode 1 (Blind FHE Routing)**: Sender derives ephemeral Depth-0 keypair (`pk_eph`, `sk_eph`) per session (unique OpenFHE `keyTag` / `EvalRotateKey`), seals `sk_eph` and computes an 8-byte payload HMAC via `AeadEnvelope` under the contact's epoch key, and submits ciphertexts to `RelayServer::SubmitBlindFHE`.
   - **Mode 2 (Compact Fixed-Size AEAD)**: Fixed-length padded `CompactPacket` envelopes fit inside a single PIR ciphertext chunk after `EpochDeliveryBatcher` padding.
   - **Encrypted Local Keystore**: `PolynomialIdentity` never retains plaintext `password_` in memory and persists state atomically (`0600`) via `.f2ks` (`PBKDF2-HMAC-SHA256` + Encrypt-then-MAC `AeadEnvelope`).

## Directory & Component Map

### `lib/crypto/`
- **`polynomial_params.h`**: Configurable ring parameters (`p = 65537`; `SafeParams` default `kDegree = 64, kNumCharacters = 8`; `MediumParams` `256, 16`; `ProductionParams` `4096, 64`).
- **`polynomial.{h,cc}`**: Plaintext ring $\mathbb{Z}_p[x]/(x^n + 1)$ (`Add`, `Subtract`, `Multiply`, `MultiplyScalar`, `Rotate`, `Negate`, `Encode`, `Decode`) and exact modular $\mathbb{Z}_p$ DFT projections (`ProjectToCharacter`, `ProjectToAllCharacters`).
- **`polynomial_identity.{h,cc}`**: `PolynomialIdentity` (device-local identity, contacts, rotation seeds, zero plaintext password retention, atomic PBKDF2-HMAC-SHA256 + AEAD `.f2ks` keystore `SaveEncrypted`/`LoadEncrypted`) and `RotatingPolynomialIdentity` (HMAC-SHA256 per-epoch derivation, `GetAcceptedIdentities` clock-skew tolerance, SHA-256 forward `Ratchet`, `CurrentEpoch`).
- **`sha256.{h,cc}` & `aead_envelope.{h,cc}`**: SHA-256, HMAC-SHA256, CSPRNG `FillRandomBytes`, `SecureZero`, `ConstantTimeEqual`, `Pbkdf2HmacSha256`, and Encrypt-then-MAC `AeadEnvelope` (`DeriveEpochKey`, `Seal`, `Open`, `CreateDummyEnvelope`, `PackFrame`/`UnpackFrame`).
- **`modular_math.h`**: Exact $\mathbb{F}_p$ arithmetic (`ModP`, `ModInverse`) and shared Gauss-Jordan solver (`LinearModPRank`, `AnalyzeLinearSystemModP`).
- **`fhe_context.{h,cc}`**: OpenFHE v1.2.1 `CryptoContextBGVRNS` wrapper (`HEStd_128_classic`, automatically bumping `ring_dim >= 2 * kDegree` so `PackedEncoding` half-rings wrap cleanly modulo `kDegree`). Use `FHEContext::Create()` for Depth-0 routing and `FHEContext::CreateWithDepth(depth)` for Depth-1 PIR, Depth-2 Hypercube PIR, or position-dependent weights. Provides full-slot (`ExpandToRingSlots`) and raw-slot PIR operations (`EncryptRawSlots`, `DecryptRawSlots`, `HomomorphicMultiplyRawPlaintext`, `HomomorphicMultiplyCiphertexts`), plus cereal binary serialization (`SerializeCiphertext`, `DeserializeCiphertext`, `SerializePublicKey`, `DeserializePublicKey`, `SerializePrivateKey`, `DeserializePrivateKey`).
- **`encrypted_polynomial.{h,cc}`**: Ciphertext wrapper mirroring `Polynomial`. Client-only: `Encrypt`, `Decrypt`. Server-safe: `Add`, `Subtract`, `Negate`, `MultiplyScalar`, `Rotate`, `AddPlaintext`, `MultiplyPlaintext` (requires `multiplicative_depth >= 1`), `ProjectToCharacter`, `ProjectToAllCharacters`, `Serialize`, `Deserialize`.
- **`routing_polynomial.{h,cc}`**: Eigen `BDCSVD` least-squares weight learning (`LearnRoutingWeights`), `EncodeRoute`/`ExtractMessage`, `ApplyRoutingWeights`, and homomorphic `HomomorphicEncodeRoute`, `HomomorphicExtractMessage`, `HomomorphicApplyRoutingWeights`.

### `lib/network/`
- **`patch.{h,cc}`**: `Patch` local routing (`ApplyLocalRouting`, `ProjectToCharacters`, `ApplyLocalRoutingFHE`, `ProjectToCharactersFHE`).
- **`gluing.{h,cc}`**: `GluingConstraint` and `GluingConstraintBuilder` (`CreateContinuity`, `CreatePeriodicity`, `Verify`).
- **`sheaf_router.{h,cc}`**: `SheafRouter` (`Create`, `LearnRouting`, `LearnChainRouting`, `Route`, `RouteFHE`, `VerifyConsistency`, exact cohomology diagnostics `h0_dimension` & `h1_obstruction_rank`).
- **`anonymity_set.{h,cc}`**: `AnonymitySet::ComputeBucket` (SHA-256 mod `num_buckets`), `VerifyKOverlap`, and `GenerateCoverTraffic` (IND-CPA dummy ciphertexts).
- **`encrypted_mailbox.{h,cc}`**: `EncryptedMailboxStorage` (`Create`, `Store`, `StoreSerialized`, `GetBucketEntries`, `ClearBucket`, `TotalEntries`) and `EncryptedMailbox::ComputeMailboxID_FHE`.
- **`epoch_batcher.{h,cc}`**: `EpochDeliveryBatcher` (`EnqueueSerialized`, `EnqueueFHE`, `FlushEpochFHE`, `FlushEpochCompact`) uniform cover padding and CSPRNG bucket shuffling.
- **`protocol_types.h`**: Pure wire DTOs (`BlindFHEPacket`, `CompactPacket`) with zero secret/FHE dependencies.
- **`pir_client.{h,cc}`**: `PIRQuery`, `PIRHypercubeQuery`, `PIRResponse`, full-slot 2-byte `pir_encoding`, and `PIRClient::{GenerateQuery, GenerateHypercubeQuery, ExtractResponse, ExtractCiphertexts}`.
- **`pir_server.{h,cc}`**: `PIRServer::{ProcessQuery, ProcessHypercubeQuery}`.

### `lib/server/` & `lib/client/`
- **`lib/server/relay_server.{h,cc}`**: Untrusted relay (`SubmitBlindFHE`, `SubmitCompact`, `FlushEpochFHE`, `FlushEpochCompact`, `HandlePIRQuery`, `HandleHypercubePIRQuery`). Strictly isolated: ZERO dependency on `polynomial_identity` or `PrivateKey`.
- **`lib/client/chat_client.{h,cc}`**: Client endpoint (`LoadFromKeystore`, `SaveKeystore`, `RegisterSharedContact`, `PrepareBlindFHE`, `PrepareCompact`, `PreparePIRQuery`, `PrepareHypercubePIRQuery`, `ReceiveBlindFHE`, `ReceiveCompact`). ZERO dependency on `RelayServer`, `SheafRouter`, or `PIRServer`.

### `test/`, `docs/`, `third_party/`
- **`test/crypto/`**: `polynomial_test.cc`, `polynomial_identity_test.cc`, `rotating_identity_test.cc`, `encrypted_polynomial_test.cc`, `routing_polynomial_test.cc`, `fhe_benchmark.cc` (Google Benchmark).
- **`test/network/`**: `anonymity_set_test.cc`, `encrypted_mailbox_test.cc`, `gluing_test.cc`, `patch_test.cc`, `pir_test.cc`, `sheaf_router_test.cc`.
- **`test/integration/`**: `simple_routing_test.cc`, `alice_to_bob_test.cc`, `alice_to_bob_fhe_test.cc`, `privacy_analysis_test.cc`.
- **`docs/`**: `metadata_privacy_proof.tex` (formal security proof), `reading_list.md`.
- **`third_party/`**: `openfhe.BUILD` (OpenFHE v1.2.1), `cereal.BUILD` (Cereal v1.3.2).

## Build System, C++ Standard & Compiler Flags

- **Build System**: Bazel with Bzlmod (`MODULE.bazel`, `.bazelrc`).
- **C++ Standard**: **C++20** (`build --cxxopt=-std=c++20` in `.bazelrc`, with `-Wall -Wextra -Werror`).
- **Exceptions Policy**:
  - `.bazelrc` enables **`-fno-exceptions`** globally for pure polynomial algebra targets (`polynomial`, `polynomial_identity`, `gluing`, and pure-plaintext tests).
  - **Every target that depends on OpenFHE** (directly or transitively through `fhe_context` / `encrypted_polynomial`) **must** set `copts = ["-fexceptions"]` in its `BUILD.bazel` rule (`fhe_context`, `encrypted_polynomial`, `routing_polynomial`, `patch`, `sheaf_router`, `anonymity_set`, `encrypted_mailbox`, `pir_client`, `pir_server`, and their test/benchmark targets). `routing_polynomial` also sets `-Wno-error=array-bounds` for a GCC 13+ false positive.
- **Dependencies**: OpenFHE v1.2.1 (`@openfhe//:openfhe_pke`), Cereal v1.3.2 (`@cereal//:cereal`), Abseil (`@com_google_absl`), Eigen 3.4.0 (`@eigen//:eigen`), GoogleTest 1.15.2 (`@googletest`), Google Benchmark 1.8.3 (`@google_benchmark`).

## Common Commands

```bash
# Build all libraries
bazel build //lib/...

# Run all tests
bazel test //...

# Run a specific test with full output
bazel test //test/crypto:encrypted_polynomial_test --test_output=all

# Run live FHE benchmarks
bazel run //test/crypto:fhe_benchmark
```

## Coding Conventions

- **Style**: Google C++ Style; use `absl::Status` / `absl::StatusOr<T>` for error handling (do not let OpenFHE exceptions escape across `fhe_context` boundaries).
- **FHE Security Invariants**:
  - **NEVER** hold a `PrivateKey` or call `Decrypt()` in server-side classes (`SheafRouter`, `Patch`, `EncryptedMailboxStorage`, `PIRServer`).
  - **ALWAYS** keep routing operations Depth-0 unless an explicit `FHEContext::CreateWithDepth(>= 1)` context is required (such as `PIRClient`/`PIRServer` or position-dependent `HomomorphicApplyRoutingWeights`).
  - Keep `Polynomial::ProjectToCharacter` and `EncryptedPolynomial::ProjectToCharacter` algebraically identical over $\mathbb{Z}_p$.

## Current Status (Phases 1–6 Implemented)

- **All parameter modes verified**: Default `SafeParams` (`n = 64, k = 8`), `MediumParams` (`--cxxopt=-DF2CHAT_MEDIUM_MODE`, `n = 256, k = 16`), and `ProductionParams` (`--cxxopt=-DF2CHAT_PRODUCTION_MODE`, `n = 4096, k = 64`).
- **All test suites**: `aead_envelope_test`, `encrypted_polynomial_test`, `polynomial_identity_test`, `polynomial_test`, `rotating_identity_test`, `routing_polynomial_test`, `anonymity_set_test`, `encrypted_mailbox_test`, `epoch_batcher_test`, `gluing_test`, `patch_test`, `pir_test`, `sheaf_router_test`, `simple_routing_test`, `alice_to_bob_test`, `alice_to_bob_fhe_test`, `client_server_e2e_test`, `privacy_analysis_test`.
- **License**: **MIT License** (`LICENSE`).
