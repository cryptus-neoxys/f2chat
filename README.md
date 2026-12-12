# f2chat - True FHE Routing with Sheaf-Wreath Attention

**Status: Phases 1–6 + Hardening Phases A–E Implemented — Ephemeral Blind FHE, $O(\sqrt{K})$ 2D Hypercube PIR, & Client/Server Trust Isolation**

## 🎯 Mission

Build a **metadata-private messaging system** where the server performs blind algebraic routing on **fully encrypted polynomials**. No plaintext polynomial IDs, no plaintext mailbox addresses, and no plaintext PIR bucket indices — the server operates on **encrypted blobs** using OpenFHE BGV homomorphic operations and never holds a private key.

## 🔑 Key Innovation: Two-Layer Blind Routing & PIR

```
❌ Plaintext Routing (Phase 1 baseline):
   Alice → Server: {plaintext_polynomial_id: P_bob, message}
   Server sees: Plaintext polynomial IDs and destination mailbox
   ❌ Server observes communication metadata!

✅ Two-Layer FHE Routing + PIR (Phases 1–6 & A–E implemented):
   Layer 1 (Depth-0 Ephemeral Blind Routing & Epoch Mix-Batching):
     Mode 1 (Blind FHE): Alice uses a fresh ephemeral Depth-0 keypair (pk_eph, sk_eph)
       → Seals sk_eph + 8B HMAC under shared epoch AEAD key
       → RelayServer evaluates SheafRouter::RouteFHE under pk_eph's unique EvalRotateKey
     Mode 2 (Compact AEAD): Fixed-size padded AeadEnvelope fits in 1 PIR chunk
     RelayServer flushes via EpochDeliveryBatcher (uniform cover padding + CSPRNG shuffle)

   Layer 2 (Depth-1 O(K) & Depth-2 O(sqrt(K)) OpenFHE-Native PIR):
     Bob → RelayServer: PIRQuery (Depth-1) or PIRHypercubeQuery (Depth-2, rows + cols = O(sqrt(K)))
     RelayServer computes: PIRServer::ProcessQuery / ProcessHypercubeQuery (2 bytes per slot)
     Bob decrypts: PIRClient::ExtractResponse → opens AEAD capsule / extracts message
   ✅ RelayServer holds zero PrivateKeys, zero identities, and learns neither recipient nor query bucket!
```

---

## 📊 Development Status

### ✅ Phase 1: Plaintext Polynomial Ring & Wreath-Sheaf Algebra
- Polynomial ring operations in $\mathbb{Z}_p[x]/(x^n + 1)$ (`Polynomial`, $p = 65537$, configurable ring degree $n \in \{64, 256, 4096\}$ via `SafeParams` / `MediumParams` / `ProductionParams`).
- Exact modular DFT character projections $\mathrm{Proj}_{\chi_j}(P)$ over $\mathbb{Z}_p$ using primitive $k_{\text{chars}}$-th (`kNumCharacters`) root of unity $\omega = 3^{(p-1)/k_{\text{chars}}} \bmod p$, satisfying $\sum_{j=0}^{k_{\text{chars}}-1} \mathrm{Proj}_{\chi_j}(P) = P$.
- Device-held `PolynomialIdentity` and epoch-based `RotatingPolynomialIdentity` (HMAC-SHA256 per-epoch derivation, `GetAcceptedIdentities` clock-skew window, and SHA-256 forward `Ratchet()`).

### ✅ Phase 2: OpenFHE v1.2.1 BGV Integration
- `FHEContext` wrapping OpenFHE v1.2.1 `CryptoContextBGVRNS` at 128-bit classic security (`HEStd_128_classic`), supporting both `FHEContext::Create()` (Depth-0) and `FHEContext::CreateWithDepth(int)` (Depth-$\ge 1$).
- `EncryptedPolynomial` supporting `Encrypt`, `Decrypt`, `Add`, `Subtract`, `Negate`, `MultiplyScalar`, `Rotate`, `AddPlaintext`, `MultiplyPlaintext`, `ProjectToCharacter`, `ProjectToAllCharacters`, and cereal binary `Serialize` / `Deserialize`.

### ✅ Phase 3: Encrypted Mailbox Addressing & $k$-Anonymity Overlay
- `AnonymitySet` (`lib/network/anonymity_set.{h,cc}`): SHA-256 deterministic bucket mapping (`ComputeBucket`), $k$-overlap verification (`VerifyKOverlap`), and IND-CPA dummy ciphertext generation (`GenerateCoverTraffic`).
- `EncryptedMailboxStorage` (`lib/network/encrypted_mailbox.{h,cc}`): server-side bucketed storage of serialized ciphertext blobs (`MailboxEntry`) with zero `PrivateKey` access, plus `EncryptedMailbox::ComputeMailboxID_FHE` (Depth-0 character-0 DFT projection).

### ✅ Phase 4: Homomorphic Wreath-Sheaf Routing
- `RoutingPolynomial` (`lib/crypto/routing_polynomial.{h,cc}`): Eigen `BDCSVD` least-squares weight learning (`LearnRoutingWeights`) with centered modular residuals and $\mathbb{Z}_p$ fallback, plus `HomomorphicEncodeRoute`, `HomomorphicExtractMessage`, and `HomomorphicApplyRoutingWeights`.
- `Patch` (`lib/network/patch.{h,cc}`), `GluingConstraint` (`lib/network/gluing.{h,cc}`), and `SheafRouter` (`lib/network/sheaf_router.{h,cc}`): global sheaf linear system solve (`LearnRouting`), obstruction verification (`VerifyConsistency`), and blind homomorphic network routing (`RouteFHE`).

### ✅ Phase 5: OpenFHE-Native Depth-1 PIR
- `PIRClient` (`lib/network/pir_client.{h,cc}`) and `PIRServer` (`lib/network/pir_server.{h,cc}`): single-server Depth-1 `ct × pt` PIR over `EncryptedMailboxStorage`.
- `pir_encoding` frames each bucket's `MailboxEntry` list (`count`, `epoch`, `len`, serialized ciphertext bytes) and packs 1 byte per `Polynomial` slot (`RingParams::kDegree` bytes/chunk).
- Server evaluation uses only `MultiplyPlaintext` (`EvalMult(ct, pt)`) and `Add` — zero `ct × ct` multiplications, zero rotations, and zero bootstrapping.

### ✅ Phase 6: End-to-End Integration & Benchmarks
- Unit, network, and integration test suites under `test/crypto/`, `test/network/`, and `test/integration/` covering polynomial arithmetic, OpenFHE BGV operations, routing, sheaf gluing, E2E blind routing, and metadata privacy properties.
- Google Benchmark suite in `test/crypto/fhe_benchmark.cc` for live performance measurement.

### ✅ Phases A–E: Cryptographic Hardening, Sublinear PIR & Trust Split
- **Phase A (Exact Sheaf Algebra & Full-Slot BGV)**: Replicated all `kDegree` slots across OpenFHE's `ring_dim` (`ExpandToRingSlots`) so rotations wrap mod `kDegree` across every slot at Depth-0; added exact $\mathbb{F}_p$ Gaussian elimination diagnostics (`LinearModPRank`, `AnalyzeLinearSystemModP`, `h0_dimension`, `h1_obstruction_rank`) and multi-hop chain routing (`LearnChainRouting`).
- **Phase B (Full-Slot 2-Byte PIR & Depth-2 Hypercube PIR)**: Upgraded `pir_encoding` to pack 2 bytes per $\mathbb{Z}_{65537}$ slot across all `kDegree` slots (handling OpenFHE balanced residues via `ModP`), and implemented `GenerateHypercubeQuery` / `ProcessHypercubeQuery` ($O(\sqrt{K})$ communication with Depth-2 `ct × ct` + `ct × pt` selection).
- **Phase C (Ephemeral Keys, AEAD & Epoch Mix-Batching)**: Added `AeadEnvelope` (`DeriveEpochKey`, `Seal`/`Open`, `PackFrame`/`UnpackFrame`, `CreateDummyEnvelope`), `Pbkdf2HmacSha256`, `SecureZero`, `ConstantTimeEqual`, `FillRandomBytes`, `SerializePrivateKey`/`DeserializePrivateKey`, and `EpochDeliveryBatcher` (uniform per-bucket cover padding + CSPRNG shuffle).
- **Phase D (Encrypted Local Keystore & Strict Client/Server Split)**: Removed plaintext `password_` retention from `PolynomialIdentity`, added atomic `0600` `.f2ks` encrypted keystore persistence (`SaveEncrypted`/`LoadEncrypted`), and separated `ChatClient` (`lib/client/`) from untrusted `RelayServer` (`lib/server/`).
- **Phase E (Multi-Mode Scaling Verification)**: Automatically enforces `ring_dim >= 2 * kDegree` (`8192` in `ProductionParams`) so BGV half-ring slot automorphisms stay exact modulo `kDegree` across all parameter modes (`SafeParams`, `MediumParams`, `ProductionParams`).

---

## 🏗️ Two-Layer Architecture

### Layer 1: Depth-0 Ephemeral Blind Routing & Epoch Mix-Batching (`routing_ctx`, `multiplicative_depth = 0`)

```
Sender (ChatClient):
├─ Shared seed → RotatingPolynomialIdentity → P_dst(epoch), target_bucket = SHA256(P_dst) mod K
├─ Mode 1 (Ephemeral Blind FHE):
│   ├─ Generates fresh (pk_eph, sk_eph) per session (unique unlinkable EvalRotateKey)
│   ├─ MAC-frames payload (len || 8B HMAC-SHA256 || msg), encrypts msg/src/dst under pk_eph
│   └─ Seals sk_eph under epoch AEAD key → sends BlindFHEPacket
├─ Mode 2 (Compact Fixed-Size AEAD):
│   └─ Length-frames & zero-pads plaintext to uniform size → sends CompactPacket
│
Untrusted Server (RelayServer — zero PrivateKeys, zero PolynomialIdentity deps):
├─ For Mode 1: evaluates SheafRouter::RouteFHE under pk_eph & packs (sealed_sk, routed_ct)
├─ EpochDeliveryBatcher::FlushEpoch* pads every bucket to uniform cardinality with IND-CPA /
│   random-key dummy traffic and CSPRNG-shuffles entries before publishing EncryptedMailboxStorage
└─ Never learns sender, recipient, or destination relationship graph
```

### Layer 2: Depth-1 $O(K)$ & Depth-2 $O(\sqrt{K})$ OpenFHE-Native PIR (`pir_ctx`)

```
Recipient (ChatClient):
├─ Depth-1 (GenerateQuery): sends K encrypted 1/0 selector ciphertexts over ring_dim slots
├─ Depth-2 (GenerateHypercubeQuery): sends rows + cols = O(sqrt(K)) 2D hypercube selectors
│
Untrusted Server (PIRServer):
├─ Packs each bucket's serialized MailboxEntry blobs at 2 bytes/slot across kDegree slots
├─ Evaluates MultiplyPlaintext (Depth-1) or MultiplyCiphertexts × MultiplyPlaintext (Depth-2) + Add
└─ Returns PIRResponse (server learns nothing about queried bucket)
│
Recipient (ChatClient):
├─ Decrypts chunks with pir_sk → ExtractResponse recovers candidate bucket entries
└─ Opens Mode 1 AEAD capsule -> deserializes sk_eph -> ExtractMessage + HMAC check (or Mode 2 AEAD)
```

---

## 📁 File Structure

```
lib/crypto/
├── BUILD.bazel
├── aead_envelope.{h,cc}            # Encrypt-then-MAC AEAD, epoch KDF, framing, dummy cover envelopes
├── modular_math.h                  # Exact F_p arithmetic & Gauss-Jordan rank/obstruction solver
├── polynomial_params.h             # SafeParams (n=64), MediumParams (n=256), ProductionParams (n=4096)
├── polynomial.{h,cc}               # Ring Z_p[x]/(x^n + 1) & exact Z_p DFT character projections
├── polynomial_identity.{h,cc}      # Keystore (.f2ks PBKDF2 + AEAD) & RotatingPolynomialIdentity
├── sha256.{h,cc}                   # SHA-256, HMAC-SHA256, PBKDF2, CSPRNG, SecureZero, ConstantTimeEqual
├── fhe_context.{h,cc}              # OpenFHE v1.2.1 BGV context (ring_dim >= 2*kDegree), raw PIR & key serde
├── encrypted_polynomial.{h,cc}     # EncryptedPolynomial wrapper & homomorphic DFT projections
└── routing_polynomial.{h,cc}       # Eigen BDCSVD weight learning & homomorphic routing APIs

lib/network/
├── BUILD.bazel
├── patch.{h,cc}                    # Network region local routing (ApplyLocalRouting & ApplyLocalRoutingFHE)
├── gluing.{h,cc}                   # Continuity & periodicity sheaf gluing constraints
├── sheaf_router.{h,cc}             # Unified sheaf solver (h0/h1 cohomology, LearnChainRouting) & RouteFHE
├── anonymity_set.{h,cc}            # SHA-256 bucket assignment, VerifyKOverlap, IND-CPA cover traffic
├── encrypted_mailbox.{h,cc}        # EncryptedMailboxStorage & ComputeMailboxID_FHE
├── epoch_batcher.{h,cc}            # EpochDeliveryBatcher: uniform cover padding & CSPRNG bucket shuffle
├── protocol_types.h                # Pure wire DTOs (BlindFHEPacket, CompactPacket)
├── pir_client.{h,cc}               # Depth-1 PIRQuery & Depth-2 PIRHypercubeQuery, 2B/slot pir_encoding
└── pir_server.{h,cc}               # Blind Depth-1 & Depth-2 2D Hypercube PIR query evaluation

lib/server/
├── BUILD.bazel
└── relay_server.{h,cc}             # Untrusted RelayServer (strictly zero PrivateKey / identity deps)

lib/client/
├── BUILD.bazel
└── chat_client.{h,cc}              # Client endpoint (keystore, ephemeral Mode 1 & Compact Mode 2, PIR)

test/
├── crypto/
│   ├── BUILD.bazel
│   ├── aead_envelope_test.cc       # AEAD, framing, & RFC 6070 PBKDF2-HMAC-SHA256 tests
│   ├── polynomial_test.cc
│   ├── polynomial_identity_test.cc # Includes .f2ks keystore save/load & tamper rejection
│   ├── rotating_identity_test.cc
│   ├── encrypted_polynomial_test.cc
│   ├── routing_polynomial_test.cc
│   └── fhe_benchmark.cc            # Google Benchmark suite for FHE, routing, and PIR
├── network/
│   ├── BUILD.bazel
│   ├── anonymity_set_test.cc
│   ├── encrypted_mailbox_test.cc
│   ├── epoch_batcher_test.cc       # FHE & single-chunk compact cover mix-batching tests
│   ├── gluing_test.cc
│   ├── patch_test.cc
│   ├── pir_test.cc                 # Depth-1 & Depth-2 2D Hypercube PIR tests
│   └── sheaf_router_test.cc        # Includes h0/h1 cohomology & LearnChainRouting tests
└── integration/
    ├── BUILD.bazel
    ├── simple_routing_test.cc
    ├── alice_to_bob_test.cc
    ├── alice_to_bob_fhe_test.cc    # Direct E2E FHE + Ephemeral session + EpochBatcher + Hypercube PIR
    ├── client_server_e2e_test.cc   # Keystore restart + ChatClient <-> RelayServer E2E suite
    └── privacy_analysis_test.cc

docs/
├── metadata_privacy_proof.tex      # Formal security analysis (unlinkability, k-overlap, PIR interaction)
└── reading_list.md                 # Prerequisite reading list

third_party/
├── BUILD.bazel
├── cereal.BUILD                    # Cereal v1.3.2 serialization build rules
└── openfhe.BUILD                   # OpenFHE v1.2.1 Bazel build rules
```

---

## 🚀 Quick Start

### Prerequisites

- **Bazel** (Bzlmod enabled, see `MODULE.bazel`)
- **C++20 compiler** (Clang or GCC; `.bazelrc` sets `-std=c++20 -Wall -Wextra -Werror` and `-fno-exceptions` by default, while OpenFHE-dependent targets opt into `-fexceptions`)
- **Git** (to fetch OpenFHE v1.2.1 on first build)

### Build, Test & Benchmark

```bash
# Build all libraries (fetches OpenFHE v1.2.1 and Cereal v1.3.2 via MODULE.bazel)
bazel build //lib/...

# Run the entire test suite (crypto, network, and integration tests)
bazel test //...

# Run live FHE performance benchmarks (Google Benchmark)
bazel run //test/crypto:fhe_benchmark
```

### Ring Parameter Modes

Defined in `lib/crypto/polynomial_params.h` (`p = 65537` across all modes):

| Mode | Macro | Degree `n` | Characters `kNumCharacters` | Notes |
| :--- | :--- | :--- | :--- | :--- |
| `SafeParams` (default) | *(default)* | `64` | `8` | Fast local testing & CI (18/18 suites verified) |
| `MediumParams` | `-DF2CHAT_MEDIUM_MODE` | `256` | `16` | Small network simulations (18/18 suites verified) |
| `ProductionParams` | `-DF2CHAT_PRODUCTION_MODE` | `4096` | `64` | Large-scale deployments (`ring_dim >= 8192` auto-enforced; core + E2E verified) |

Run any parameter mode explicitly:

```bash
bazel test --cxxopt=-DF2CHAT_MEDIUM_MODE //...
bazel test --cxxopt=-DF2CHAT_PRODUCTION_MODE //test/crypto:encrypted_polynomial_test //test/network:pir_test
```

---

## 📈 Performance

`f2chat` separates operations by multiplicative depth to keep routing fast and noise budgets bounded:

- **Depth-0 routing primitives** (`Add`, `Subtract`, `Negate`, `MultiplyScalar`, `Rotate`, `AddPlaintext`, `ProjectToCharacter`, `HomomorphicEncodeRoute`, `ComputeMailboxID_FHE`) avoid ciphertext-ciphertext multiplication and bootstrapping.
- **Depth-1 `ct × pt` PIR** (`PIRServer::ProcessQuery`) packs 2 bytes per polynomial slot across `slot_capacity()` slots and evaluates $K \cdot C$ plaintext-ciphertext multiplications (`EvalMult(ct, pt)`) and additions across $K$ buckets and $C$ chunks, with zero ciphertext-ciphertext multiplications and zero rotations.
- **Depth-2 2D Hypercube PIR** (`PIRServer::ProcessHypercubeQuery`) reduces client query size from $K$ to $\lceil\sqrt{K}\rceil + \lceil\sqrt{K}\rceil = O(\sqrt{K})$ ciphertexts via one row-column ciphertext product (`EvalMult(ct, ct)`) plus bilinear chunk accumulation; paired with Mode 2 fixed-size `CompactPacket` envelopes, an epoch bucket typically fits in a single PIR response chunk.

Hardware-dependent timing numbers are intentionally not hardcoded here. Run the benchmark binary directly on your target machine for live measurements:

```bash
bazel run //test/crypto:fhe_benchmark
```

Measured benchmarks in `test/crypto/fhe_benchmark.cc` cover: `BM_FHEContextCreation`, `BM_KeyGeneration`, `BM_Encryption`, `BM_Decryption`, `BM_HomomorphicAdd`, `BM_HomomorphicSubtract`, `BM_ScalarMultiply`, `BM_Rotation`, `BM_CharacterProjection`, `BM_FullCycle`, `BM_CiphertextSerialization`, `BM_CiphertextDeserialization`, `BM_HomomorphicApplyRoutingWeightsDepth0`, `BM_SheafRouterLearnRouting`, `BM_SheafRouterRouteFHE`, `BM_RotatingIdentityEpochDerivation`, `BM_PIRQueryGeneration`, and `BM_PIRServerProcessQuery`.

---

## 🔬 Research & Formal Security Foundation

- **Sheaf-Wreath Attention**: Replaces iterative neural optimization with exact closed-form sheaf cohomology and least-squares solves (`SheafRouter::LearnRouting` and `LearnChainRouting` with $\mathbb{F}_p$ Gaussian elimination diagnostics `LinearModPRank`, `AnalyzeLinearSystemModP`, `h0_dimension`, and `h1_obstruction_rank`), where zero obstruction confirms global section consistency across patch boundaries.
- **Metadata Privacy Analysis**: `docs/metadata_privacy_proof.tex` formalizes the unlinkability game, multi-user PRF + BGV IND-CPA hybrid security reduction, intra-epoch vs. cross-epoch guarantees, honest timing-correlation assumptions, ephemeral session `EvalRotateKey` unlinkability, `EpochDeliveryBatcher` uniform mix-batching, `.f2ks` local keystore + `ChatClient`/`RelayServer` trust isolation, and the interaction between $k$-anonymity buckets and Depth-1 / Depth-2 2D Hypercube PIR.
- **Prerequisite Reading**: See [`docs/reading_list.md`](docs/reading_list.md).

---

## ⚠️ Known Scope & Limitations

- **Storage & persistence**: Server-side `EncryptedMailboxStorage` inside `RelayServer` holds per-epoch snapshots in memory (backed on publish by `EpochDeliveryBatcher` cover padding and CSPRNG shuffling), while client-side identities, contact polynomials, and rotation seeds persist locally on disk in `.f2ks` encrypted keystores (PBKDF2-HMAC-SHA256 + Encrypt-then-MAC AEAD, `0600` permissions, zero in-memory password retention).
- **Pre-flush timing assumption**: `EpochDeliveryBatcher` equalizes stored bucket occupancy and shuffles bucket ordering on flush, whereas hiding individual submission arrival timestamps *before* an epoch flush still relies on constant-rate synchronized client submissions (`AnonymitySet`).
- **PIR communication scaling**: Single-server Depth-1 PIR uses $K$ selector ciphertexts, while Depth-2 2D Hypercube PIR reduces query size to $\lceil\sqrt{K}\rceil + \lceil\sqrt{K}\rceil = O(\sqrt{K})$ ciphertexts; serialized `MailboxEntry` payloads pack at **2 bytes per polynomial slot** across all `RingParams::kDegree` coefficients (allowing Mode 2 `CompactPacket` envelopes to fit inside a single PIR ciphertext chunk).
- **Benchmark external dependency**: `//test/crypto:fhe_benchmark` depends on `@google_benchmark` in `MODULE.bazel`; completely offline `--nofetch` builds skip `//test/crypto:fhe_benchmark` unless `@google_benchmark` has already been fetched.

---

## 📞 Contact

- **Author**: bon-cdp
- **Email**: shakilflynn@gmail.com
- **GitHub**: https://github.com/bon-cdp/f2chat

---

## 📄 License

MIT License — see [`LICENSE`](LICENSE) for full text.
