# f2chat - True FHE Routing with Sheaf-Wreath Attention

**Status: Phases 1–6 Implemented — Depth-0 Blind Routing & Depth-1 OpenFHE PIR**

## 🎯 Mission

Build a **metadata-private messaging system** where the server performs blind algebraic routing on **fully encrypted polynomials**. No plaintext polynomial IDs, no plaintext mailbox addresses, and no plaintext PIR bucket indices — the server operates on **encrypted blobs** using OpenFHE BGV homomorphic operations and never holds a private key.

## 🔑 Key Innovation: Two-Layer Blind Routing & PIR

```
❌ Plaintext Routing (Phase 1 baseline):
   Alice → Server: {plaintext_polynomial_id: P_bob, message}
   Server sees: Plaintext polynomial IDs and destination mailbox
   ❌ Server observes communication metadata!

✅ Two-Layer FHE Routing + PIR (Phases 1–6 implemented):
   Layer 1 (Depth-0 Routing & k-Anonymity Buckets):
     Alice → Server: {Enc(P_alice), Enc(P_bob), Enc(message)}
     Server computes: SheafRouter::RouteFHE / HomomorphicEncodeRoute (Depth-0 BGV)
     Server stores: Serialized ciphertext blobs in k-anonymity bucketed EncryptedMailboxStorage

   Layer 2 (Depth-1 ct × pt OpenFHE-Native PIR):
     Bob → Server: PIRQuery = {Enc(1) at target_bucket, Enc(0) elsewhere}
     Server computes: PIRServer::ProcessQuery (EvalMult(ct, pt) + Add over byte-packed chunks)
     Bob decrypts: PIRClient::ExtractCiphertexts → HomomorphicExtractMessage / Decrypt
   ✅ Server never decrypts any ciphertext and never learns which bucket Bob queried!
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

---

## 🏗️ Two-Layer Architecture

### Layer 1: Depth-0 Routing & Bucketed Storage (`routing_ctx`, `multiplicative_depth = 0`)

```
Sender (Alice):
├─ Shared PRF seed s_bob → RotatingPolynomialIdentity → P_bob(epoch)
├─ Encrypts under Bob's pk_bob: Enc(P_alice), Enc(P_bob), Enc(M)
└─ Sends: {Enc(P_alice), Enc(P_bob), Enc(M)}

Server (Blind Computation — never holds PrivateKey):
├─ Homomorphic routing:
│   ├─ RoutingPolynomial::HomomorphicEncodeRoute → Enc(M) + Enc(P_bob) (Depth-0)
│   ├─ SheafRouter::RouteFHE → patch-by-patch ApplyLocalRoutingFHE
│   │   (Depth-0 for position-uniform weights; Depth-1 MultiplyPlaintext if position-dependent)
│   └─ EncryptedMailbox::ComputeMailboxID_FHE → ProjectToCharacter(0) (Depth-0)
├─ Anonymity bucket mapping: AnonymitySet::ComputeBucket(id, K) = SHA256(id) mod K
└─ Stores serialized EncryptedPolynomial blobs in EncryptedMailboxStorage[bucket_id]
```

### Layer 2: Depth-1 `ct × pt` OpenFHE-Native PIR (`pir_ctx`, `multiplicative_depth = 1`)

```
Recipient (Bob):
├─ Creates PIR query: PIRClient::GenerateQuery(target_bucket, K, pir_pk, pir_ctx)
│   └─ Sends K selector ciphertexts: Enc(1...1) for target_bucket, Enc(0...0) otherwise
│
Server (PIRServer::ProcessQuery):
├─ Encodes each bucket's serialized MailboxEntry list into byte-packed Polynomial chunks
├─ Evaluates chunk c: sum_{b=0}^{K-1} query.selectors[b].MultiplyPlaintext(chunk[b][c])
└─ Returns PIRResponse{encrypted_chunks, K} (never learns target_bucket!)
│
Recipient (Bob):
├─ Decrypts chunks & unpacks entries: PIRClient::ExtractCiphertexts(resp, pir_sk, pir_ctx, routing_ctx)
└─ Extracts plaintext message: HomomorphicExtractMessage / Decrypt(sk_bob, routing_ctx)
```

---

## 📁 File Structure

```
lib/crypto/
├── BUILD.bazel
├── polynomial_params.h             # SafeParams (n=64), MediumParams (n=256), ProductionParams (n=4096)
├── polynomial.{h,cc}               # Ring Z_p[x]/(x^n + 1) & exact Z_p DFT character projections
├── polynomial_identity.{h,cc}      # PolynomialIdentity & RotatingPolynomialIdentity (HMAC-SHA256 + Ratchet)
├── fhe_context.{h,cc}              # OpenFHE v1.2.1 BGV context (Depth-0 & Depth-1), keygen, cereal serde
├── encrypted_polynomial.{h,cc}     # EncryptedPolynomial wrapper & homomorphic DFT projections
└── routing_polynomial.{h,cc}       # Eigen BDCSVD weight learning & homomorphic routing APIs

lib/network/
├── BUILD.bazel
├── patch.{h,cc}                    # Network region local routing (ApplyLocalRouting & ApplyLocalRoutingFHE)
├── gluing.{h,cc}                   # Continuity & periodicity sheaf gluing constraints
├── sheaf_router.{h,cc}             # Unified sheaf solver (Algorithm 2.1) & RouteFHE
├── anonymity_set.{h,cc}            # SHA-256 bucket assignment, VerifyKOverlap, IND-CPA cover traffic
├── encrypted_mailbox.{h,cc}        # EncryptedMailboxStorage & ComputeMailboxID_FHE
├── pir_client.{h,cc}               # PIRQuery/PIRResponse, pir_encoding byte framing, ExtractCiphertexts
└── pir_server.{h,cc}               # Blind Depth-1 ct × pt PIR query evaluation

test/
├── crypto/
│   ├── BUILD.bazel
│   ├── polynomial_test.cc
│   ├── polynomial_identity_test.cc
│   ├── rotating_identity_test.cc
│   ├── encrypted_polynomial_test.cc
│   ├── routing_polynomial_test.cc
│   └── fhe_benchmark.cc            # Google Benchmark suite for FHE, routing, and PIR
├── network/
│   ├── BUILD.bazel
│   ├── anonymity_set_test.cc
│   ├── encrypted_mailbox_test.cc
│   ├── gluing_test.cc
│   ├── patch_test.cc
│   ├── pir_test.cc
│   └── sheaf_router_test.cc
└── integration/
    ├── BUILD.bazel
    ├── simple_routing_test.cc
    ├── alice_to_bob_test.cc
    ├── alice_to_bob_fhe_test.cc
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
| `SafeParams` (default) | *(default)* | `64` | `8` | Fast local testing & CI |
| `MediumParams` | `-DF2CHAT_MEDIUM_MODE` | `256` | `16` | Small network simulations |
| `ProductionParams` | `-DF2CHAT_PRODUCTION_MODE` | `4096` | `64` | Large-scale deployments |

---

## 📈 Performance

`f2chat` separates operations by multiplicative depth to keep routing fast and noise budgets bounded:

- **Depth-0 routing primitives** (`Add`, `Subtract`, `Negate`, `MultiplyScalar`, `Rotate`, `AddPlaintext`, `ProjectToCharacter`, `HomomorphicEncodeRoute`, `ComputeMailboxID_FHE`) avoid ciphertext-ciphertext multiplication and bootstrapping.
- **Depth-1 `ct × pt` PIR** (`PIRServer::ProcessQuery`) performs $K \cdot C$ plaintext-ciphertext slot multiplications (`EvalMult(ct, pt)`) and additions across $K$ buckets and $C$ byte-packed polynomial chunks, with zero ciphertext-ciphertext multiplications and zero rotations.

Hardware-dependent timing numbers are intentionally not hardcoded here. Run the benchmark binary directly on your target machine for live measurements:

```bash
bazel run //test/crypto:fhe_benchmark
```

Measured benchmarks in `test/crypto/fhe_benchmark.cc` cover: `BM_FHEContextCreation`, `BM_KeyGeneration`, `BM_Encryption`, `BM_Decryption`, `BM_HomomorphicAdd`, `BM_HomomorphicSubtract`, `BM_ScalarMultiply`, `BM_Rotation`, `BM_CharacterProjection`, `BM_FullCycle`, `BM_CiphertextSerialization`, `BM_CiphertextDeserialization`, `BM_HomomorphicApplyRoutingWeightsDepth0`, `BM_SheafRouterLearnRouting`, `BM_SheafRouterRouteFHE`, `BM_RotatingIdentityEpochDerivation`, `BM_PIRQueryGeneration`, and `BM_PIRServerProcessQuery`.

---

## 🔬 Research & Formal Security Foundation

- **Sheaf-Wreath Attention**: Replaces iterative neural optimization with a single closed-form linear least-squares solve `w* = argmin_w ||A w - b||_2` (implemented via `Eigen::BDCSVD` in `SheafRouter::LearnRouting`) where zero residual indicates zero cohomological obstruction across patch boundaries.
- **Metadata Privacy Analysis**: `docs/metadata_privacy_proof.tex` formalizes the unlinkability game, multi-user PRF + BGV IND-CPA hybrid security reduction, intra-epoch vs. cross-epoch guarantees, honest timing-correlation assumptions, and the interaction between $k$-anonymity buckets and Depth-1 PIR.
- **Prerequisite Reading**: See [`docs/reading_list.md`](docs/reading_list.md).

---

## ⚠️ Known Scope & Limitations

- **Storage & persistence**: `EncryptedMailboxStorage` is an in-memory bucketed store; `PolynomialIdentity` local encrypted SQLite persistence is not yet implemented.
- **Traffic analysis assumptions**: Single-server Depth-1 PIR hides which bucket is retrieved, while sender/bucket anonymity within an epoch relies on $k$-overlap (`AnonymitySet::VerifyKOverlap`) and constant-rate cover traffic (`AnonymitySet::GenerateCoverTraffic`). Without constant-rate cover traffic, bursty message timing across epochs is outside the unlinkability guarantee.
- **PIR communication scaling**: `PIRQuery` sends $K$ selector ciphertexts (one per bucket), and `PIRServer::ProcessQuery` packs serialized `MailboxEntry` blobs at 1 byte per polynomial slot (`RingParams::kDegree` bytes per chunk).

---

## 📞 Contact

- **Author**: bon-cdp
- **Email**: shakilflynn@gmail.com
- **GitHub**: https://github.com/bon-cdp/f2chat

---

## 📄 License

MIT License — see [`LICENSE`](LICENSE) for full text.
