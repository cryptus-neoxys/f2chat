// test/crypto/fhe_benchmark.cc
//
// Performance benchmarks for FHE operations

#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "absl/status/status.h"
#include "lib/crypto/encrypted_polynomial.h"
#include "lib/crypto/fhe_context.h"
#include "lib/crypto/polynomial.h"
#include "lib/crypto/polynomial_identity.h"
#include "lib/crypto/polynomial_params.h"
#include "lib/crypto/routing_polynomial.h"
#include "lib/network/encrypted_mailbox.h"
#include "lib/network/gluing.h"
#include "lib/network/patch.h"
#include "lib/network/pir_client.h"
#include "lib/network/pir_server.h"
#include "lib/network/sheaf_router.h"
#include <benchmark/benchmark.h>

namespace f2chat {

// Shared context and keys for benchmarks
static std::unique_ptr<FHEContext> g_fhe_ctx;
static FHEKeyPair g_keys;
static bool g_initialized = false;

// Shared Depth-1 FHE context and keys for PIR benchmarks
static std::unique_ptr<FHEContext> g_pir_ctx;
static FHEKeyPair g_pir_keys;
static bool g_pir_initialized = false;

static bool SkipIfError(benchmark::State& state, const absl::Status& status) {
  if (status.ok()) {
    return false;
  }
  const std::string msg = status.ToString();
  state.SkipWithError(msg.c_str());
  return true;
}

// Setup function for Depth-0 benchmarks
static void EnsureInitialized(benchmark::State& state) {
  if (!g_initialized) {
    auto fhe_ctx_or = FHEContext::Create();
    if (!fhe_ctx_or.ok()) {
      state.SkipWithError("FHE context creation failed");
      return;
    }
    g_fhe_ctx = std::make_unique<FHEContext>(std::move(fhe_ctx_or.value()));
    
    auto keys_or = g_fhe_ctx->GenerateKeyPair();
    if (!keys_or.ok()) {
      state.SkipWithError("Key generation failed");
      return;
    }
    g_keys = std::move(keys_or.value());
    g_initialized = true;
  }
}

// Setup function for Depth-1 PIR benchmarks
static void EnsurePirInitialized(benchmark::State& state) {
  if (!g_pir_initialized) {
    auto pir_ctx_or = FHEContext::CreateWithDepth(1);
    if (SkipIfError(state, pir_ctx_or.status())) {
      return;
    }
    g_pir_ctx = std::make_unique<FHEContext>(std::move(pir_ctx_or.value()));

    auto pir_keys_or = g_pir_ctx->GenerateKeyPair();
    if (SkipIfError(state, pir_keys_or.status())) {
      return;
    }
    g_pir_keys = std::move(pir_keys_or.value());
    g_pir_initialized = true;
  }
}

namespace {

int64_t ModMul(int64_t a, int64_t b, int64_t m) {
  return static_cast<int64_t>((static_cast<__int128>(a) * b) % m);
}

int64_t ModPow(int64_t base, int64_t exp, int64_t m) {
  int64_t res = 1;
  base = ((base % m) + m) % m;
  while (exp > 0) {
    if (exp & 1) res = ModMul(res, base, m);
    base = ModMul(base, base, m);
    exp >>= 1;
  }
  return res;
}

Polynomial MakeCharacterPoly(const std::vector<int64_t>& char_coeffs) {
  constexpr int64_t p = RingParams::kModulus;
  constexpr int k = RingParams::kNumCharacters;
  const int64_t omega = ModPow(3, (p - 1) / k, p);
  const int64_t omega_inv = ModPow(omega, p - 2, p);

  std::vector<int64_t> coeffs(RingParams::kDegree, 0);
  for (int s = 0; s < RingParams::kDegree; ++s) {
    const int k_idx = s % k;
    int64_t val = 0;
    for (int j = 0; j < k && j < static_cast<int>(char_coeffs.size()); ++j) {
      const int64_t factor =
          ModPow(omega_inv, static_cast<int64_t>(j) * k_idx, p);
      val = (val + ModMul(((char_coeffs[j] % p) + p) % p, factor, p)) % p;
    }
    coeffs[s] = val;
  }
  return Polynomial(coeffs);
}

std::vector<RoutingExample> MakeFullRankIdentityExamples() {
  constexpr int k = RingParams::kNumCharacters;
  std::vector<RoutingExample> examples;
  examples.reserve(k);
  for (int t = 0; t < k; ++t) {
    std::vector<int64_t> c_src(k, 0);
    std::vector<int64_t> c_dst(k, 0);
    std::vector<int64_t> c_msg(k, 0);
    c_src[t] = 1;
    c_dst[(t + 1) % k] = 1;
    c_msg[(t + 2) % k] = 1;

    Polynomial src = MakeCharacterPoly(c_src);
    Polynomial dst = MakeCharacterPoly(c_dst);
    Polynomial msg = MakeCharacterPoly(c_msg);
    Polynomial expected = RoutingPolynomial::EncodeRoute(src, dst, msg);
    examples.push_back({src, dst, msg, expected});
  }
  return examples;
}

RoutingProblem MakeBenchmarkRoutingProblem() {
  auto p1 = std::make_shared<Patch>(Patch::Create(
      "us-east",
      RoutingPolynomial::CreateIdentityWeights(1, RingParams::kNumCharacters)));
  auto p2 = std::make_shared<Patch>(Patch::Create(
      "eu-west",
      RoutingPolynomial::CreateIdentityWeights(1, RingParams::kNumCharacters)));
  auto p3 = std::make_shared<Patch>(Patch::Create(
      "ap-south",
      RoutingPolynomial::CreateIdentityWeights(1, RingParams::kNumCharacters)));

  const Polynomial boundary1 = MakeCharacterPoly({1, 1, 1, 1, 1, 1, 1, 1});
  const Polynomial boundary2 = MakeCharacterPoly({1, 0, 1, 0, 0, 0, 0, 0});

  RoutingProblem problem;
  problem.patches = {p1, p2, p3};
  problem.gluings = {
      GluingConstraintBuilder::CreateContinuity("us-east", "eu-west", boundary1),
      GluingConstraintBuilder::CreatePeriodicity(
          {"us-east", "eu-west", "ap-south"}, boundary2),
  };
  problem.examples = MakeFullRankIdentityExamples();
  return problem;
}

}  // namespace

// Benchmark: Context creation
static void BM_FHEContextCreation(benchmark::State& state) {
  for (auto _ : state) {
    auto fhe_ctx = FHEContext::Create();
    benchmark::DoNotOptimize(fhe_ctx);
  }
}
BENCHMARK(BM_FHEContextCreation);

// Benchmark: Key generation
static void BM_KeyGeneration(benchmark::State& state) {
  EnsureInitialized(state);
  if (!g_initialized) return;

  for (auto _ : state) {
    auto keys = g_fhe_ctx->GenerateKeyPair();
    if (SkipIfError(state, keys.status())) break;
    benchmark::DoNotOptimize(keys);
  }
}
BENCHMARK(BM_KeyGeneration);

// Benchmark: Encryption
static void BM_Encryption(benchmark::State& state) {
  EnsureInitialized(state);
  if (!g_initialized) return;
  Polynomial poly({1, 2, 3, 4, 5, 6, 7, 8});

  for (auto _ : state) {
    auto enc = EncryptedPolynomial::Encrypt(poly, g_keys.public_key, *g_fhe_ctx);
    if (SkipIfError(state, enc.status())) break;
    benchmark::DoNotOptimize(enc);
  }
}
BENCHMARK(BM_Encryption);

// Benchmark: Decryption
static void BM_Decryption(benchmark::State& state) {
  EnsureInitialized(state);
  if (!g_initialized) return;
  Polynomial poly({1, 2, 3, 4, 5, 6, 7, 8});
  auto enc_or =
      EncryptedPolynomial::Encrypt(poly, g_keys.public_key, *g_fhe_ctx);
  if (SkipIfError(state, enc_or.status())) return;
  const EncryptedPolynomial enc = std::move(enc_or).value();

  for (auto _ : state) {
    auto dec = enc.Decrypt(g_keys.private_key, *g_fhe_ctx);
    if (SkipIfError(state, dec.status())) break;
    benchmark::DoNotOptimize(dec);
  }
}
BENCHMARK(BM_Decryption);

// Benchmark: Homomorphic addition
static void BM_HomomorphicAdd(benchmark::State& state) {
  EnsureInitialized(state);
  if (!g_initialized) return;
  Polynomial poly1({1, 2, 3, 4});
  Polynomial poly2({5, 6, 7, 8});
  auto enc1_or =
      EncryptedPolynomial::Encrypt(poly1, g_keys.public_key, *g_fhe_ctx);
  if (SkipIfError(state, enc1_or.status())) return;
  auto enc2_or =
      EncryptedPolynomial::Encrypt(poly2, g_keys.public_key, *g_fhe_ctx);
  if (SkipIfError(state, enc2_or.status())) return;
  const EncryptedPolynomial enc1 = std::move(enc1_or).value();
  const EncryptedPolynomial enc2 = std::move(enc2_or).value();

  for (auto _ : state) {
    auto result = enc1.Add(enc2, *g_fhe_ctx);
    if (SkipIfError(state, result.status())) break;
    benchmark::DoNotOptimize(result);
  }
}
BENCHMARK(BM_HomomorphicAdd);

// Benchmark: Homomorphic subtraction
static void BM_HomomorphicSubtract(benchmark::State& state) {
  EnsureInitialized(state);
  if (!g_initialized) return;
  Polynomial poly1({10, 20, 30, 40});
  Polynomial poly2({1, 2, 3, 4});
  auto enc1_or =
      EncryptedPolynomial::Encrypt(poly1, g_keys.public_key, *g_fhe_ctx);
  if (SkipIfError(state, enc1_or.status())) return;
  auto enc2_or =
      EncryptedPolynomial::Encrypt(poly2, g_keys.public_key, *g_fhe_ctx);
  if (SkipIfError(state, enc2_or.status())) return;
  const EncryptedPolynomial enc1 = std::move(enc1_or).value();
  const EncryptedPolynomial enc2 = std::move(enc2_or).value();

  for (auto _ : state) {
    auto result = enc1.Subtract(enc2, *g_fhe_ctx);
    if (SkipIfError(state, result.status())) break;
    benchmark::DoNotOptimize(result);
  }
}
BENCHMARK(BM_HomomorphicSubtract);

// Benchmark: Scalar multiplication
static void BM_ScalarMultiply(benchmark::State& state) {
  EnsureInitialized(state);
  if (!g_initialized) return;
  Polynomial poly({1, 2, 3, 4});
  auto enc_or =
      EncryptedPolynomial::Encrypt(poly, g_keys.public_key, *g_fhe_ctx);
  if (SkipIfError(state, enc_or.status())) return;
  const EncryptedPolynomial enc = std::move(enc_or).value();

  for (auto _ : state) {
    auto result = enc.MultiplyScalar(5, *g_fhe_ctx);
    if (SkipIfError(state, result.status())) break;
    benchmark::DoNotOptimize(result);
  }
}
BENCHMARK(BM_ScalarMultiply);

// Benchmark: Rotation
static void BM_Rotation(benchmark::State& state) {
  EnsureInitialized(state);
  if (!g_initialized) return;
  Polynomial poly({1, 2, 3, 4, 5, 6, 7, 8});
  auto enc_or =
      EncryptedPolynomial::Encrypt(poly, g_keys.public_key, *g_fhe_ctx);
  if (SkipIfError(state, enc_or.status())) return;
  const EncryptedPolynomial enc = std::move(enc_or).value();

  for (auto _ : state) {
    auto result = enc.Rotate(2, *g_fhe_ctx);
    if (SkipIfError(state, result.status())) break;
    benchmark::DoNotOptimize(result);
  }
}
BENCHMARK(BM_Rotation);

// Benchmark: Character projection (most expensive operation)
static void BM_CharacterProjection(benchmark::State& state) {
  EnsureInitialized(state);
  if (!g_initialized) return;
  Polynomial poly({1, 2, 3, 4, 5, 6, 7, 8});
  auto enc_or =
      EncryptedPolynomial::Encrypt(poly, g_keys.public_key, *g_fhe_ctx);
  if (SkipIfError(state, enc_or.status())) return;
  const EncryptedPolynomial enc = std::move(enc_or).value();

  for (auto _ : state) {
    auto result = enc.ProjectToCharacter(0, *g_fhe_ctx);
    if (SkipIfError(state, result.status())) break;
    benchmark::DoNotOptimize(result);
  }
}
BENCHMARK(BM_CharacterProjection);

// Benchmark: Full encrypt-operate-decrypt cycle
static void BM_FullCycle(benchmark::State& state) {
  EnsureInitialized(state);
  if (!g_initialized) return;
  Polynomial poly({1, 2, 3, 4});

  for (auto _ : state) {
    auto enc = EncryptedPolynomial::Encrypt(poly, g_keys.public_key, *g_fhe_ctx);
    if (SkipIfError(state, enc.status())) break;
    auto doubled = enc->MultiplyScalar(2, *g_fhe_ctx);
    if (SkipIfError(state, doubled.status())) break;
    auto dec = doubled->Decrypt(g_keys.private_key, *g_fhe_ctx);
    if (SkipIfError(state, dec.status())) break;
    benchmark::DoNotOptimize(dec);
  }
}
BENCHMARK(BM_FullCycle);

// Benchmark: Ciphertext binary serialization
static void BM_CiphertextSerialization(benchmark::State& state) {
  EnsureInitialized(state);
  if (!g_initialized) return;

  const Polynomial poly({1, 2, 3, 4, 5, 6, 7, 8});
  auto enc_or =
      EncryptedPolynomial::Encrypt(poly, g_keys.public_key, *g_fhe_ctx);
  if (SkipIfError(state, enc_or.status())) return;
  const EncryptedPolynomial enc = std::move(enc_or).value();

  for (auto _ : state) {
    auto serialized = enc.Serialize(*g_fhe_ctx);
    if (SkipIfError(state, serialized.status())) break;
    benchmark::DoNotOptimize(serialized);
  }
}
BENCHMARK(BM_CiphertextSerialization);

// Benchmark: Ciphertext binary deserialization
static void BM_CiphertextDeserialization(benchmark::State& state) {
  EnsureInitialized(state);
  if (!g_initialized) return;

  const Polynomial poly({1, 2, 3, 4, 5, 6, 7, 8});
  auto enc_or =
      EncryptedPolynomial::Encrypt(poly, g_keys.public_key, *g_fhe_ctx);
  if (SkipIfError(state, enc_or.status())) return;

  auto bytes_or = enc_or->Serialize(*g_fhe_ctx);
  if (SkipIfError(state, bytes_or.status())) return;
  const std::string serialized = std::move(bytes_or).value();

  for (auto _ : state) {
    auto deserialized = EncryptedPolynomial::Deserialize(serialized, *g_fhe_ctx);
    if (SkipIfError(state, deserialized.status())) break;
    benchmark::DoNotOptimize(deserialized);
  }
}
BENCHMARK(BM_CiphertextDeserialization);

// Benchmark: Depth-0 uniform HomomorphicApplyRoutingWeights
static void BM_HomomorphicApplyRoutingWeightsDepth0(benchmark::State& state) {
  EnsureInitialized(state);
  if (!g_initialized) return;

  const Polynomial poly({1, 2, 3, 4, 5, 6, 7, 8});
  auto enc_or =
      EncryptedPolynomial::Encrypt(poly, g_keys.public_key, *g_fhe_ctx);
  if (SkipIfError(state, enc_or.status())) return;
  const EncryptedPolynomial enc = std::move(enc_or).value();

  const RoutingWeights weights =
      RoutingPolynomial::CreateIdentityWeights(1, RingParams::kNumCharacters);

  for (auto _ : state) {
    auto routed = RoutingPolynomial::HomomorphicApplyRoutingWeights(
        enc, weights, *g_fhe_ctx);
    if (SkipIfError(state, routed.status())) break;
    benchmark::DoNotOptimize(routed);
  }
}
BENCHMARK(BM_HomomorphicApplyRoutingWeightsDepth0);

// Benchmark: SheafRouter Eigen SVD LearnRouting
static void BM_SheafRouterLearnRouting(benchmark::State& state) {
  const RoutingProblem problem = MakeBenchmarkRoutingProblem();
  auto router_or = SheafRouter::Create(problem);
  if (SkipIfError(state, router_or.status())) return;
  SheafRouter router = std::move(router_or).value();

  for (auto _ : state) {
    auto result = router.LearnRouting();
    if (SkipIfError(state, result.status())) break;
    if (!result->success) {
      state.SkipWithError("SheafRouter::LearnRouting failed to converge");
      break;
    }
    benchmark::DoNotOptimize(result);
  }
}
BENCHMARK(BM_SheafRouterLearnRouting);

// Benchmark: SheafRouter Depth-0 RouteFHE
static void BM_SheafRouterRouteFHE(benchmark::State& state) {
  EnsureInitialized(state);
  if (!g_initialized) return;

  const RoutingProblem problem = MakeBenchmarkRoutingProblem();
  auto router_or = SheafRouter::Create(problem);
  if (SkipIfError(state, router_or.status())) return;
  SheafRouter router = std::move(router_or).value();

  auto learn_or = router.LearnRouting();
  if (SkipIfError(state, learn_or.status())) return;
  if (!learn_or->success) {
    state.SkipWithError("SheafRouter::LearnRouting failed to converge");
    return;
  }

  const Polynomial msg({10, 20, 30, 40, 50, 60, 70, 80});
  const Polynomial src({1, 3, 5, 7, 9, 11, 13, 15});
  const Polynomial dst({2, 4, 6, 8, 10, 12, 14, 16});

  auto enc_msg =
      EncryptedPolynomial::Encrypt(msg, g_keys.public_key, *g_fhe_ctx);
  if (SkipIfError(state, enc_msg.status())) return;
  auto enc_src =
      EncryptedPolynomial::Encrypt(src, g_keys.public_key, *g_fhe_ctx);
  if (SkipIfError(state, enc_src.status())) return;
  auto enc_dst =
      EncryptedPolynomial::Encrypt(dst, g_keys.public_key, *g_fhe_ctx);
  if (SkipIfError(state, enc_dst.status())) return;

  for (auto _ : state) {
    auto routed =
        router.RouteFHE(*enc_msg, *enc_src, *enc_dst, *g_fhe_ctx);
    if (SkipIfError(state, routed.status())) break;
    benchmark::DoNotOptimize(routed);
  }
}
BENCHMARK(BM_SheafRouterRouteFHE);

// Benchmark: RotatingPolynomialIdentity epoch derivation
static void BM_RotatingIdentityEpochDerivation(benchmark::State& state) {
  auto identity_or = RotatingPolynomialIdentity::Create(
      "f2chat-benchmark-prf-seed-0123456789");
  if (SkipIfError(state, identity_or.status())) return;
  const RotatingPolynomialIdentity identity = std::move(identity_or).value();
  int64_t epoch = 0;

  for (auto _ : state) {
    Polynomial poly = identity.GetIdentityForEpoch(epoch++);
    benchmark::DoNotOptimize(poly);
  }
}
BENCHMARK(BM_RotatingIdentityEpochDerivation);

// Benchmark: Depth-1 PIR query generation
static void BM_PIRQueryGeneration(benchmark::State& state) {
  EnsurePirInitialized(state);
  if (!g_pir_initialized) return;

  const int64_t num_buckets = state.range(0);
  const int64_t target_bucket = num_buckets / 2;

  for (auto _ : state) {
    auto query = PIRClient::GenerateQuery(
        target_bucket, num_buckets, g_pir_keys.public_key, *g_pir_ctx);
    if (SkipIfError(state, query.status())) break;
    benchmark::DoNotOptimize(query);
  }
}
BENCHMARK(BM_PIRQueryGeneration)->Arg(4)->Arg(8)->Arg(16);

// Benchmark: Depth-1 PIR server query processing over EncryptedMailboxStorage
static void BM_PIRServerProcessQuery(benchmark::State& state) {
  EnsureInitialized(state);
  if (!g_initialized) return;
  EnsurePirInitialized(state);
  if (!g_pir_initialized) return;

  const int64_t num_buckets = state.range(0);
  auto storage_or = EncryptedMailboxStorage::Create(num_buckets);
  if (SkipIfError(state, storage_or.status())) return;
  EncryptedMailboxStorage storage = std::move(storage_or).value();

  const Polynomial msg({72, 101, 108, 108, 111});
  auto enc_msg_or =
      EncryptedPolynomial::Encrypt(msg, g_keys.public_key, *g_fhe_ctx);
  if (SkipIfError(state, enc_msg_or.status())) return;
  auto serialized_or = enc_msg_or->Serialize(*g_fhe_ctx);
  if (SkipIfError(state, serialized_or.status())) return;

  for (int64_t b = 0; b < num_buckets; ++b) {
    if (SkipIfError(state, storage.StoreSerialized(b, serialized_or.value(),
                                                   /*epoch=*/b + 1))) {
      return;
    }
  }

  auto query_or = PIRClient::GenerateQuery(
      num_buckets / 2, num_buckets, g_pir_keys.public_key, *g_pir_ctx);
  if (SkipIfError(state, query_or.status())) return;
  const PIRQuery query = std::move(query_or).value();

  for (auto _ : state) {
    auto response = PIRServer::ProcessQuery(query, storage, *g_pir_ctx);
    if (SkipIfError(state, response.status())) break;
    benchmark::DoNotOptimize(response);
  }
}
BENCHMARK(BM_PIRServerProcessQuery)->Arg(4)->Arg(8)->Arg(16);

}  // namespace f2chat

BENCHMARK_MAIN();
