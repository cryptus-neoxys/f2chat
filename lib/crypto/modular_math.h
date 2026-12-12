// lib/crypto/modular_math.h
//
// Shared modular arithmetic and Z_p linear algebra helpers (zero Eigen dep).

#ifndef F2CHAT_LIB_CRYPTO_MODULAR_MATH_H_
#define F2CHAT_LIB_CRYPTO_MODULAR_MATH_H_

#include <cstddef>
#include <cstdint>
#include <optional>
#include <utility>
#include <vector>

namespace f2chat {

// Modular reduction ensuring result in [0, modulus - 1].
inline int64_t ModP(int64_t value, int64_t modulus) {
  if (modulus <= 0) return 0;
  int64_t r = value % modulus;
  if (r < 0) r += modulus;
  return r;
}

// Balanced modular reduction into [-(modulus - 1) / 2, modulus / 2].
inline int64_t CenterModP(int64_t value, int64_t modulus) {
  if (modulus <= 0) return 0;
  int64_t r = ModP(value, modulus);
  if (r > modulus / 2) r -= modulus;
  return r;
}

// Overflow-safe modular multiplication (a * b mod modulus).
inline int64_t ModMulP(int64_t a, int64_t b, int64_t modulus) {
  if (modulus <= 1) return 0;
  const int64_t na = ModP(a, modulus);
  const int64_t nb = ModP(b, modulus);
#ifdef __SIZEOF_INT128__
  return static_cast<int64_t>(
      (static_cast<__int128>(na) * static_cast<__int128>(nb)) % modulus);
#else
  uint64_t x = static_cast<uint64_t>(na);
  uint64_t y = static_cast<uint64_t>(nb);
  const uint64_t m = static_cast<uint64_t>(modulus);
  uint64_t res = 0;
  while (y > 0) {
    if (y & 1ULL) {
      res = (res >= m - x) ? (res - (m - x)) : (res + x);
    }
    y >>= 1ULL;
    if (y > 0) {
      x = (x >= m - x) ? (x - (m - x)) : (x + x);
    }
  }
  return static_cast<int64_t>(res);
#endif
}

// Modular exponentiation (base^exp mod modulus) for exp >= 0.
inline int64_t ModPowP(int64_t base, int64_t exp, int64_t modulus) {
  if (modulus <= 1 || exp < 0) return 0;
  int64_t result = 1;
  base = ModP(base, modulus);
  while (exp > 0) {
    if (exp & 1) {
      result = ModMulP(result, base, modulus);
    }
    base = ModMulP(base, base, modulus);
    exp >>= 1;
  }
  return result;
}

// Modular multiplicative inverse via extended Euclidean algorithm.
// Returns 0 if modulus <= 1 or gcd(a, modulus) != 1.
inline int64_t ModInverseP(int64_t a, int64_t modulus) {
  if (modulus <= 1) return 0;
  const int64_t m0 = modulus;
  int64_t old_r = ModP(a, m0);
  int64_t r = m0;
  int64_t old_s = 1;
  int64_t s = 0;

  while (r != 0) {
    const int64_t q = old_r / r;
    const int64_t next_r = old_r - q * r;
    old_r = r;
    r = next_r;

    const int64_t next_s = old_s - q * s;
    old_s = s;
    s = next_s;
  }

  if (old_r != 1) return 0;
  if (old_s < 0) old_s += m0;
  return old_s;
}

// Finds a primitive n-th root of unity mod |modulus| using generator g = 3.
inline int64_t FindRootOfUnity(int n, int64_t modulus) {
  if (n <= 0 || modulus <= 1) return 0;
  constexpr int64_t kGenerator = 3;
  return ModPowP(kGenerator, (modulus - 1) / n, modulus);
}

// Rank & consistency summary for A * w ≡ b (mod modulus).
struct LinearModPRank {
  int rank_a = 0;
  int rank_augmented = 0;
  int inconsistent_equations = 0;
  bool consistent = true;
};

namespace internal {

inline std::optional<std::vector<double>> RunModPGaussJordan(
    const std::vector<std::vector<int64_t>>& a_rows,
    const std::vector<int64_t>& b_rows,
    int num_cols,
    int64_t modulus,
    LinearModPRank* out_summary) {
  LinearModPRank summary;
  if (modulus <= 1 || num_cols < 0 || a_rows.size() != b_rows.size()) {
    summary.consistent = false;
    if (out_summary != nullptr) *out_summary = summary;
    return std::nullopt;
  }

  const int num_rows = static_cast<int>(a_rows.size());
  if (num_cols == 0) {
    for (int r = 0; r < num_rows; ++r) {
      if (ModP(b_rows[r], modulus) != 0) {
        ++summary.inconsistent_equations;
      }
    }
    summary.rank_a = 0;
    summary.rank_augmented = (summary.inconsistent_equations > 0) ? 1 : 0;
    summary.consistent = (summary.inconsistent_equations == 0);
    if (out_summary != nullptr) *out_summary = summary;
    if (!summary.consistent) return std::nullopt;
    return std::vector<double>{};
  }

  std::vector<std::vector<int64_t>> mat(
      num_rows, std::vector<int64_t>(num_cols + 1, 0));

  for (int r = 0; r < num_rows; ++r) {
    if (a_rows[r].size() < static_cast<size_t>(num_cols)) {
      summary.consistent = false;
      if (out_summary != nullptr) *out_summary = summary;
      return std::nullopt;
    }
    for (int c = 0; c < num_cols; ++c) {
      mat[r][c] = ModP(a_rows[r][c], modulus);
    }
    mat[r][num_cols] = ModP(b_rows[r], modulus);
  }

  std::vector<int> pivot_row_for_col(num_cols, -1);
  int pivot_row = 0;

  for (int col = 0; col < num_cols && pivot_row < num_rows; ++col) {
    int sel = -1;
    int64_t inv = 0;
    for (int r = pivot_row; r < num_rows; ++r) {
      if (mat[r][col] != 0) {
        const int64_t candidate_inv = ModInverseP(mat[r][col], modulus);
        if (candidate_inv != 0) {
          sel = r;
          inv = candidate_inv;
          break;
        }
      }
    }
    if (sel < 0) continue;

    std::swap(mat[pivot_row], mat[sel]);
    for (int c = col; c <= num_cols; ++c) {
      mat[pivot_row][c] = ModMulP(mat[pivot_row][c], inv, modulus);
    }

    for (int r = 0; r < num_rows; ++r) {
      if (r == pivot_row || mat[r][col] == 0) continue;
      const int64_t factor = mat[r][col];
      for (int c = col; c <= num_cols; ++c) {
        const int64_t sub = ModMulP(factor, mat[pivot_row][c], modulus);
        mat[r][c] = ModP(mat[r][c] - sub, modulus);
      }
    }

    pivot_row_for_col[col] = pivot_row;
    ++pivot_row;
  }

  for (int r = pivot_row; r < num_rows; ++r) {
    if (mat[r][num_cols] != 0) {
      ++summary.inconsistent_equations;
    }
  }
  summary.rank_a = pivot_row;
  summary.rank_augmented =
      pivot_row + ((summary.inconsistent_equations > 0) ? 1 : 0);
  summary.consistent = (summary.inconsistent_equations == 0);
  if (out_summary != nullptr) *out_summary = summary;
  if (!summary.consistent) {
    return std::nullopt;
  }

  std::vector<double> w(num_cols, 0.0);
  for (int col = 0; col < num_cols; ++col) {
    if (pivot_row_for_col[col] >= 0) {
      w[col] = static_cast<double>(
          CenterModP(mat[pivot_row_for_col[col]][num_cols], modulus));
    }
  }
  return w;
}

}  // namespace internal

// Analyzes exact F_p rank and consistency of A * w ≡ b (mod modulus).
inline LinearModPRank AnalyzeLinearSystemModP(
    const std::vector<std::vector<int64_t>>& a_rows,
    const std::vector<int64_t>& b_rows,
    int num_cols,
    int64_t modulus) {
  LinearModPRank summary;
  internal::RunModPGaussJordan(a_rows, b_rows, num_cols, modulus, &summary);
  return summary;
}

// Solves A * w ≡ b (mod modulus) over Z_p via Gauss-Jordan elimination.
// Returns centered weights in [-(p-1)/2, p/2] if consistent, else std::nullopt.
inline std::optional<std::vector<double>> SolveLinearSystemModP(
    const std::vector<std::vector<int64_t>>& a_rows,
    const std::vector<int64_t>& b_rows,
    int num_cols,
    int64_t modulus,
    int* out_rank = nullptr) {
  LinearModPRank summary;
  auto sol = internal::RunModPGaussJordan(a_rows, b_rows, num_cols, modulus, &summary);
  if (out_rank != nullptr && sol.has_value()) {
    *out_rank = summary.rank_a;
  }
  return sol;
}

}  // namespace f2chat

#endif  // F2CHAT_LIB_CRYPTO_MODULAR_MATH_H_
