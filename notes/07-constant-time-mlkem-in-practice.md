# 07. Implementing constant-time ML-KEM in practice

Last verified: 29 December 2026 · Primary sources: NIST FIPS 203, NIST ACVP-Server, KyberSlash (TCHES 2025), Valgrind, `dudect`, `SILENT` · Related lab: [mlkem-ct-lab](https://github.com/Danix29/mlkem-ct-lab)

Numbers in brackets point to the primary sources at the end of this note. [Note 03](03-lwe-and-module-lwe.md)
derived ML-KEM's byte sizes from Module-LWE and [Note 04](04-side-channels-mlkem-mldsa.md) surveyed
timing leaks; this note records what actually breaks — and how we verify correctness and
constant-time execution — when implementing **FIPS 203** [1] from scratch in zero-dependency Rust
([`mlkem-ct-lab`](https://github.com/Danix29/mlkem-ct-lab)).

## 1. Final FIPS 203 pitfalls that catch Round-3 habits

Two subtle differences between Kyber Round 3 and final **FIPS 203** [1] break interoperability if
copied carelessly from older blog posts:

1. **Domain separation in `K-PKE.KeyGen` (Algorithm 13):** final FIPS 203 hashes `G(d || k)` (with
   the single-byte module rank $k \in \{2, 3, 4\}$ appended to the 32-byte seed `d`), whereas Round-3
   Kyber hashed `G(d)` alone.
2. **Mandatory input validation (§7.2 and §7.3):**
   - `encapsulationKeyCheck` (§7.2) must reject any encapsulation key whose decoded 12-bit
     coefficients contain a non-canonical value $\ge 3329$ (verified by checking
     `ByteEncode_12(ByteDecode_12(t)) == t`).
   - `decapsulationKeyCheck` (§7.3) verifies the public hash `H(ek) == dk[768k+32 .. 768k+64]`.
   - `ML-KEM.Decaps_internal` (Algorithm 18) must **never** return an error on an invalid ciphertext;
     it returns `J(z || c)` selected via branchless masking.

Validated in [`mlkem-ct-lab`](https://github.com/Danix29/mlkem-ct-lab) against **240/240 official
NIST ACVP vectors** (`usnistgov/ACVP-Server` [2]: 75 `keyGen`, 75 `encapsulation`, 30
`decapsulation` incl. modified ciphertexts, 30 `encapsulationKeyCheck`, 30 `decapsulationKeyCheck`)
**and** byte-for-byte interoperability with **OpenSSL 3.5.10** across `ML-KEM-512/768/1024`
(including 1-bit-flipped Fujisaki–Okamoto implicit rejection).

## 2. Eliminating KyberSlash with exact Barrett multiply-shift

FIPS 203 `Compress_d(x)` divides by $q = 3329$ [1, 3]:

$$\text{Compress}_d(x) = \left\lfloor \frac{2^d}{3329} x + \frac{1}{2} \right\rfloor \bmod 2^d = \left\lfloor \frac{(x \ll d) + 1664}{3329} \right\rfloor \bmod 2^d$$

Replacing `/ 3329` with a compile-time Barrett multiplier $M = \lceil 2^{36} / 3329 \rceil = 20\,642\,679$
and right shift by 36 bits eliminates every hardware division:

```c
uint64_t num = ((uint64_t)u << d) + (3329u / 2u);
uint64_t q_hat = (num * 20642679ULL) >> 36;
return (uint16_t)(q_hat & ((1ULL << d) - 1ULL));
```

Why this is safe and exact (independently checked across all $x \in [0, 3328]$ and
$d \in \{1, 4, 5, 10, 11\}$ by [`scripts/verify_sizes.py`](../scripts/verify_sizes.py)):

- Largest numerator is $(3328 \ll 11) + 1664 = 6\,817\,408 < 2^{23}$.
- Largest product is $6\,817\,408 \times 20\,642\,679 \approx 1.41 \times 10^{14} \ll 2^{64}$ (zero overflow in `u64`).
- `objdump -d` across 18 builds in [`mlkem-ct-lab`](https://github.com/Danix29/mlkem-ct-lab)
  found **5 `DIV` instructions** on `kyberslash_vuln.c` under `gcc -Os` (and 5 under `clang -O0`),
  versus **0 `div`/`idiv`** across all 8 `{gcc, clang} × {-O0, -O2, -O3, -Os}` constant-time C
  builds and **0 across 11 Rust symbols** under both `opt-level=3` and `opt-level=s`.

## 3. Secret-slice tainting in Valgrind / `TIMECOP`

A subtle practical detail when running **Valgrind `memcheck`** [4] on `ML-KEM.Decaps_internal`: you
must taint **only** the secret slices of `dk` (`dk[0..1152]` containing `dk_pke`, and
`dk[2368..2400]` containing `z` for ML-KEM-768). Marking the entire 2,400-byte `dk` buffer as
`UNDEFINED` triggers a false positive inside FIPS 203 §7.3's public `H(ek) == h` validation check.

In `mlkem-ct-lab`:
- **Negative control (`--leaky`):** early-exit comparison `leaky_fo_select` triggers exit code `42`
  with **501 Valgrind errors** — confirming the taint detector works.
- **Constant-time C11 (`--c-ct`):** **0 errors** (exit `0`).
- **Compiled Rust `mlkem768_decaps` (`--rust-mlkem`):** **0 errors** (exit `0`) across both valid
  and corrupted-ciphertext implicit-rejection paths.

## 4. Layered auditing: why `dudect` alone can miss real `DIV` bugs

```mermaid
flowchart LR
    A["1. NIST ACVP 240/240 + OpenSSL interop"]
    B["2. objdump -d (0 div/idiv across flags)"]
    C["3. Valgrind TIMECOP (secret-slice taint)"]
    D["4. dudect |t| + decile quantile shift"]
    A --> B --> C --> D
```

| Target (`mlkem-ct-lab`) | `objdump` `DIV` | `TIMECOP` errors | `dudect` `\|t\|` | Max decile Δ (cyc) |
|---|--:|--:|--:|--:|
| `leaky_fo_select` (control) | — | **501** | **18,392.52** | **2,438.00** |
| `kyberslash2_d4_vuln_Os` (`gcc -Os`) | **5** | — | 0.94 | 0.00 |
| `ct_fo_select` (Barrett / mask) | 0 | 0 | 0.74 | 0.00 |
| `poly_compress_d4_ct` (Barrett) | 0 | 0 | 1.82 | 0.00 (**2.09× faster**) |
| `rust_mlkem768_decaps` (valid vs reject) | 0 | 0 | 1.05 | 4,148.00 (0.81% of 514k) |

> [!NOTE]
> **My reading:** the `kyberslash2_d4_vuln_Os` row is the single most valuable lesson of the
> experiment. On a modern virtualized x86_64 CPU, `dudect` [5] reported `|t| = 0.94` and
> `qΔ = 0.00 cyc` — indistinguishable from constant-time — **even though `objdump -d` proved 5
> variable-time `DIV` instructions were present** (which leak keys within minutes on Cortex-A7/M4
> and show measurable jumps on Zen 2 and SiFive U74 [3]). Nonparametric tools like `SILENT` [6]
> improve statistical rigor on the target hardware, yet **static binary checks and dynamic tainting
> remain indispensable** across every compiler and ISA you ship.

## Sources

1. NIST, *FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard*, August 2024
   (Algorithms 13–18, Sections 7.2–7.3). https://csrc.nist.gov/pubs/fips/203/final
2. NIST, *ACVP-Server: ML-KEM-keyGen-FIPS203 and ML-KEM-encapDecap-FIPS203 vectors*.
   https://github.com/usnistgov/ACVP-Server
3. D. J. Bernstein, K. Bhargavan, S. Bhasin, et al., "KyberSlash: Exploiting secret-dependent
   division timings in Kyber implementations," *IACR TCHES* 2025(2):209–234.
   https://kyberslash.cr.yp.to/papers.html
4. Valgrind Project, *Memcheck manual*. https://www.valgrind.org/
5. O. Reparaz, J. Balasch, I. Verbauwhede, "Dude, is my code constant time?" (*dudect*),
   *DATE 2017* / IACR ePrint `2016/1123`. https://eprint.iacr.org/2016/1123
6. M. Dunsche, P. Bastian, M. Maehren, et al., "SILENT: A New Lens on Statistics in Software
   Timing Side Channels," April 2025. https://arxiv.org/abs/2504.19821

---

← [06. Post-quantum TLS 1.3 and Merkle Tree Certificates](06-pq-tls-and-merkle-tree-certs.md) · [Index](../README.md) · [Glossary](../glossary.md)
