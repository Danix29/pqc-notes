# 04. Side channels in ML-KEM and ML-DSA

Last verified: 29 December 2026 · Primary sources: KyberSlash (TCHES 2025), NIST FIPS 203 & 204, dudect, SILENT, Adjonyo et al. (2025), ePrint 2024/1709 · Related labs: [pq-tls-lab](https://github.com/Danix29/pq-tls-lab), [mlkem-ct-lab](https://github.com/Danix29/mlkem-ct-lab)

Numbers in brackets point to the primary sources at the end of this note. Mathematical correctness
does **not** imply implementation security: nearly all practical PQC breaks against standardized
algorithms attack the *code and hardware*, not the underlying lattice problem.

## 1. Why PQC is surprisingly fragile at the machine level

Constant-time discipline requires that **control flow**, **memory addresses**, and **variable-time
instructions** (such as integer division, shift amounts on older cores, or floating-point rounding)
never depend on secret data. PQC introduces three hazards that make this harder than in `X25519`:

1. **Compilers silently break "safe" expressions:** an innocent `/ 3329` written for a public
   constant can compile into a multiply-shift under `-O3` and a secret-dependent `DIV` (or branching
   soft-division call) under `-Os` [1, 2].
2. **Rejection sampling and variable loops:** both ML-KEM (`SampleNTT`) and ML-DSA
   (`RejNTTPoly`, `RejBoundedPoly`, and signing aborts) retry until a condition holds. Rejecting
   public randomness is safe; leaking *secret-dependent* retries (as in ML-DSA's norm bounds
   $\|\mathbf{z}\|_\infty < \gamma_1 - \beta$) leaks the private key.
3. **Large stack/key states and FO re-encryption:** ML-KEM decapsulation calls *both* `K-PKE.Decrypt`
   and `K-PKE.Encrypt` (Fujisaki–Okamoto re-encryption) on secret-derived values. Any leak inside
   either routine runs inside `Decaps` [1, 2].

## 2. Case study: KyberSlash1 and KyberSlash2

**KyberSlash** (disclosed December 2023; *TCHES 2025(2):209–234*, CHES 2025 Best Paper) found
secret-dependent divisions by `KYBER_Q = 3329` across many Kyber libraries — including the official
reference implementation [1, 2]:

- **KyberSlash1** (inside `K-PKE.Decrypt`, `poly_tomsg`):
  ```c
  t = (((t << 1) + KYBER_Q/2) / KYBER_Q) & 1;
  ```
  Here `t` is secret, yet the division numerator varies between `1664` and `8320` for
  attacker-chosen ciphertexts [2].
- **KyberSlash2** (inside `K-PKE.Encrypt`, `poly_compress` / `polyvec_compress`):
  ```c
  t[j] = ((((uint16_t)u << 4) + KYBER_Q/2) / KYBER_Q) & 15;
  t[j] = ((((uint32_t)u << 5) + KYBER_Q/2) / KYBER_Q) & 31;
  t[k] = ((((uint32_t)t[k] << 11) + KYBER_Q/2) / KYBER_Q) & 0x7ff;
  t[k] = ((((uint32_t)t[k] << 10) + KYBER_Q/2) / KYBER_Q) & 0x3ff;
  ```
  Because ML-KEM decapsulation re-encrypts the recovered message `m'`, KyberSlash2 executes on
  secret-derived polynomials during `Decaps` as well [2].

**Measured impact from the KyberSlash paper [1, 2]:**

- On **Raspberry Pi 2 (`Arm Cortex-A7`)** and **`Arm Cortex-M4`**, the authors reliably recovered
  full Kyber secret keys in **minutes for KyberSlash2** and **a few hours for KyberSlash1**.
- Under `gcc -Os` on x86_64, the compiler emits a hardware `DIV`; under `gcc -O3`, it replaces the
  constant divisor with multiplication. On RISC-V, **both** `-Os` and `-O3` emitted `DIV`. On ARM
  without hardware division, `gcc -Os` lowered it to a branching `__divsi3` helper [2].
- Even a 1-cycle timing jump matters in aggregate: AMD Zen 2 slows division by 1 cycle when the
  numerator reaches `8192`, while SiFive U74 drops by 62 cycles at `2048` [2].

The fix replaces `/ 3329` with constant-time Barrett-style multiply-and-shift arithmetic (and
FIPS 203 recommends validating *compiled binaries*, not just reading C source) [2, 3].

> [!NOTE]
> **My reading:** KyberSlash is a textbook lesson against assuming "the reference code is
> constant-time because it has no `if (secret)`." Always inspect the compiled assembly for every
> target ISA and optimization flag (`-O3`, `-Os`, RISC-V, Cortex-M) — a compiler upgrade can
> reintroduce a timing leak in untouched source code.

## 3. ML-DSA and FN-DSA: distinct leakage surfaces

### ML-DSA (FIPS 204)

- **Implicit rejection-sampling safety:** ML-DSA's signing loop discards candidate signatures when
  $\|\mathbf{z}\|_\infty \ge \gamma_1 - \beta$ or low-bits/hint checks fail. In software, the
  *rejected* $(\mathbf{z}, \mathbf{c})$ values themselves must never be exposed, and checks on
  polynomial coefficients must avoid secret-dependent early exits inside a candidate iteration.
  Wait-time (total abort count) across independent messages is public in theory only when masked
  properly — though FIPS 204 explicitly warns against leaking intermediate values (§3.6.3) [4].
- **Hedged vs deterministic signing (§3.4):** FIPS 204 defaults to **hedged signing** (mixing
  32 bytes of fresh randomness `rnd` with secret key `K` and message digest), guarding against both
  nonce-reuse disasters and some differential fault attacks. Deterministic mode (`rnd = 0^32`) is
  optional and should be avoided on exposed hardware [4].
- **Integer-only arithmetic (§3.6.4):** unlike Falcon, FIPS 204 forbids floating-point arithmetic
  altogether, removing an entire class of rounding and hardware-latency leaks [4].

### FN-DSA (Falcon, FIPS 206 still in development)

Falcon achieves far smaller signatures by sampling from a discrete Gaussian over an NTRU lattice
using an FFT tree. As highlighted in *Do Not Disturb a Sleeping Falcon* (**EUROCRYPT 2025**, ePrint
`2024/1709`) [5], tiny floating-point discrepancies can make the sampler leak the private key when
run repeatedly on the same input — primarily affecting derandomized variants. That is one reason
FIPS 206 remains unpublished as of 29 December 2026, with NIST requiring randomized signing and
exploring fixed-point alternatives (see [Note 01](01-standardization-status.md)).

## 4. Defenses and automated verification toolchain

No single check catches every leak: static analyzers miss microarchitectural timing jumps, and
black-box timing tests can miss rare branches. Modern PQC audits layer **four complementary
methods** [1, 6, 7, 8]:

```mermaid
flowchart LR
    S["1. Source & spec — constant-time idioms, hedged signing, FIPS 203/204 checks"]
    B["2. Binary taint & symbolic — Valgrind patch, TIMECOP, Binsec/Rel2"]
    T["3. Statistical timing — dudect, RTLF, SILENT on real CPU"]
    F["4. Formal verification — machine-checked proofs (e.g., hax / Jasmin / Cryspen)"]

    S --> B --> T --> F
```

| Tool / method | Layer | What it catches | Key limitation | Primary source |
|---|---|---|---|---|
| **Tainted Valgrind / `TIMECOP`** | Dynamic binary | Secret-dependent branches, memory indices, and (with the KyberSlash patch) variable-time `DIV` | Only checks executed paths; models ISA, not CPU power/frequency | KyberSlash [1], Adjonyo et al. [6] |
| **`Binsec/Rel2`** | Symbolic binary | Proves absence of control-flow/memory-access leaks across *all* inputs on a bounded binary slice | Expensive on huge loops; path explosion | Adjonyo et al. [6] |
| **`dudect`** | Black-box timing | Real-CPU Welch's $t$-test comparing fixed vs random inputs | Sensitive to distributional assumptions; no bound on negligible leak $\Delta$ | Reparaz et al. [7] |
| **`SILENT`** (2025) | Black-box timing | Non-parametric timing leak test handling unknown dependencies, sample-size estimation, and threshold $\Delta$ | Requires choosing $\Delta$ and real target hardware | Dunsche et al. [8] |
| **`RTLF`** | Black-box timing | Automated leakage detection integrated alongside `dudect` | Empirical (false negatives possible with too few traces) | Adjonyo et al. [6] |

In September 2025, Adjonyo et al. combined `TIMECOP`, `Binsec/Rel2`, `dudect`, and `RTLF` into an
automated toolchain and audited Round 1 and Round 2 NIST additional-signature candidates — reporting
**26 timing-leakage issues** (5 already fixed at publication time) [6].

> [!NOTE]
> **What about ML-KEM's implicit rejection?** FIPS 203 specifies that on an invalid ciphertext,
> `ML-KEM.Decaps` must *not* return an error; instead it returns a pseudorandom key derived from a
> secret `z` and the ciphertext (`J(z || c)`) [3]. The comparison between re-encrypted `c'` and
> received `c` **and** the selection between the real shared key and `J(z || c)` must both be
> strictly constant-time — otherwise the FO transform collapses into a chosen-ciphertext oracle.

## 5. Practical checklist when adopting PQC

1. **Prefer audited, widely deployed implementations** (`OpenSSL 3.5+`, `aws-lc` / `aws-lc-rs`,
   `BoringSSL`, formally verified libraries) rather than wrapping unpatched reference C code.
2. **Test the compiled artifact**, not just source — re-run `TIMECOP` / Valgrind-div or `dudect` /
   `SILENT` whenever compiler versions, `-O` flags, or target CPUs change.
3. **Use hedged signing** for ML-DSA in production unless deterministic reproducibility is strictly
   required and physically protected.
4. **Watch the clock:** in [pq-tls-lab](https://github.com/Danix29/pq-tls-lab), TLS 1.3 handshake
   throughput includes full server signing and client verification, yet coarse loopback timing is
   *not* a side-channel audit — see [mlkem-ct-lab](https://github.com/Danix29/mlkem-ct-lab) and
   [Note 07](07-constant-time-mlkem-in-practice.md) for layered `objdump` + Valgrind/`TIMECOP` +
   `dudect`/quantile auditing of a zero-dependency FIPS 203 implementation.

## Sources

1. D. J. Bernstein, K. Bhargavan, S. Bhasin, et al., "KyberSlash: Exploiting secret-dependent
   division timings in Kyber implementations," *IACR TCHES* 2025(2):209–234 (CHES 2025 Best Paper).
   https://doi.org/10.46586/tches.v2025.i2.209-234 · Papers & patches: https://kyberslash.cr.yp.to/papers.html
2. KyberSlash project pages (*Introduction*, *Papers*, *FAQ*).
   https://kyberslash.cr.yp.to/ · https://kyberslash.cr.yp.to/faq.html
3. NIST, *FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard*, August 2024
   (implicit rejection & Section 3.3 implementation requirements).
   https://csrc.nist.gov/pubs/fips/203/final
4. NIST, *FIPS 204: Module-Lattice-Based Digital Signature Standard*, August 2024
   (Sections 3.4 & 3.6.3–3.6.4).
   https://csrc.nist.gov/pubs/fips/204/final
5. *Do Not Disturb a Sleeping Falcon*, *EUROCRYPT 2025* / IACR ePrint `2024/1709`.
   https://eprint.iacr.org/2024/1709
6. O. Adjonyo, S. Bardin, E. Bellini, et al., "Systematic Timing Leakage Analysis of NIST PQDSS
   Candidates: Tooling and Lessons Learned," September 2025.
   https://arxiv.org/abs/2509.04010
7. O. Reparaz, J. Balasch, I. Verbauwhede, "Dude, is my code constant time?" (*dudect*),
   *DATE 2017* / IACR ePrint `2016/1123`.
   https://eprint.iacr.org/2016/1123
8. M. Dunsche, P. Bastian, M. Maehren, et al., "SILENT: A New Lens on Statistics in Software
   Timing Side Channels," April 2025.
   https://arxiv.org/abs/2504.19821

---

← [03. From LWE to Module-LWE](03-lwe-and-module-lwe.md) · [Index](../README.md) · Next: [05. HQC and assumption diversity](05-hqc-and-assumption-diversity.md) →
