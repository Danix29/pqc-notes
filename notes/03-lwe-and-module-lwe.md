# 03. From LWE to Module-LWE: deriving the sizes

Last verified: 29 December 2026 · Primary sources: Regev (STOC 2005 / J. ACM 2009), LPR, Langlois–Stehlé, NIST FIPS 203 & 204 · Related lab: [pq-tls-lab](https://github.com/Danix29/pq-tls-lab)

Numbers in brackets point to the primary sources at the end of this note. Every byte count in
Sections 4–5 is reproduced from parameter formulas by [`scripts/verify_sizes.py`](../scripts/verify_sizes.py)
and cross-checked against `pq-tls-lab` wire captures.

## 1. Plain LWE: noisy linear algebra

Oded Regev introduced **Learning With Errors (LWE)** in 2005 [1]. Fix a dimension $n$, a prime
modulus $q$, and a narrow error distribution $\chi$ over $\mathbb{Z}_q$ (typically centered around
0). Sample a secret vector $\mathbf{s} \in \mathbb{Z}_q^n$, a uniform public matrix
$\mathbf{A} \in \mathbb{Z}_q^{m \times n}$, and a small error vector $\mathbf{e} \leftarrow \chi^m$:

$$\mathbf{b} = \mathbf{A}\mathbf{s} + \mathbf{e} \pmod{q}$$

- **Search-LWE:** given $(\mathbf{A}, \mathbf{b})$, recover $\mathbf{s}$.
- **Decisional-LWE:** distinguish $(\mathbf{A}, \mathbf{A}\mathbf{s} + \mathbf{e})$ from
  $(\mathbf{A}, \mathbf{u})$ with uniform $\mathbf{u} \leftarrow \mathbb{Z}_q^m$.

Without $\mathbf{e}$, Gaussian elimination recovers $\mathbf{s}$ in polynomial time. Adding small
noise destroys exact elimination, turning recovery into finding a lattice vector unusually close to
$\mathbf{b}$. Regev proved a **worst-case-to-average-case quantum reduction** from approximate
shortest-vector problems (`GapSVP` / `SIVP`) on general lattices to LWE [1].

> [!NOTE]
> **Why plain LWE is awkward in TLS:** the matrix $\mathbf{A}$ has $m \cdot n$ entries in
> $\mathbb{Z}_q$. Even stored as a seed when generated fresh, the public key vector scales as
> $O(n)$ polynomials/columns and naive matrix-vector products cost $O(n^2)$ operations per
> encapsulation. That drives schemes like FrodoKEM (which intentionally stay on unstructured LWE
> for maximum conservatism) to ~9.6–21.5 KB public keys and ciphertexts.

## 2. LWE → Ring-LWE → Module-LWE

To shrink keys and speed up multiplication without losing the noisy-linear-algebra template, NIST's
lattice standards replace unstructured integers $\mathbb{Z}_q$ with the **negacyclic polynomial
ring** $R_q = \mathbb{Z}_q[X] / (X^n + 1)$, where $n = 256$ in both FIPS 203 and FIPS 204 [5, 6]:

```mermaid
flowchart LR
    L["Plain LWE — Matrix A in Z_q^(m x n), no algebra, largest keys"]
    R["Ring-LWE — Single polynomial a in R_q, fast NTT, single-ring structure"]
    M["Module-LWE — Small k x l matrix A in R_q^(k x l), tunable rank k"]

    L -->|"Add cyclotomic structure"| R
    R -->|"Lift scalar to k x l module"| M
```

| Variant | Ambient object | Scaling knob for higher security | Key/ciphertext cost | Primary reference |
|---|---|---|---|---|
| **Plain LWE** | $\mathbf{A} \in \mathbb{Z}_q^{m \times n}$ | Increase $n$ (and $m$) | Large (~10–22 KB in FrodoKEM) | Regev (2005/2009) [1] |
| **Ring-LWE** | $a \in R_q = \mathbb{Z}_q[X]/(X^n+1)$ | Increase degree $n$ (powers of 2: 256 → 512 → 1024) | Compact; coarse security steps | Lyubashevsky–Peikert–Regev (2010) [2] |
| **Module-LWE** | $\mathbf{A} \in R_q^{k \times \ell}$ | Fix $n = 256$; vary small module rank $(k, \ell)$ | Compact; **same ring & NTT code** for all levels | Langlois–Stehlé (2015) [3] |

Fixing $n = 256$ and scaling $k \in \{2, 3, 4\}$ (ML-KEM) or $(k, \ell) \in \{(4,4),(6,5),(8,7)\}$
(ML-DSA) gives implementers one polynomial engine across all three NIST security categories.

**Does the extra algebraic structure break security?** So far no practical attack exploits the
cyclotomic ring in Module-LWE, though researchers actively test it. In **April 2024**, Yilei Chen
posted a preprint claiming a polynomial-time quantum algorithm for certain LWE parameters
(`ePrint 2024/555`), then withdrew it after a flaw was found in Step 9 [4]. That episode is a good
reminder that lattice cryptanalysis moves continuously — even when headline breakthroughs turn out
to be false alarms.

## 3. Why $q = 3329$ and $q = 8380417$: the NTT

Multiplying two degree-255 polynomials schoolbook-style takes $256^2 = 65{,}536$ multiplications.
The **Number Theoretic Transform (NTT)** drops this to $O(n \log n)$ by evaluating polynomials at
roots of unity modulo $q$, multiplying pointwise, and transforming back.

- **ML-KEM (FIPS 203) [5]:** $q = 3329 = 13 \cdot 2^8 + 1$. Notice $q - 1 = 3328$ is divisible
  by $256 = 2^8$, **not** by $512$. So $\mathbb{Z}_q$ holds a primitive 256th root of unity
  ($\zeta = 17$), splitting $X^{256} + 1$ into **128 quadratic factors** $(X^2 - \zeta^{2i+1})$.
  Multiplication in the NTT domain becomes 128 independent degree-1 products (an *incomplete NTT*).
  Choosing $q = 3329$ (12 bits) instead of a larger prime with $512 \mid (q-1)$ shrinks every
  uncompressed coefficient from 13–14 bits down to **12 bits**.
- **ML-DSA (FIPS 204) [6]:** $q = 8380417 = 2^{23} - 2^{13} + 1$. Here $q - 1$ is divisible by
  $2^{13} = 8192$ (hence by $512$), so $\mathbb{Z}_q$ holds a primitive 512th root of unity
  ($\zeta = 1753$), splitting $X^{256} + 1$ into **256 linear factors**. Pointwise multiplication is
  simply 256 scalar multiplies modulo $q$.

## 4. Exact byte derivation: ML-KEM (FIPS 203)

FIPS 203 fixes $n = 256$ and $q = 3329$, then encodes each polynomial directly with fixed bit
widths (`ByteEncode_d` packs 256 coefficients of $d$ bits into $32d$ bytes) [5]:

| Parameter set | $k$ | $\eta_1$ | $\eta_2$ | $d_u$ | $d_v$ | Encapsulation key (`ek`) | Decapsulation key (`dk`) | Ciphertext (`ct`) | DFR |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| **ML-KEM-512** | 2 | 3 | 2 | 10 | 4 | 800 B | 1,632 B | 768 B | $2^{-138.8}$ |
| **ML-KEM-768** | 3 | 2 | 2 | 10 | 4 | **1,184 B** | 2,400 B | **1,088 B** | $2^{-164.8}$ |
| **ML-KEM-1024** | 4 | 2 | 2 | 11 | 5 | **1,568 B** | 3,168 B | **1,568 B** | $2^{-174.8}$ |

Where every byte comes from:

$$\text{ek} = \underbrace{k \cdot 384}_{\hat{\mathbf{t}}\text{ (12 bits/coeff)}} + \underbrace{32}_{\text{seed }\rho}, \qquad
\text{ct} = \underbrace{32 \cdot k \cdot d_u}_{\text{compressed }\mathbf{u}} + \underbrace{32 \cdot d_v}_{\text{compressed }v}, \qquad
\text{dk} = \underbrace{384k}_{\text{dk}_{\text{PKE}}} + \text{ek} + \underbrace{32}_{H(\text{ek})} + \underbrace{32}_{z}$$

For **ML-KEM-768** ($k = 3, d_u = 10, d_v = 4$):
- `ek` $= 3 \cdot 384 + 32 = 1{,}152 + 32 =$ **1,184 B**.
- `ct` $= 32 \cdot (3 \cdot 10 + 4) = 32 \cdot 34 =$ **1,088 B**.
- `dk` $= 1{,}152 + 1{,}184 + 32 + 32 =$ **2,400 B**.

The rounding step that compresses $\mathbf{u}$ from 12 bits to $d_u$ bits and $v$ to $d_v$ bits
introduces a tiny bounded extra noise term, which is why ML-KEM has a nonzero (but cryptographically
negligible) **decapsulation failure rate** ($2^{-164.8}$ for ML-KEM-768) [5].

## 5. Exact byte derivation: ML-DSA (FIPS 204)

FIPS 204 fixes $n = 256$, $q = 8380417$ (23 bits), and $d = 13$ low-order bits dropped from the
public key vector $\mathbf{t}$ (so $\mathbf{t}_1$ uses $23 - 13 = 10$ bits/coeff = $320$ B per
polynomial) [6]:

| Parameter set | $(k, \ell)$ | $\lambda$ | $\eta$ | $\tau$ | $\beta = \tau\eta$ | $\gamma_1$ | $\gamma_2$ | $\omega$ | `pk` | `sk` | `sig` |
|---|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| **ML-DSA-44** | $(4, 4)$ | 128 | 2 | 39 | 78 | $2^{17}$ | $(q-1)/88$ | 80 | 1,312 B | 2,560 B | **2,420 B** |
| **ML-DSA-65** | $(6, 5)$ | 192 | 4 | 49 | 196 | $2^{19}$ | $(q-1)/32$ | 55 | 1,952 B | 4,032 B | **3,309 B** |
| **ML-DSA-87** | $(8, 7)$ | 256 | 2 | 60 | 120 | $2^{19}$ | $(q-1)/32$ | 75 | 2,592 B | 4,896 B | **4,627 B** |

The packed formulas (verified in [`scripts/verify_sizes.py`](../scripts/verify_sizes.py)):

- **Public key:** $\text{pk} = 32\,(\rho) + 320k\,(\mathbf{t}_1)$. For ML-DSA-65 ($k = 6$):
  $32 + 1{,}920 =$ **1,952 B**.
- **Private key:** $\text{sk} = 32\,(\rho) + 32\,(K) + 64\,(\text{tr}) + 32\left[(k+\ell)\,\text{bitlen}(2\eta) + k d\right]$.
  For ML-DSA-65 ($\eta = 4 \Rightarrow 4$ bits/coeff): $128 + 32(11 \cdot 4 + 6 \cdot 13) = 128 + 3{,}904 =$ **4,032 B**.
- **Signature** $(\tilde{c}, \mathbf{z}, \mathbf{h})$:
  $$\text{sig} = \underbrace{\lambda/4}_{\tilde{c}} + \underbrace{32\,\ell\,\text{bitlen}(2\gamma_1 - 1)}_{\mathbf{z}} + \underbrace{(\omega + k)}_{\mathbf{h}}$$
  For ML-DSA-65 ($\lambda = 192, \ell = 5, \gamma_1 = 2^{19} \Rightarrow 20$ bits/coeff, $\omega = 55, k = 6$):
  $48 + 3{,}200 + 61 =$ **3,309 B**.

Notice *why* ML-DSA signatures are ~10× larger than ECDSA's ~71 B: nearly the entire signature
(**3,200 B of 3,309 B** in ML-DSA-65) is the masking response vector $\mathbf{z}$, whose coefficients
must be wide enough ($\pm \gamma_1$) so rejection sampling can hide the secret $\mathbf{s}_1$.

## 6. Linking the math straight to `pq-tls-lab` wire captures

Every formula above lands byte-exact inside [pq-tls-lab](https://github.com/Danix29/pq-tls-lab)
(`results/linux-openssl-3.5.10.json`, OpenSSL 3.5.10, TLS 1.3):

| TLS 1.3 delta / message | Formula prediction | Measured (`pq-tls-lab`) | Explanation |
|---|--:|--:|---|
| `ClientHello`: `X25519MLKEM768` − `X25519` | `+1,184 − 8 = +1,176 B` | **`+1,176 B`** | Adds 1,184 B `ML-KEM-768` `ek`; omits 8 B `ec_point_formats` when no pure ECDHE group is offered [7] |
| `ServerHello`: `X25519MLKEM768` − `X25519` | `+1,088 B` | **`+1,088 B`** | Adds 1,088 B `ML-KEM-768` `ct` (the 32 B X25519 share cancels) |
| `ClientHello`: `MLKEM1024` − `X25519` | `+1,568 − 32 − 8 = +1,528 B` | **`+1,528 B`** | Replaces 32 B X25519 share with 1,568 B `ek`, minus 8 B `ec_point_formats` |
| `ServerHello`: `MLKEM1024` − `X25519` | `+1,568 − 32 = +1,536 B` | **`+1,536 B`** | Replaces 32 B X25519 share with 1,568 B `ct` |
| `CertificateVerify` (`mldsa44` / `65` / `87`) | `sig + 8 B` (`2,428` / `3,317` / `4,635`) | **`2,428` / `3,317` / `4,635 B`** | 4 B handshake header + 2 B sig scheme + 2 B length prefix + exact FIPS 204 signature |

> [!NOTE]
> **My reading:** once you compute `ek`, `ct`, and `sig` from $n, k, \ell, d_u, d_v, \gamma_1$, TLS
> PQC overhead stops looking mysterious. The `1,184 B` / `1,088 B` hybrid KEM cost is essentially
> fixed by `ByteEncode_12` and `(10, 4)` compression; the `9.1–21.4 KB` authentication bloat is
> dominated by $\mathbf{z}$ (in `CertificateVerify` and CA signatures) plus $\mathbf{t}_1$ (in leaf
> and intermediate public keys).

## Sources

1. O. Regev, "On Lattices, Learning with Errors, Random Linear Codes, and Cryptography,"
   *STOC 2005* / *J. ACM* 56(6), 2009.
   https://doi.org/10.1145/1060590.1060603
2. V. Lyubashevsky, C. Peikert, O. Regev, "On Ideal Lattices and Learning with Errors over Rings,"
   *EUROCRYPT 2010* (ePrint 2012/230).
   https://eprint.iacr.org/2012/230
3. A. Langlois, D. Stehlé, "Worst-case to average-case reductions for module lattices,"
   *Designs, Codes and Cryptography* 75:565–599, 2015.
   https://doi.org/10.1007/s10623-014-9938-4
4. Y. Chen, "Quantum Algorithms for Lattice Problems," *IACR ePrint 2024/555* (withdrawn April 2024).
   https://eprint.iacr.org/2024/555
5. NIST, *FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard*, August 2024
   (Tables 1–3, Sections 4 & 8).
   https://csrc.nist.gov/pubs/fips/203/final
6. NIST, *FIPS 204: Module-Lattice-Based Digital Signature Standard*, August 2024
   (Tables 1–2, Sections 4 & 7).
   https://csrc.nist.gov/pubs/fips/204/final
7. IETF, *RFC 10024: Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3*,
   August 2026.
   https://datatracker.ietf.org/doc/rfc10024/

---

← [02. Harvest now, decrypt later, and crypto-agility](02-hndl-and-crypto-agility.md) · [Index](../README.md) · Next: [04. Side channels in ML-KEM and ML-DSA](04-side-channels-mlkem-mldsa.md) →
