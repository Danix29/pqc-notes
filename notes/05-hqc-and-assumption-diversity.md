# 05. HQC and assumption diversity

Last verified: 29 December 2026 · Primary sources: NIST IR 8545, NIST FIPS 203, BSI (Sep 2026), IACR ePrint, arXiv · Related lab: [pq-tls-lab](https://github.com/Danix29/pq-tls-lab)

Numbers in brackets point to the primary sources at the end of this note. All code-based sizes and
cycle counts come straight from **NIST IR 8545** Tables 3–8 [1].

## 1. The risk of a lattice monoculture

Look at NIST's first wave of PQC standards:

- **ML-KEM** (`FIPS 203`) — Module-LWE / Module-SIS [2]
- **ML-DSA** (`FIPS 204`) — Module-LWE / Module-SIS
- **FN-DSA** (`FIPS 206`, still in development) — NTRU lattices (also structured lattices)
- **SLH-DSA** (`FIPS 205`) — stateless hash functions (conservative, but large signatures and slow signing)

For **key establishment**, ML-KEM alone leaves the entire confidentiality layer resting on a single
mathematical family. As NIST put it in IR 8545, it wanted a backup KEM *"based on computational
assumptions that differ significantly from that of ML-KEM"* [1].

That is not theoretical paranoia. Between 2022 and 2026, multiple prominent PQC designs fell or
took serious cryptanalytic hits — **all classically**, with zero quantum computers involved:

| Scheme | Family | Year | What happened | Primary source |
|---|---|---|---|---|
| **Rainbow** | Multivariate quadratic | Feb 2022 | Round 3 signature finalist; Level 1 key recovered in ~53 hours on a laptop | Beullens, ePrint `2022/214` [3] |
| **SIKE / SIDH** | Supersingular isogenies | Jul 2022 | Round 4 KEM candidate; polynomial-time key recovery exploiting auxiliary torsion points (~1 h initial, ~10 min on one core) | Castryck–Decru, ePrint `2022/975` [4] |
| **HAWK** | Module-NTRU / lattice (sig) | Jul 2026 | Round 3 additional-signature candidate withdrawn by its team after a reported vulnerability | NIST Round 3 page [5] |
| **Classic McEliece** | Binary Goppa codes | 2024–Sep 2026 | Subexponential / quasi-polynomial distinguishers and conditional key-recovery estimates narrowed security margins; BSI advised against **new deployments** (29 Sep 2026) while noting no practical attack yet | BSI [6], arXiv:`2610.31196` [7] |

> [!WARNING]
> **Careful with Classic McEliece headlines:** as both the German BSI notice (29 September 2026)
> [6] and the October 2026 assessment (`arXiv:2610.31196`) [7] emphasize, the 2026 structural
> attacks on binary Goppa codes are **asymptotic / conditional estimates**, not demonstrated
> practical breaks on recommended parameter sets. Even so, the shift from "> $2^{3000}$" to
> conditional per-run estimates around $2^{89}$–$2^{128}$ (depending on parameter set and cost
> model) was enough for BSI to advise against new deployments in TR-02102-1 — a textbook
> demonstration of why **assumption diversity** and **hybridization** matter.

## 2. How HQC works (and why NIST chose it)

**HQC** (*Hamming Quasi-Cyclic*) is a code-based KEM selected by NIST on 11 March 2025 as the lone
Round 4 winner [1]. Structurally, its public-key encryption resembles LWE in a binary polynomial
ring $\mathcal{R} = \mathbb{F}_2[X] / (X^n - 1)$ where $n$ is prime and $X^n - 1$ has only two
irreducible factors mod 2:

```mermaid
flowchart LR
    K["KeyGen — random h, sparse (x, y); s = x + h*y; public G for RMRS code"]
    E["Encaps — sparse (r1, r2, e); u = r1 + h*r2; v = m*G + s*r2 + e"]
    D["Decaps — compute v - u*y = m*G + (x*r2 - r1*y + e); decode RMRS to recover m"]

    K --> E --> D
```

Two design decisions distinguish HQC from other code-based KEMs [1]:

1. **No hidden trapdoor in the error-correcting code:** the generator matrix $\mathbf{G}$ of the
   public concatenated **Reed–Muller + Reed–Solomon (RMRS)** code is known to everyone and carries
   zero secrets. Security reduces cleanly to the decisional **Quasi-Cyclic Syndrome Decoding
   (QCSD)** assumption with parity — unlike Classic McEliece (which hides a binary Goppa code
   behind a disguised matrix) or BIKE (which additionally needs Quasi-Cyclic Codeword Finding,
   QCCF).
2. **Closed-form, non-iterative decoding failure rate (DFR):** HQC's RMRS decoder has a well-defined
   minimum distance $d$ and error-correction radius $\delta = \lfloor (d-1)/2 \rfloor$, giving a
   closed-form heuristic upper bound on $\Pr[|e'| > \delta]$ that satisfies
   $\text{DFR} \le 2^{-\lambda}$ for $\lambda$-bit security. The **Fujisaki–Okamoto (FO)**
   transform with implicit rejection converts this CPA-secure PKE into an IND-CCA2 KEM [1].

> [!NOTE]
> **Why HQC beat BIKE in Round 4:** BIKE produces smaller public keys (~30 % smaller) and
> ciphertexts (~3× smaller) than HQC, and encrypts ~2× faster. Yet NIST selected HQC because
> BIKE's **iterative bit-flipping decoder** exhibits *error-floor* and *weak-key* behaviors (such
> as "gathering" weak keys that caused an average DFR of at least $2^{-117}$ at Level 1 before
> mitigation). NIST judged HQC's non-iterative RMRS DFR analysis substantially more mature and
> stable — and HQC's keygen and decapsulation are also **6–10×** and **5–7×** faster on x86_64 [1].

## 3. Round 4 KEM showdown: sizes and CPU cost

All byte counts and representative x86_64 cycle counts below are from **FIPS 203** [2] and
**NIST IR 8545** Tables 3–8 [1]:

| Scheme | NIST Cat. | Family / hardness | Encaps key (`ek`) | Ciphertext (`ct`) | Decaps key (`dk`) | KeyGen / Encaps / Decaps (kcycles) |
|---|--:|---|--:|--:|--:|---:|
| **ML-KEM-512** | I | Module-LWE | 800 B | 768 B | 1,632 B | — *(ref: FIPS 203)* |
| **ML-KEM-768** | III | Module-LWE | 1,184 B | 1,088 B | 2,400 B | — *(baseline in `pq-tls-lab`)* |
| **ML-KEM-1024** | V | Module-LWE | 1,568 B | 1,568 B | 3,168 B | — *(measured in `pq-tls-lab`)* |
| **BIKE Level 1** | I | QC-MDPC (QCSD + QCCF) | 1,541 B | 1,573 B | 281 B | 637 / 111 / 1,428 |
| **BIKE Level 3** | III | QC-MDPC (QCSD + QCCF) | 3,083 B | 3,115 B | 419 B | 1,892 / 251 / 4,313 |
| **BIKE Level 5** | V | QC-MDPC (QCSD + QCCF) | 5,122 B | 5,154 B | 580 B | 4,535 / 505 / 10,382 |
| **hqc-128** | I | RMRS + QCSD | **2,249 B** | **4,497 B** | 40 B ¹ | **105 / 197 / 360** |
| **hqc-192** | III | RMRS + QCSD | **4,522 B** | **9,042 B** | 40 B ¹ | **244 / 460 / 746** |
| **hqc-256** | V | RMRS + QCSD | **7,245 B** | **14,485 B** | 40 B ¹ | **447 / 844 / 1,410** |
| **mceliece348864** | I | Binary Goppa | 261,120 B | 96 B | 6,492 B | 137,345 / 49 / 120 |
| **mceliece460896** | III | Binary Goppa | 524,160 B | 156 B | 13,608 B | 430,364 / 91 / 232 |
| **mceliece6688128** | V | Binary Goppa | 1,044,992 B | 208 B | 13,932 B | 674,012 / 196 / 273 |
| **mceliece6960119** | V | Binary Goppa | 1,047,319 B | 194 B | 13,948 B | 602,164 / 167 / 252 |
| **mceliece8192128** | V | Binary Goppa | 1,357,824 B | 208 B | 14,120 B | 686,110 / 203 / 269 |

¹ *40 B is the compact seed form listed in NIST IR 8545 Table 7 [1]; Classic McEliece `-f`
variants trade slightly more complex key generation for faster KeyGen (e.g., 114,189k cycles for
`mceliece348864f`), with identical key/ciphertext sizes [1, 8].*

> [!WARNING]
> **Post-selection HQC revisions (pre-FIPS):** as of 29 December 2026, NIST has not yet published
> a draft FIPS for HQC. Post-selection, the HQC team released specification **v5.0** (22 August
> 2025, incorporating IND-CCA2/FO-layer fixes) and **v5.1** (9 November 2026, adjusting parameters
> and 32-byte seed decapsulation keys) [9], also summarized in the individual Internet-Draft
> `draft-na-cfrg-hqc-pqc-00` (an individual submission not yet adopted by the CFRG working group)
> [10]. The table above retains NIST IR 8545's Round 4 figures for direct comparison against BIKE
> and Classic McEliece; final NIST FIPS parameters and encodings may still change.

### Amortization: when does Classic McEliece's huge key ever pay off?

If a single static public key is distributed once and receives $N$ encapsulations, total wire bytes
are $\text{ek} + N \cdot \text{ct}$ (checked in [`scripts/verify_sizes.py`](../scripts/verify_sizes.py)):

- **`mceliece348864` vs `ML-KEM-512` (Cat. I):**
  $261{,}120 + 96N = 800 + 768N \implies N = 260{,}320 / 672 \approx 387.4$. McEliece only sends
  fewer total bytes starting at **$N = 388$** encapsulations per static key.
- **`mceliece348864` vs `hqc-128` (Cat. I):**
  $261{,}120 + 96N = 2{,}249 + 4{,}497N \implies N = 258{,}871 / 4{,}401 \approx 58.8$. Crossover at
  **$N = 59$** encapsulations.

With **ephemeral** keys per TLS handshake ($N = 1$), Classic McEliece is a non-starter on the wire
(261 KB–1.36 MB per `ClientHello`). Even before the 2026 structural cryptanalysis, that ruled it
out for general TLS 1.3 and QUIC [1].

## 4. What HQC would look like on a TLS 1.3 wire

Comparing HQC's raw Round 4 sizes against the `pq-tls-lab` Linux measurements (`1,448 B` effective
MSS on an MTU-1500 bridge, `1,220 B` IPv6 min-MTU MSS):

- **`ML-KEM-768` hybrid (`X25519MLKEM768`, measured):** `ClientHello = 1,388 B` (**1 segment**
  IPv4), `ServerHello` overhead = **`+1,088 B`**.
- **`hqc-128` (Cat. I, raw KEM only):** `ek = 2,249 B` (**2 TCP segments** on IPv4 before TLS
  headers/extensions), `ct = 4,497 B` (**4 segments** just for the KEM ciphertext).
- **`hqc-192` (Cat. III, raw KEM only):** `ek = 4,522 B` (**4 segments**), `ct = 9,042 B`
  (**7 segments**). Combined with an `ML-DSA-65` leaf (`Certificate` 5,523 B + `CertificateVerify`
  3,317 B = 8,840 B), the server flight would already cross **`IW10` (14,600 B)** even with a
  single self-signed certificate.
- **`hqc-256` (Cat. V, raw KEM only):** `ek = 7,245 B` (**5–6 segments**), `ct = 14,485 B` (the
  ciphertext alone is essentially all of `IW10`).

As NIST IR 8545 notes from protocol benchmarks [1], HQC outperforms BIKE in ideal networks due to
faster CPU math, while **BIKE outperforms HQC when packet loss is nonzero** because HQC's
ciphertexts are roughly 3× larger.

> [!NOTE]
> **My reading:** HQC is insurance, not a drop-in replacement for `X25519MLKEM768` on the public
> web. Its standard does not have a published FIPS draft yet (as of 29 December 2026), and when it
> arrives, pairing HQC with `ML-DSA` certificate chains will push TLS 1.3 handshakes well past
> `IW10` unless Merkle Tree Certificates or smaller signatures arrive first. The right engineering
> move today is keeping TLS/PKI stacks agile enough to plug HQC in if structured lattices ever
> suffer a surprise break comparable to SIKE (2022) or Classic McEliece (2026).

## Sources

1. NIST, *IR 8545: Status Report on the Fourth Round of the NIST Post-Quantum Cryptography
   Standardization Process*, March 2025 (Tables 3–8, Sections 2.3 & 3.1–3.4).
   https://csrc.nist.gov/pubs/ir/8545/final · https://doi.org/10.6028/NIST.IR.8545
2. NIST, *FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard*, August 2024.
   https://csrc.nist.gov/pubs/fips/203/final
3. W. Beullens, "Breaking Rainbow Takes a Weekend on a Laptop," *CRYPTO 2022* / IACR ePrint
   `2022/214`. https://eprint.iacr.org/2022/214
4. W. Castryck, T. Decru, "An efficient key recovery attack on SIDH (preliminary version),"
   *EUROCRYPT 2023* / IACR ePrint `2022/975`. https://eprint.iacr.org/2022/975
5. NIST, *Round 3 Additional Signatures* (HAWK withdrawal notice, 29 July 2026).
   https://csrc.nist.gov/projects/pqc-dig-sig/round-3-additional-signatures
6. BSI, *Notes on recent developments concerning Classic McEliece*, 29 September 2026.
   https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Crypto/Notes_Classic_McEliece.pdf?__blob=publicationFile&v=2
7. *Structural cryptanalysis of classic McEliece: Assessment of claims, costs and evidence*,
   October 2026. https://arxiv.org/abs/2610.31196
8. Classic McEliece team, *Implementation & Sizes*. https://classic.mceliece.org/impl.html
9. HQC team, *Hamming Quasi-Cyclic (HQC) Specification v5.1*, 9 November 2026 (incorporating
   post-selection v5.0 revisions from August 2025).
   https://pqc-hqc.org/doc/hqc_specifications_v5.1.pdf
10. IETF individual Internet-Draft, *draft-na-cfrg-hqc-pqc-00: Hamming Quasi-Cyclic (HQC)*
    (individual submission, not adopted by the CFRG WG), 5 December 2026.
    https://datatracker.ietf.org/doc/draft-na-cfrg-hqc-pqc/

---

← [04. Side channels in ML-KEM and ML-DSA](04-side-channels-mlkem-mldsa.md) · [Index](../README.md) · Next: [06. Post-quantum TLS 1.3 and Merkle Tree Certificates](06-pq-tls-and-merkle-tree-certs.md) →
