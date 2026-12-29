<h1 align="center">pqc-notes</h1>

<p align="center">
  <img alt="pqc-notes editorial cover" src="docs/social-preview.png" width="720">
</p>

<p align="center">
  <strong>Post-quantum cryptography, studied from the primary sources.</strong><br>
  Where the standards stand, why the migration has a deadline, the mathematics behind the
  lattice schemes, and how implementations fail.
</p>

<p align="center">
  <a href="https://github.com/Danix29/pqc-notes/actions/workflows/links.yml"><img alt="Link check" src="https://github.com/Danix29/pqc-notes/actions/workflows/links.yml/badge.svg?style=flat-square"></a>
  <a href="https://danix29.github.io/pqc-notes/"><img alt="Read on GitHub Pages" src="https://img.shields.io/badge/docs-GitHub%20Pages-1e5631?style=flat-square"></a>
  <img alt="Last verified 2026-12-29" src="https://img.shields.io/badge/last%20verified-2026--12--29-1e5631?style=flat-square">
  <img alt="Sources: NIST, IETF, ePrint" src="https://img.shields.io/badge/sources-NIST%20%C2%B7%20IETF%20%C2%B7%20NSA%20%C2%B7%20EU-555?style=flat-square">
  <img alt="Notes: 7 of 7" src="https://img.shields.io/badge/notes-7%20of%207-161616?style=flat-square">
  <a href="LICENSE"><img alt="CC BY 4.0" src="https://img.shields.io/badge/license-CC%20BY%204.0-lightgrey?style=flat-square"></a>
</p>

---

I am a Computer Engineering student at Universidad de Alcalá, learning post-quantum
cryptography. These are my study notes. Every factual claim links to a primary source, every
note carries the date its facts were last checked, and anything that is my own interpretation
is marked with a `> [!NOTE]` callout. Corrections are welcome as
[issues](https://github.com/Danix29/pqc-notes/issues).

The empirical measurements I cite come from two companion labs:
**[pq-tls-lab](https://github.com/Danix29/pq-tls-lab)** (TLS 1.3 handshakes with ML-KEM, ML-DSA
chains, TCP/WAN latency, and RFC 8879 compression) and
**[mlkem-ct-lab](https://github.com/Danix29/mlkem-ct-lab)** (zero-dependency constant-time Rust
FIPS 203 validated against 240/240 NIST ACVP vectors, OpenSSL 3.5.10, `objdump`, Valgrind/`TIMECOP`,
and `dudect`).

## The notes

| # | Note | What you get from it | Status |
|:-:|---|---|:-:|
| 01 | **[Where PQC standardization stands](notes/01-standardization-status.md)** | NIST standards & exact byte sizes, Round 3 signatures (8 active after HAWK withdrawal), US/CNSA 2.0/EU deadlines, IETF docs incl. MTC, and real-world deployment | Done · verified 2026-12-29 |
| 02 | **[Harvest now, decrypt later, and crypto-agility](notes/02-hndl-and-crypto-agility.md)** | Mosca's inequality ($x + y > z$), lab-backed KEM-vs-signature cost asymmetry, BSI/ANSSI vs NSA CNSA 2.0 on hybrids, and RFC 7696 agility layers & anti-patterns | Done · verified 2026-12-29 |
| 03 | **[From LWE to Module-LWE: deriving the sizes](notes/03-lwe-and-module-lwe.md)** | LWE → Ring-LWE → Module-LWE, NTT primes `3329`/`8380417`, exact FIPS 203/204 byte derivations verified by script and matched to `pq-tls-lab` | Done · verified 2026-12-29 |
| 04 | **[Side channels in ML-KEM and ML-DSA](notes/04-side-channels-mlkem-mldsa.md)** | KyberSlash1/2, compiler-induced `DIV` leaks, ML-DSA rejection sampling & hedged signing, FN-DSA floating-point risks, and CT tooling (`TIMECOP`, `Binsec/Rel2`, `dudect`, `SILENT`) | Done · verified 2026-12-29 |
| 05 | **[HQC and assumption diversity](notes/05-hqc-and-assumption-diversity.md)** | Lattice monoculture, Rainbow/SIKE/HAWK/Classic McEliece lessons (incl. Sep 2026 BSI advisory), HQC vs BIKE vs McEliece (NIST IR 8545), and TLS 1.3 implications | Done · verified 2026-12-29 |
| 06 | **[Post-quantum TLS 1.3 and Merkle Tree Certificates](notes/06-pq-tls-and-merkle-tree-certs.md)** | Handshake wire anatomy, `ClientHello` MTU & `IW10` RTT cliff (`+98.5 ms`), RFC 8879 `zlib` negative result (`7.98 b/B` entropy), and MTC inclusion proofs (`640–768 B`) | Done · verified 2026-12-29 |
| 07 | **[Implementing constant-time ML-KEM in practice](notes/07-constant-time-mlkem-in-practice.md)** | Final FIPS 203 `G(d \|\| k)`, §7.2/§7.3 checks (240/240 ACVP), Barrett `M = 20,642,679` vs `gcc -Os` `DIV`, secret-slice `TIMECOP`, and `dudect` + quantile shifts | Done · verified 2026-12-29 |

Reference pages: **[Glossary & Notation](glossary.md)** · **[BibTeX bibliography (`references.bib`)](references.bib)**

## The landscape in one picture

**What has been published** (all sourced in [note 01](notes/01-standardization-status.md)):

```mermaid
timeline
    2024 : FIPS 203 ML-KEM
         : FIPS 204 ML-DSA
         : FIPS 205 SLH-DSA
         : Signatures round 2 (14)
    2025 : HQC selected (Mar)
         : EU PQC roadmap (Jun)
         : RFC 9814 SLH-DSA in X.509
         : SP 800-227 (KEMs)
         : RFC 9881 ML-DSA in X.509
    2026 : RFC 9935 ML-KEM in X.509
         : Signatures round 3 (8 active; HAWK withdrawn)
         : RFC 10024 hybrid TLS
         : NIST IR 8547 final (Oct)
         : MTC WG Last Call (Dec)
```

**What is coming:**

```mermaid
timeline
    2027 : CNSA 2.0 mandatory for new NSS acquisitions (Jan)
    2030 : NIST deprecates RSA/ECC after 2030
         : US high-impact systems use PQC key exchange
         : EU high-risk use cases migrated
    2031 : US high-impact systems use PQC signatures
    2035 : NIST disallows RSA/ECC after 2035
         : EU medium-risk use cases migrated
```

## At a glance: the algorithms

| Algorithm | Role | Hard problem | Status (Dec 2026) |
|---|---|---|---|
| **ML-KEM** (FIPS 203) | Key encapsulation | Module lattices | Final. ML-KEM-768 is NIST's recommended default |
| **ML-DSA** (FIPS 204) | Signature | Module lattices | Final |
| **SLH-DSA** (FIPS 205) | Signature | Hash functions (stateless) | Final |
| **LMS/HSS, XMSS** (SP 800-208) | Signature | Hash functions (stateful) | Approved |
| **FN-DSA** (FIPS 206) | Signature | NTRU lattices | Selected; no draft published yet |
| **HQC** | Key encapsulation | Error-correcting codes | Selected March 2025; FIPS in development |

Each row is sourced and explained (with exact byte sizes) in
[note 01](notes/01-standardization-status.md).

## How I write these notes

1. **Primary sources first.** A blog post can point me somewhere, but the note cites the
   standard, the RFC or the paper.
2. **Absolute dates and a "last verified" stamp,** because this field changes month to month.
3. **Drafts, estimates and my own reading are labelled** explicitly using `> [!WARNING]` and
   `> [!NOTE]` callouts.
4. **Measured beats asserted.** When a claim can be measured, I measure it in
   [pq-tls-lab](https://github.com/Danix29/pq-tls-lab) and link the data.
5. **Reproducible arithmetic.** Every FIPS 203/204 byte count, McEliece amortization crossover,
   and `pq-tls-lab` wire delta is checked by [`scripts/verify_sizes.py`](scripts/verify_sizes.py).

## Citation and license

The text is under [CC BY 4.0](LICENSE): you can reuse it with attribution
([CITATION.cff](CITATION.cff)). Quotations from standards remain under their own terms.
