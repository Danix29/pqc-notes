# Glossary & Notation

Last verified: 29 December 2026

Quick reference for terms, mathematical notation, and verification tools used across
[pqc-notes](README.md) and [pq-tls-lab](https://github.com/Danix29/pq-tls-lab).

| Term / symbol | Meaning | Where it appears |
|---|---|---|
| **$R_q$** | Polynomial ring $\mathbb{Z}_q[X] / (X^{256} + 1)$ used in ML-KEM ($q = 3329$) and ML-DSA ($q = 8380417$). | [Note 03](notes/03-lwe-and-module-lwe.md) |
| **NTT** | Number-Theoretic Transform — fast modular polynomial multiplication over $R_q$ using primitive roots of unity ($17$ mod $3329$, $1753$ mod $8380417$). | [Note 03](notes/03-lwe-and-module-lwe.md) |
| **$\text{CBD}_\eta$** | Centered Binomial Distribution with parameter $\eta$; samples small secret/error coefficients without floating-point arithmetic. | [Note 03](notes/03-lwe-and-module-lwe.md) |
| **LWE / Ring-LWE / Module-LWE** | Learning With Errors and its structured ring/module variants ($\mathbf{b} = \mathbf{A}\mathbf{s} + \mathbf{e} \pmod{q}$). | [Note 03](notes/03-lwe-and-module-lwe.md) |
| **FO transform** | Fujisaki–Okamoto transform turning an IND-CPA public-key scheme (`K-PKE`) into an IND-CCA2 KEM (`ML-KEM`) via re-encryption and implicit rejection. | [Note 04](notes/04-side-channels-mlkem-mldsa.md) |
| **Implicit rejection** | Returning pseudorandom $J(z \mathbin{\Vert} c)$ instead of an error when `ML-KEM.Decaps` receives an invalid ciphertext, preventing CCA decryption oracles. | [Note 04](notes/04-side-channels-mlkem-mldsa.md) |
| **DFR** | Decryption Failure Rate — probability that legitimate encapsulation/decapsulation fails to agree on the shared secret (critical in code-based KEMs like HQC). | [Note 05](notes/05-hqc-and-assumption-diversity.md) |
| **HNDL** | *Harvest Now, Decrypt Later* — recording encrypted traffic today to decrypt once a CRQC exists. | [Note 02](notes/02-hndl-and-crypto-agility.md) |
| **CRQC** | Cryptographically Relevant Quantum Computer — a fault-tolerant quantum computer capable of running Shor's algorithm against RSA/ECC. | [Note 01](notes/01-standardization-status.md) |
| **Crypto-agility** | Ability to swap cryptographic algorithms, keys, and policies without rewriting protocols or breaking deployments (RFC 7696). | [Note 02](notes/02-hndl-and-crypto-agility.md) |
| **CBOM** | Cryptographic Bill of Materials — machine-readable inventory of algorithms, keys, certificates, and libraries across a codebase or fleet. | [Note 02](notes/02-hndl-and-crypto-agility.md) |
| **CNSA 2.0** | NSA Commercial National Security Algorithm Suite 2.0 — mandates `ML-KEM-1024`, `ML-DSA-87`, and stateful hash-based LMS/XMSS for U.S. NSS. | [Note 01](notes/01-standardization-status.md) |
| **`IW10`** | TCP Initial Congestion Window of 10 MSS segments (RFC 6928: `14,600 B` IPv4 Ethernet without timestamps, `14,480 B` with timestamps). | [Note 06](notes/06-pq-tls-and-merkle-tree-certs.md) |
| **MTC** | Merkle Tree Certificates (`draft-ietf-plants-merkle-tree-certs`) — replaces intermediate CA signatures with $\lceil \log_2 N \rceil \times 32\text{ B}$ Merkle inclusion proofs. | [Note 06](notes/06-pq-tls-and-merkle-tree-certs.md) |
| **ACVP** | Automated Cryptographic Validation Protocol — NIST's machine-readable test-vector suite validating FIPS 203/204/205 implementations. | [Note 04](notes/04-side-channels-mlkem-mldsa.md) |
| **`TIMECOP`** | Valgrind memcheck taint harness marking secret inputs `UNDEFINED` to flag secret-dependent branches and memory indices in compiled binaries. | [Note 04](notes/04-side-channels-mlkem-mldsa.md) |
| **`dudect`** | Black-box constant-time testing using interleaved cycle timing and Welch's $t$-test ($|t| > 4.5$ indicates detectable leakage). | [Note 04](notes/04-side-channels-mlkem-mldsa.md) |
| **`SILENT`** | Nonparametric timing-leakage statistical test (2025, Ruhr-Universität Bochum / MPI-SP) supporting unknown dependencies and leakage threshold $\Delta$. | [Note 04](notes/04-side-channels-mlkem-mldsa.md) |
| **KyberSlash** | Secret-dependent integer division by $q = 3329$ discovered in Kyber reference/library code (TCHES 2025 Best Paper), notably triggered by `gcc -Os`. | [Note 04](notes/04-side-channels-mlkem-mldsa.md) |

---

← [Index](README.md) · [BibTeX references](references.bib)
