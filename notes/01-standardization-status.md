# 01. Where PQC standardization stands

Last verified: 29 December 2026 · Primary sources: NIST, IETF, EU, NSA, NCSC, BSI, OpenSSH, Cloudflare, Signal, Apple · Related lab: [pq-tls-lab](https://github.com/Danix29/pq-tls-lab)

Numbers in brackets point to the primary sources at the end of this note.

## Why there is a deadline at all

RSA, Diffie-Hellman and elliptic-curve cryptography all rest on problems (factoring and discrete
logarithms) that Shor's algorithm solves efficiently on a large enough quantum computer. NIST
calls such a machine a *cryptanalytically relevant quantum computer* (CRQC) [1].

Nobody needs to know when a CRQC will exist to see the problem. NIST IR 8547 calls it
*harvest now, decrypt later* (HNDL): traffic recorded today can be decrypted once a CRQC exists,
so data that must stay confidential for many years is already exposed [1]. Signatures are
different: forging one requires the quantum computer to exist at the time of the attack. Note
[02](02-hndl-and-crypto-agility.md) walks through the triage model (Mosca's inequality) and the
agency divergence on hybrids in detail.

> [!NOTE]
> **My reading:** the confidentiality-vs-authentication asymmetry is why US federal high-impact
> deadlines put key establishment (2030) one year ahead of signatures (2031) — and why browsers
> shipped hybrid key exchange years before PQ certificates. IR 8547 itself states the dates without
> explicitly attributing the one-year gap to HNDL.

## The NIST standards

| Algorithm | Type | Based on | Status (Dec 2026) | Standard |
|---|---|---|---|---|
| **ML-KEM** | Key encapsulation | Module lattices (from CRYSTALS-Kyber) | Final, Aug 2024 | FIPS 203 [2] |
| **ML-DSA** | Signature | Module lattices (from CRYSTALS-Dilithium) | Final, Aug 2024 | FIPS 204 [3] |
| **SLH-DSA** | Signature | Hash functions, stateless (from SPHINCS+) | Final, Aug 2024 | FIPS 205 [4] |
| **LMS / HSS, XMSS** | Signature | Hash functions, stateful | Approved earlier | SP 800-208 [1] |
| **FN-DSA** | Signature | NTRU lattices (from Falcon) | Selected; no FIPS 206 draft yet | FIPS 206 (in progress) [5] |
| **HQC** | Key encapsulation | Error-correcting codes | Selected 11 Mar 2025; FIPS in progress | NIST IR 8545 [6] |

Notes on the table:

- **ML-KEM-768 is the recommended default.** In NIST's words, it "provides a large security
  margin at a reasonable performance cost" [1]. It is the parameter set used by the hybrid TLS
  group `X25519MLKEM768`.
- **ML-KEM is currently the only approved post-quantum KEM**; HQC will join it once its FIPS is
  published, and NIST says it has no current plans to select more KEMs [1]. When it announced HQC
  in March 2025, NIST expected the final standard about two years later [6].
- **FN-DSA is not yet approved** in the final IR 8547 (October 2026), which lists only ML-DSA,
  SLH-DSA and the stateful hash-based schemes [1].
- **SP 800-227** (final, 18 September 2025) gives guidance on using KEMs safely, including how
  to combine keys in hybrid schemes [7].

> [!WARNING]
> **Non-final standards:** as of 29 December 2026, neither **FIPS 206 (FN-DSA)** nor the **HQC**
> FIPS has been published even as an initial public draft. The HQC authors issued post-selection
> specifications v5.0 (August 2025) and v5.1 (9 November 2026) — also referenced in the individual
> Internet-Draft `draft-na-cfrg-hqc-pqc-00` (not adopted by the CFRG WG) [27]. Treat vendor claims
> of "FIPS 206 compliance" with caution; encodings and parameter details may still change before
> finalization.

### Quantitative sizes: how big are the keys, ciphertexts and signatures?

All sizes are in **bytes**. Classical baselines (`X25519`, `ECDSA P-256`) are shown for scale.

| Scheme | Role | NIST Cat. | Public key (B) | Ciphertext / Sig (B) | Source |
|---|---|:-:|--:|--:|---|
| `X25519` | KEM (classical) | — | 32 | 32 | Baseline |
| `ML-KEM-512` | KEM | 1 | 800 | 768 | FIPS 203, Table 3 [2] |
| `ML-KEM-768` | KEM | 3 | 1,184 | 1,088 | FIPS 203, Table 3 [2] |
| `ML-KEM-1024` | KEM | 5 | 1,568 | 1,568 | FIPS 203, Table 3 [2] |
| `HQC-128` *(pre-FIPS)* | KEM | 1 | 2,249 | 4,497 | NIST IR 8545, Table 7 [6] |
| `HQC-192` *(pre-FIPS)* | KEM | 3 | 4,522 | 9,042 | NIST IR 8545, Table 7 [6] |
| `HQC-256` *(pre-FIPS)* | KEM | 5 | 7,245 | 14,485 | NIST IR 8545, Table 7 [6] |
| `ECDSA P-256` | Signature (classical) | — | 65 *(uncomp.)* | ~71 *(DER)* | Baseline |
| `ML-DSA-44` | Signature | 2 | 1,312 | 2,420 | FIPS 204, Table 2 [3] |
| `ML-DSA-65` | Signature | 3 | 1,952 | 3,309 | FIPS 204, Table 2 [3] |
| `ML-DSA-87` | Signature | 5 | 2,592 | 4,627 | FIPS 204, Table 2 [3] |
| `SLH-DSA-128s` | Signature | 1 | 32 | 7,856 | FIPS 205 [4] |
| `SLH-DSA-128f` | Signature | 1 | 32 | 17,088 | FIPS 205 [4] |
| `SLH-DSA-192s` | Signature | 3 | 48 | 16,224 | FIPS 205 [4] |
| `SLH-DSA-256s` | Signature | 5 | 64 | 29,792 | FIPS 205 [4] |
| `SLH-DSA-256f` | Signature | 5 | 64 | 49,856 | FIPS 205 [4] |
| `Falcon-512` *(pre-FIPS 206)* | Signature | 1 | 897 | 666 *(padded)* | NIST IR 8413, Table 8 [5] |
| `Falcon-1024` *(pre-FIPS 206)* | Signature | 5 | 1,793 | 1,280 *(padded)* | NIST IR 8413, Table 8 [5] |

*(HQC values are from the Round 4 specification cited in NIST IR 8545; post-selection v5.0/v5.1
[27] introduced pre-FIPS adjustments, and final NIST FIPS parameters may still shift. SLH-DSA
sizes are identical for SHA2 and SHAKE variants at the same parameter set.)*

## Mathematical families and additional signatures (Round 3)

ML-DSA and FN-DSA both rest on structured lattices, so NIST opened a second process for additional
signatures, targeting non-lattice security assumptions as well as short signatures and fast
verification [8]:

- **Round 1:** 40 candidates (call Sep 2022; closed 1 June 2023) [8].
- **Round 2:** 14 candidates (announced 24 October 2024, NIST IR 8528) [9].
- **Round 3:** 9 candidates announced 14 May 2026 (NIST IR 8610) [10]; on **29 July 2026 the
  HAWK team withdrew HAWK** following a reported mathematical vulnerability, leaving **8 active
  Round 3 candidates** [11].

```mermaid
flowchart LR
    PQC["NIST PQC Portfolio & On-Ramp"]
    PQC --> L["Structured Lattices"]
    PQC --> C["Error-Correcting Codes"]
    PQC --> H["Hash Functions"]
    PQC --> M["Multivariate Quadratic"]
    PQC --> V["MPC / VOLE-in-the-Head"]
    PQC --> I["Isogenies"]

    L --> L1["ML-KEM (FIPS 203)"]
    L --> L2["ML-DSA (FIPS 204)"]
    L --> L3["FN-DSA (FIPS 206, pending)"]
    L --> L4["HAWK (R3, withdrawn Jul 2026)"]

    C --> C1["HQC (selected, FIPS pending)"]

    H --> H1["SLH-DSA (FIPS 205)"]
    H --> H2["LMS / XMSS (SP 800-208)"]

    M --> M1["UOV, MAYO, QR-UOV, SNOVA (R3)"]
    V --> V1["FAEST, MQOM, SDitH (R3)"]
    I --> I1["SQIsign (R3)"]
```

| Family | Round 3 candidates | Size & performance profile |
|---|---|---|
| Multivariate (MQ) | `UOV`, `MAYO`, `QR-UOV`, `SNOVA` | Very short signatures and fast verification, at the cost of large public keys (though MAYO/QR-UOV/SNOVA compress them compared to plain UOV) |
| MPC / VOLE-in-the-Head | `FAEST`, `MQOM`, `SDitH` | Tiny public keys and conservative assumptions (symmetric primitives for FAEST, MQ/syndrome decoding for MQOM/SDitH); larger signatures and slower signing |
| Isogenies | `SQIsign` | Smallest combined key + signature sizes of any PQC family, but computationally heavy signing and newer cryptanalytic history |
| Structured lattices | `HAWK` *(withdrawn 29 Jul 2026)* | Aimed to shrink signatures below Falcon without floating-point sampling; withdrawn after a key-recovery reduction / vulnerability report [11] |

Why signature size dominates in TLS — measured in my own lab
([pq-tls-lab](https://github.com/Danix29/pq-tls-lab), Linux OpenSSL 3.5.10):

- On a self-signed leaf with `X25519`, `ML-DSA-65` makes the server send **9,119 B** vs **756 B**
  with `ECDSA P-256` (**12.1×** more; `754 B` on Windows OpenSSL 3.5.6 due to ±1–2 B DER jitter).
- With `X25519MLKEM768`, an `ML-DSA-65` leaf sends **10,207 B** (**8** wire MSS segments at
  1,448 B effective MSS). Adding **one `ML-DSA-65` intermediate CA** raises the server flight to
  **15,837 B** (+5,630 B), **crossing TCP `IW10` (14,600 B, RFC 6928)** and emitting **12 wire MSS
  segments** on an MTU-1500 Docker bridge.
- `ML-DSA-87` with one intermediate CA reaches **21,071 B** (**17** wire MSS segments).

## Migration timelines: US civilian, US national security, and EU

| Track | Key deadlines | Required / target algorithms | Primary source |
|---|---|---|---|
| **US Civilian** (NIST IR 8547 final, Oct 2026; EO 14412; OMB M-26-15) | RSA/ECC/DH **deprecated after 2030**, **disallowed after 2035**; high-impact systems: PQ KEM by **31 Dec 2030**, PQ signatures by **31 Dec 2031**; TLS 1.3 by **2 Jan 2030**; 112-bit symmetric disallowed in 2030 | ML-KEM (default 768), ML-DSA, SLH-DSA, LMS/XMSS | [1] |
| **US National Security** (NSA CNSA 2.0 + Dec 2026 immediate-action advisory) | Mandatory for new NSS acquisitions from **Jan 2027** (earlier preference for software/firmware signing and web/cloud transition; Dec 2026 advisory urges immediate migration steps) | **Pure PQ preferred:** `ML-KEM-1024`, `ML-DSA-87`, `LMS`/`XMSS` (hybrids tolerated only where standards lack pure PQ) | [12], [13] |
| **European Union** (Coordinated Implementation Roadmap v1.1, Jun 2025) | **31 Dec 2026:** national transition roadmaps & pilots started; **31 Dec 2030:** high-risk use cases migrated; **31 Dec 2035:** medium-risk use cases migrated | Defers to national guidance (e.g., BSI/ANSSI strongly favor hybrid mode during transition; see Note 02) | [14] |

All three timelines converge on **2030–2031** for high-value systems and **2035** for broad
retirement of RSA and ECC.

**Coordinated December 2026 acceleration statements:** on 3 December 2026, NIST affirmed
confidence in FIPS 203/204/205 while announcing it will release a revised, more aggressive
deprecation timeline for quantum-vulnerable algorithms [24], alongside coordinated early-December
advisories from NSA (2 December) [13], the UK NCSC (2 December, reiterating priority milestones
by 2031) [25], and Germany's BSI (3 December, noting that migration timelines may need to be
shortened further) [26].

**Policy split on hybrids (BSI/ANSSI vs NSA CNSA 2.0):** European agencies such as BSI and ANSSI
mandate or strongly favor hybrid PQ/traditional modes during transition, whereas NSA CNSA 2.0
prefers pure PQC (`ML-KEM-1024`, `ML-DSA-87`) for National Security Systems and tolerates hybrids
only where protocol standards lack pure-PQ options — explored further in
[Note 02](02-hndl-and-crypto-agility.md).

## Protocols, certificates and real-world deployment

Algorithms are only half the story; they also need encodings in the protocols that carry them.

| What | Document | Status (Dec 2026) |
|---|---|---|
| Hybrid key exchange in TLS 1.3 (`X25519MLKEM768` et al.) | RFC 10024 [15] | Proposed Standard, Aug 2026 |
| ML-DSA signatures in TLS 1.3 | `draft-ietf-tls-mldsa-06` [16] | Internet-Draft, Sep 2026 (RFC Ed Queue, awaiting `rfc8446bis`) |
| ML-DSA in X.509 certificates | RFC 9881 [17] | Proposed Standard, Oct 2025 |
| ML-KEM in X.509 certificates | RFC 9935 [18] | Proposed Standard, Mar 2026 |
| SLH-DSA in X.509 certificates | RFC 9814 [19] | Proposed Standard, Jul 2025 |
| Merkle Tree Certificates (MTC) | `draft-ietf-plants-merkle-tree-certs-09` [20] | Internet-Draft, WG Last Call (11 Dec 2026) |

> [!WARNING]
> **Draft protocol status:** `draft-ietf-tls-mldsa-06` is in the RFC Editor Queue (awaiting
> `rfc8446bis`, no RFC number assigned yet) and `draft-ietf-plants-merkle-tree-certs-09` is an
> Internet-Draft. Wire formats can still change before RFC publication.

**Where PQC key exchange is already deployed in production:**

- **Browsers & CDNs:** Chrome/Edge (Chromium 131+, Nov 2024), Firefox 132+ (desktop), and Safari
  (Apple 26 releases) offer `X25519MLKEM768` by default, negotiated widely across major CDN origins
  such as Cloudflare [21].
- **OpenSSL 3.5** (released Apr 2025; 3.5.10 tested in `pq-tls-lab`) supports ML-KEM, ML-DSA and
  SLH-DSA in its default provider and includes `X25519MLKEM768` in default TLS key shares [22].
  However, in TLS 1.3 server tests on OpenSSL 3.5.10, `s_server` rejects SLH-DSA certificates
  (`ssl_set_cert:unknown certificate type`).
- **OpenSSH:** added `mlkem768x25519-sha256` in OpenSSH 9.9 and made it the **default key
  exchange in OpenSSH 10.0** (April 2025) [23].
- **End-to-end encrypted messaging:** **Signal** rolled out **`PQXDH`** (2023) to add ML-KEM
  protection to initial asynchronous key establishment [28], and later introduced the **Sparse
  Post-Quantum Ratchet (`SPQR`)** combined with its Double Ratchet ("Triple Ratchet", October
  2025) for continuous post-quantum forward secrecy and post-compromise security [29]. **Apple
  iMessage `PQ3`** (rolling out from iOS 17.4, February 2024) pairs hybrid Curve25519 + ML-KEM-1024
  initial key establishment with periodic post-quantum rekeying across ongoing sessions [30].
- **Merkle Tree Certificates (MTC):** to avoid sending multi-kilobyte ML-DSA intermediate chains on
  every TLS handshake (such as the 15,837 B measured above), the IETF `plants` working group is
  advancing MTC [20] so clients validate inclusion proofs against a trusted tree head rather than
  receiving full PQ signature chains per connection.

## Questions this leaves me with

- Why hybrid (classical + PQC) instead of pure ML-KEM, and why do BSI/ANSSI and NSA CNSA 2.0
  disagree? → Covered in **[02. Harvest now, decrypt later, and crypto-agility](02-hndl-and-crypto-agility.md)**.
- What makes lattice problems hard, and what exactly is Module-LWE? → Covered in
  **[03. From LWE to Module-LWE: deriving the sizes](03-lwe-and-module-lwe.md)**.
- How do implementations of ML-KEM and ML-DSA leak secrets in practice? → Covered in
  **[04. Side channels in ML-KEM and ML-DSA](04-side-channels-mlkem-mldsa.md)**.
- Why is a code-based KEM (HQC) worth standardizing when ML-KEM already exists? → Covered in
  **[05. HQC and assumption diversity](05-hqc-and-assumption-diversity.md)**.

## Sources

1. NIST, *IR 8547: Transition to Post-Quantum Cryptography Standards*, final, October 2026.
   https://doi.org/10.6028/NIST.IR.8547
2. NIST, *FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard*, August 2024.
   https://csrc.nist.gov/pubs/fips/203/final
3. NIST, *FIPS 204: Module-Lattice-Based Digital Signature Standard*, August 2024.
   https://csrc.nist.gov/pubs/fips/204/final
4. NIST, *FIPS 205: Stateless Hash-Based Digital Signature Standard*, August 2024.
   https://csrc.nist.gov/pubs/fips/205/final
5. NIST, *IR 8413-upd1: Status Report on the Third Round of the NIST Post-Quantum Cryptography
   Standardization Process*, September 2022 (Falcon Table 8).
   https://csrc.nist.gov/pubs/ir/8413/upd1/final
6. NIST, *HQC announced as a 4th round selection* (11 March 2025) and *IR 8545: Status Report on
   the Fourth Round of the NIST PQC Standardization Process*, March 2025.
   https://csrc.nist.gov/pubs/ir/8545/final
7. NIST, *SP 800-227: Recommendations for Key-Encapsulation Mechanisms*, September 2025.
   https://csrc.nist.gov/pubs/sp/800/227/final
8. NIST, *Post-Quantum Cryptography: Additional Digital Signature Schemes*.
   https://csrc.nist.gov/projects/pqc-dig-sig
9. NIST, *IR 8528: Status Report on the First Round of the Additional Digital Signature
   Schemes*, October 2024. https://csrc.nist.gov/pubs/ir/8528/final
10. NIST, *IR 8610: Status Report on the Second Round of the Additional Digital Signature
    Schemes*, May 2026. https://csrc.nist.gov/pubs/ir/8610/final
11. NIST, *Round 3 Additional Signatures* (with HAWK withdrawal notice, 29 July 2026).
    https://csrc.nist.gov/projects/pqc-dig-sig/round-3-additional-signatures
12. NSA, *Announcing the Commercial National Security Algorithm Suite 2.0*, updated May 2025,
    and *CNSA Suite* resource page. https://www.nsa.gov/resources/cnsa-suite/
13. NSA, *NSA Advises Immediate Transition to Post-Quantum Cryptography*, 2 December 2026.
    https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/
14. EU NIS Cooperation Group, PQC Workstream, *A Coordinated Implementation Roadmap for the
    Transition to Post-Quantum Cryptography*, Part 1, v1.1, 11 June 2025.
    https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography
15. IETF, *RFC 10024: Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for
    TLS 1.3*, August 2026. https://datatracker.ietf.org/doc/rfc10024/
16. IETF, *draft-ietf-tls-mldsa-06: Use of ML-DSA in TLS 1.3*, September 2026 (IESG approved,
    RFC Ed Queue). https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/ ·
    https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/writeup/
17. IETF, *RFC 9881: Algorithm Identifiers for ML-DSA in X.509*, October 2025.
    https://datatracker.ietf.org/doc/rfc9881/
18. IETF, *RFC 9935: Algorithm Identifiers for ML-KEM in X.509*, March 2026.
    https://datatracker.ietf.org/doc/rfc9935/
19. IETF, *RFC 9814: Use of the SLH-DSA Signature Algorithm in X.509 Certificates*, July 2025.
    https://www.rfc-editor.org/info/rfc9814/
20. IETF `plants` WG, *draft-ietf-plants-merkle-tree-certs-09: Merkle Tree Certificates*,
    December 2026. https://datatracker.ietf.org/doc/draft-ietf-plants-merkle-tree-certs/
21. Cloudflare Blog, *State of the post-quantum Internet in 2025*, October 2025.
    https://blog.cloudflare.com/pq-2025/
22. OpenSSL, *NEWS for the 3.5 branch*.
    https://github.com/openssl/openssl/blob/openssl-3.5/NEWS.md
23. OpenSSH, *Post-Quantum Cryptography* (`mlkem768x25519-sha256` default since 10.0).
    https://www.openssh.org/pq.html
24. NIST, *NIST Statement on Implications of Recent Research on Cryptographic Security*,
    3 December 2026.
    https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security
25. NCSC (UK), *NCSC advises urgent action on migration to post-quantum cryptography*,
    2 December 2026.
    https://www.ncsc.gov.uk/news/ncsc-advises-urgent-action-on-migration-to-post-quantum-cryptography
26. BSI (Germany), *BSI rät zu zügigem und konsequentem Umstieg auf quantensichere Kryptografie*,
    3 December 2026.
    https://www.bsi.bund.de/DE/Service-Navi/Presse/Pressemitteilungen/Presse2026/261203_Umstieg_quantensichere_Kryptografie.html
27. HQC team, *Hamming Quasi-Cyclic (HQC) Specification v5.1*, 9 November 2026.
    https://pqc-hqc.org/doc/hqc_specifications_v5.1.pdf · individual Internet-Draft
    `draft-na-cfrg-hqc-pqc-00` (5 December 2026, not adopted by the CFRG WG):
    https://datatracker.ietf.org/doc/draft-na-cfrg-hqc-pqc/
28. Signal, *The PQXDH Key Agreement Protocol*, 2023–2024.
    https://signal.org/docs/specifications/pqxdh/
29. Signal, *Signal Protocol and Post-Quantum Ratchets (SPQR / Triple Ratchet)*, 2 October 2025.
    https://signal.org/blog/spqr/
30. Apple Security Engineering and Architecture, *iMessage with PQ3: The new state of the art in
    quantum-secure messaging at scale*, 21 February 2024.
    https://security.apple.com/blog/imessage-pq3/

---

← [Index](../README.md) · Next: [02. Harvest now, decrypt later, and crypto-agility](02-hndl-and-crypto-agility.md) →
