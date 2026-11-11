# 01. Where PQC standardization stands

Last verified: 11 November 2026. Sources are listed at the end; numbers in brackets point to them.

## Why there is a deadline at all

RSA, Diffie-Hellman and elliptic-curve cryptography all rest on problems (factoring and discrete
logarithms) that Shor's algorithm solves efficiently on a large enough quantum computer. NIST
calls such a machine a *cryptanalytically relevant quantum computer* (CRQC) [1].

Nobody needs to know when a CRQC will exist to see the problem. NIST IR 8547 calls it
*harvest now, decrypt later*: traffic recorded today can be decrypted once a CRQC exists, so
data that must stay confidential for many years is already exposed [1]. Signatures are
different: forging one requires the quantum computer to exist at the time of the attack. My
reading is that this is why the US deadlines below put key establishment (2030) one year ahead
of signatures (2031); IR 8547 itself does not give that reason.

## The NIST standards

| Algorithm | Type | Based on | Status | Standard |
|---|---|---|---|---|
| ML-KEM | Key encapsulation | Module lattices (from CRYSTALS-Kyber) | Final, August 2024 | FIPS 203 [2] |
| ML-DSA | Signature | Module lattices (from CRYSTALS-Dilithium) | Final, August 2024 | FIPS 204 [3] |
| SLH-DSA | Signature | Hash functions, stateless (from SPHINCS+) | Final, August 2024 | FIPS 205 [4] |
| LMS / HSS, XMSS | Signature | Hash functions, stateful | Approved earlier | SP 800-208 [1] |
| FN-DSA | Signature | NTRU lattices (from Falcon) | Selected, standard not yet final | FIPS 206 (in progress) |
| HQC | Key encapsulation | Error-correcting codes | Selected 11 March 2025, FIPS under development | NIST IR 8545 [5] |

Notes on the table:

- **ML-KEM-768 is the recommended default.** In NIST's words, it "provides a large security
  margin at a reasonable performance cost" [1]. It is the parameter set used by the hybrid TLS
  group X25519MLKEM768.
- **ML-KEM is currently the only approved post-quantum KEM**; HQC will join it once its FIPS is
  published, and NIST says it has no current plans to select more KEMs [1]. When it announced
  HQC, NIST expected the final standard about two years later [5].
- **FN-DSA is not yet in the list of approved post-quantum signatures** in the final IR 8547
  (October 2026), which lists only ML-DSA, SLH-DSA and the stateful hash-based schemes [1].
- **SP 800-227** (final, 18 September 2025) gives guidance on using KEMs safely, including how
  to combine keys in hybrid schemes [6].

### More signatures on the way

ML-DSA and FN-DSA are both based on structured lattices, so NIST opened a second process for
additional signatures. It was particularly interested in general-purpose schemes not based on
structured lattices, and in schemes with short signatures and fast verification [7]:

- Call for proposals: September 2022; submissions closed 1 June 2023 (40 in round 1) [7].
- Round 2: 14 candidates, announced 24 October 2024 (NIST IR 8528) [8].
- Round 3: 9 candidates, announced 14 May 2026 (NIST IR 8610): FAEST, HAWK, MAYO, MQOM,
  QR-UOV, SDitH, SNOVA, SQIsign and UOV [9].

Why this matters in practice: in my lab, a single self-signed ML-DSA-65 certificate makes the
server send 9119 bytes in the handshake, against 754 bytes with ECDSA P-256
([pq-tls-lab](https://github.com/Danix29/pq-tls-lab)). Signature size, not key exchange, is the
expensive part of moving TLS to post-quantum.

## The migration timeline

**United States (NIST IR 8547, final, 27 October 2026)** [1]:

- Quantum-vulnerable public-key algorithms (RSA, ECDSA, EdDSA, finite-field and elliptic-curve
  Diffie-Hellman) are **deprecated after 2030** and **disallowed after 2035** under NIST
  standards.
- That window is for lower-risk systems. Executive Order 14412 and OMB Memorandum M-26-15
  require federal high-value and high-impact systems to use PQC for key establishment by
  **31 December 2030** and for signatures by **31 December 2031**, and agencies must support
  TLS 1.3 by 2 January 2030.
- Symmetric algorithms at the 112-bit level are disallowed in 2030; those with at least 128 bits
  are believed to remain adequate.

**European Union (Coordinated Implementation Roadmap, v1.1, 11 June 2025)** [10]:

- By 31 Dec 2026: every Member State has a national PQC transition roadmap and has started
  planning and pilots for high- and medium-risk use cases.
- By 31 Dec 2030: the transition of high-risk use cases is complete, and quantum-safe software
  and firmware upgrades are enabled by default.
- By 31 Dec 2035: medium-risk use cases are done, and low-risk ones as far as feasible.

Both timelines converge on 2030 for the most sensitive systems and 2035 for everything else.

## Protocols and certificates

Algorithms are only half the story; they also need encodings in the protocols that use them.

| What | Document | Status |
|---|---|---|
| Hybrid key exchange in TLS 1.3 (X25519MLKEM768 and others) | RFC 10024 [11] | Proposed Standard, August 2026 |
| ML-DSA signatures in TLS 1.3 | draft-ietf-tls-mldsa [12] | Internet-Draft, sent to the IESG |
| ML-DSA in X.509 certificates | RFC 9881 [13] | Proposed Standard, October 2025 |
| ML-KEM in X.509 certificates | RFC 9935 [14] | Proposed Standard, March 2026 |

On the implementation side, OpenSSL 3.5 (April 2025) supports ML-KEM, ML-DSA and SLH-DSA
natively and offers X25519MLKEM768 in its default TLS key shares [15]. So, for TLS at least, the
hybrid key exchange is already deployable; the signature side is not.

## Questions this leaves me with

- Why hybrid (classical + PQC) instead of pure ML-KEM, and when would pure ML-KEM be enough?
- Why is a code-based KEM (HQC) worth standardizing when ML-KEM already exists?
- What makes lattice problems hard, and what exactly is Module-LWE? (note 03)
- How do implementations of these schemes leak secrets in practice? (note 04)

## Sources

1. NIST, *IR 8547: Transition to Post-Quantum Cryptography Standards*, final, October 2026.
   https://doi.org/10.6028/NIST.IR.8547
2. NIST, *FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard*, August 2024.
   https://csrc.nist.gov/pubs/fips/203/final
3. NIST, *FIPS 204: Module-Lattice-Based Digital Signature Standard*, August 2024.
   https://csrc.nist.gov/pubs/fips/204/final
4. NIST, *FIPS 205: Stateless Hash-Based Digital Signature Standard*, August 2024.
   https://csrc.nist.gov/pubs/fips/205/final
5. NIST, *HQC announced as a 4th round selection*, 11 March 2025, and *IR 8545: Status Report
   on the Fourth Round of the NIST PQC Standardization Process*.
   https://csrc.nist.gov/news/2025/hqc-announced-as-a-4th-round-selection
6. NIST, *SP 800-227: Recommendations for Key-Encapsulation Mechanisms*, September 2025.
   https://csrc.nist.gov/pubs/sp/800/227/final
7. NIST, *Post-Quantum Cryptography: Additional Digital Signature Schemes*.
   https://csrc.nist.gov/projects/pqc-dig-sig
8. NIST, *IR 8528: Status Report on the First Round of the Additional Digital Signature
   Schemes*, October 2024. https://csrc.nist.gov/pubs/ir/8528/final
9. NIST, *IR 8610: Status Report on the Second Round of the Additional Digital Signature
   Schemes*, May 2026. https://csrc.nist.gov/pubs/ir/8610/final
10. EU NIS Cooperation Group, PQC Workstream, *A Coordinated Implementation Roadmap for the
    Transition to Post-Quantum Cryptography*, Part 1, v1.1, 11 June 2025.
    https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography
11. IETF, *RFC 10024: Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for
    TLS 1.3*, August 2026. https://datatracker.ietf.org/doc/rfc10024/
12. IETF, *draft-ietf-tls-mldsa: Use of ML-DSA in TLS 1.3*.
    https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/
13. IETF, *RFC 9881: Algorithm Identifiers for ML-DSA in X.509*, October 2025.
    https://datatracker.ietf.org/doc/rfc9881/
14. IETF, *RFC 9935: Algorithm Identifiers for ML-KEM in X.509*, March 2026.
    https://datatracker.ietf.org/doc/rfc9935/
15. OpenSSL, *NEWS for the 3.5 branch*.
    https://github.com/openssl/openssl/blob/openssl-3.5/NEWS.md
