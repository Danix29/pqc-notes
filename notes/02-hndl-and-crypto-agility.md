# 02. Harvest now, decrypt later, and crypto-agility

Last verified: 29 December 2026 · Primary sources: Mosca (IEEE S&P), NIST, IETF, BSI, ANSSI, NSA · Related lab: [pq-tls-lab](https://github.com/Danix29/pq-tls-lab)

Numbers in brackets point to the primary sources at the end of this note.

## 1. HNDL and Mosca's inequality

*Harvest now, decrypt later* (HNDL) is not a speculative attack on future hardware; it is a passive
collection problem today. Any ciphertext whose key agreement relies solely on RSA, DH or ECDH can
be recorded now and decrypted once a cryptanalytically relevant quantum computer (CRQC) exists [1].

Michele Mosca framed the planning deadline with a three-variable inequality [2]:

$$x + y > z$$

- **$x$ (shelf-life):** how many years the data must remain confidential after transmission.
- **$y$ (migration time):** how many years it takes to replace and retire the legacy cryptography
  across systems, vendors and clients.
- **$z$ (threat horizon):** how many years until a CRQC can break the legacy public-key scheme.

When $x + y > z$, data protected *today* will still need secrecy when it becomes decryptable —
meaning the migration is already late even though $z$ itself is unknown.

| Asset / system | Typical $x$ (secrecy life) | Migration pressure | What breaks first |
|---|---|---|---|
| Ephemeral UI assets, public APIs | Days – months | Low (still migrate with stack) | Little HNDL value |
| TLS sessions carrying user credentials, session tokens, health or financial records | 5 – 25 years | **Immediate** (hybrid KEM) | Key establishment (`ECDHE`) |
| Archives, trade secrets, classified records | 25+ years | **Urgent** (`ML-KEM-768/1024` + symmetric 256-bit) | Key establishment |
| Root CAs, HSM trust anchors, automotive/embedded firmware signing | 10 – 25 years (lifetime of device/root) | **High** (hard to rotate, not HNDL) | Signatures (cannot patch hardware roots easily) |

> [!NOTE]
> **My reading:** Mosca's inequality is useful precisely because you do not need to guess $z$
> accurately. Sorting systems by $x + y$ immediately separates traffic that must adopt hybrid key
> exchange right now from workloads where waiting for final signature RFCs and smaller schemes is
> rational.

## 2. Why key exchange moves before signatures — backed by lab data

The standard migration order ("KEM first, signatures second") happens to align both with **threat
asymmetry** and with **protocol cost asymmetry**:

1. **Threat asymmetry:** HNDL breaks *confidentiality* retroactively. Forging a TLS server
   signature requires a live CRQC *during* the handshake [1]. The major exception is long-lived
   code/firmware signing and embedded root CAs, where replacing the verification key in the field
   takes a decade or more — which is why NSA CNSA 2.0 calls out software and firmware signing
   early alongside key establishment [5].
2. **Cost asymmetry (measured in [pq-tls-lab](https://github.com/Danix29/pq-tls-lab), Linux
   OpenSSL 3.5.10, TLS 1.3):**

| Change from `ECDSA P-256 + X25519` baseline | ClientHello | Client wire segs ¹ | Server sent | Server wire segs ¹ | Loopback hs/s (median) |
|---|--:|--:|--:|--:|--:|
| Baseline (`ECDSA P-256 + X25519`) | 212 B | 1 | 756 B | 1 | 504.7 |
| Hybrid KEM (`X25519MLKEM768`) | **1,388 B** (+1,176 B) | 1 | **1,843 B** (+1,088 B) ² | 2 | 437.7 (−13 %) |
| Pure PQ Level 5 (`MLKEM1024`) | **1,740 B** (+1,528 B) | **2** | 2,293 B | 2 | 510.8 (+1 %) |
| Hybrid Level 5 (`SecP384r1MLKEM1024`) | **1,837 B** (+1,625 B) | **2** | 2,388 B | 2 | 217.9 (−57 %) |
| Leaf PQ sig (`ML-DSA-65 + X25519MLKEM768`) | 1,388 B | 1 | **10,207 B** | 8 | 226.6 (−55 %) |
| **Chain (`ML-DSA-65 + 1 intermediate CA`)** | 1,388 B | 1 | **15,837 B** | **12** *(> IW10)* | — |
| Mixed (`ECDSA leaf + ML-DSA-65 CA`) | 1,388 B | 1 | 10,716 B | — | — |
| Mixed (`ML-DSA-65 leaf + ECDSA CA`) | 1,388 B | 1 | 7,470 B | — | — |

¹ *Captured on a two-container MTU-1500 Docker bridge (`1,448 B` effective MSS with TCP
timestamps; `sum(ceil(pkt / 1,448))` accounting for `veth` TSO).*
² *`1,843 B` in the 42-row matrix (`1,844 B` in the bridge capture due to ±1 B ECDSA DER jitter);
the `ServerHello` increment is always an exact **+1,088 B**.*

Three practical lessons fall straight out of those numbers:

- **`X25519MLKEM768` fits one IPv4 Ethernet packet (`1,448 B` eff. MSS),** but exceeds the IPv6
  minimum-MTU MSS (`1,220 B`), meaning IPv6 paths at 1,280 B MTU or tunnels/VPNs already split the
  `ClientHello` into two TCP segments.
- **On `SecP384r1MLKEM1024`, the CPU penalty comes from `secp384r1`, not ML-KEM-1024.** Pure
  `MLKEM1024` runs at 510.8 hs/s (virtually identical to `MLKEM768` at 536.5 hs/s), whereas adding
  `secp384r1` cuts throughput to 217.9 hs/s on OpenSSL 3.5.10.
- **Certificate chains are what cross `IW10` (14,600 B, RFC 6928) — adding a real extra RTT.**
  A single `ML-DSA-65` intermediate CA pushes the server flight to **15,837 B** (12 wire segments),
  and `ML-DSA-87` (+1 CA) reaches **21,071 B** (17 segments). Over an emulated **100 ms RTT** link
  (MTU 1500, real kernel TCP in `pq-tls-lab`), `ML-DSA-65 (leaf)` completes in **208.0 ms**
  (2 RTTs, 1 burst) while `ML-DSA-65 (+1 CA)` splits into 2 bursts and jumps to **306.6 ms**
  (3 RTTs, **+98.5 ms**). At **60 ms RTT with 1% loss** (25 seeded trials), median rises from
  **128.1 ms** to **186.9 ms** and TCP 1-second RTOs appear in the tail (`ML-DSA-65 (+1 CA)` max
  1,214.6 ms; 2-segment `MLKEM1024` `ClientHello` p90 1,145.6 ms). That is why IETF is advancing
  Merkle Tree Certificates (see [Note 01](01-standardization-status.md)).

## 3. Hybrids vs pure PQC: why agencies diverge

A hybrid key exchange combines a classical shared secret (e.g., `X25519`) with a post-quantum
shared secret (e.g., `ML-KEM-768`) via a key combiner so an attacker must break *both* primitives
to recover the session key. Major agencies disagree on whether hybrids should be mandatory during
transition:

| Authority | Position on hybrids | Rationale | Primary source |
|---|---|---|---|
| **BSI (Germany) & ANSSI (France)** | Strongly recommend / require **hybrid mode** during the transition | Defense-in-depth: PQC algorithms have far shorter cryptanalytic histories than ECC/RSA, so pairing them ensures security cannot drop below the classical baseline | [3], [4] |
| **NSA (CNSA 2.0)** | Prefer **pure PQC** (`ML-KEM-1024`, `ML-DSA-87`); hybrids tolerated only where standards or interoperability require them | Avoids maintaining two cryptographic stacks, dual failure modes and extra complexity once standards are approved; focuses on uniform NSS compliance | [5], [6] |
| **NIST** | Specifies **safe KEM combiners** for hybrids in SP 800-227; views pure PQC as the long-term target | Bridges interoperability and conservative transition while FIPS 203/204 implementations mature | [1], [7] |

Why European agencies remain wary of dropping the classical leg early: **new algebraic assumptions
still break.** In 2022, Supersingular Isogeny Key Encapsulation (**SIKE**, Round 4 candidate) fell
to classical polynomial-time attacks [8]; in **July 2026**, the **HAWK** signature team withdrew
from Round 3 of NIST's additional-signatures process following a reported mathematical
vulnerability [9]. Neither break affected ML-KEM or ML-DSA, but both illustrate why defense-in-depth
exists.

> [!NOTE]
> **My reading:** for public Internet TLS today, `X25519MLKEM768` (RFC 10024) is an easy choice:
> the extra `1,176 B / 1,088 B` is small, `ClientHello` still fits one IPv4 Ethernet MSS, and you
> keep classical ECC protection if a surprise flaw ever hits module lattices or a new ML-KEM
> implementation. Pure PQC makes more sense in closed national-security environments (CNSA 2.0) or
> constrained links where dropping the classical share actually saves meaningful bandwidth or CPU
> (such as avoiding `secp384r1` alongside `ML-KEM-1024`).

## 4. Cryptographic agility in practice (and how it fails)

IETF **RFC 7696 / BCP 201** (November 2015) defines cryptographic algorithm agility as the ability
of protocols and systems to identify, negotiate, and replace cryptographic algorithms over time —
and warns bluntly that past migrations failed mostly because deprecated algorithms stayed enabled
for far too long [10].

```mermaid
flowchart TD
    G["3. Inventory & Governance — CBOM, owners, Mosca x+y priority, deprecation dates"]
    I["2. Implementation & PKI — No hardcoded key/sig sizes, automated rotation, MTC readiness"]
    P["1. Protocol & Wire — Algorithm IDs, safe negotiation, size-flexible framing"]

    G --> I --> P
```

What agility requires at each layer:

1. **Protocol & wire layer:** unambiguous algorithm identifiers (e.g., TLS `supported_groups`,
   X.509 OIDs in RFC 9881/9935), downgrade-resistant negotiation, and **size-flexible framing** —
   middleboxes and firewalls that assume `ClientHello` fits in a single packet or hardcode 512-byte
   buffers break as soon as hybrid `ClientHello` reaches 1,388–1,837 B.
2. **Implementation & PKI layer:** removing hardcoded buffer limits for keys/signatures/certs
   (ML-DSA-65 certs are ~5.5 KB, not ~0.4 KB), isolating algorithm calls behind clean interfaces,
   and automating certificate lifecycle rotation (short-lived certs, ACME, future MTC proofs) so
   switching CAs is a routine operation instead of a multi-year fire drill.
3. **Inventory & governance layer:** a Cryptographic Bill of Materials (CBOM) mapping where
   public-key primitives live, who owns each endpoint, its confidentiality lifetime $x$, and a hard
   sunset schedule for legacy algorithms.

**Common failure modes:**

- **Equating a config flag with agility:** toggling a cipher name fails if the peer, database
  column, HSM firmware or X.509 parser crashes on a 3,309-byte signature.
- **Combinatorial bloat & downgrade risk:** supporting every legacy and PQ option simultaneously
  expands the attack surface and lets an active attacker force the weakest mutually supported group.
- **Untested fallbacks:** a backup algorithm (like HQC once standardized) that is never exercised in
  staging will fail on the day it is needed in an emergency.

## 5. Questions this leaves me with

- What is Module-LWE, and why do ML-KEM-768 keys and ciphertexts end up at exactly `1,184 B` and
  `1,088 B`? → Covered in
  **[03. From LWE to Module-LWE: deriving the sizes](03-lwe-and-module-lwe.md)**.
- Where does real-world ML-KEM / ML-DSA code break via timing side channels? → Covered in
  **[04. Side channels in ML-KEM and ML-DSA](04-side-channels-mlkem-mldsa.md)**.
- How does HQC avoid relying on structured lattices, and what is its decryption-failure tradeoff?
  → Covered in **[05. HQC and assumption diversity](05-hqc-and-assumption-diversity.md)**.

## Sources

1. NIST, *IR 8547: Transition to Post-Quantum Cryptography Standards*, final, October 2026.
   https://doi.org/10.6028/NIST.IR.8547
2. M. Mosca, "Cybersecurity in an Era with Quantum Computers: Will We Be Ready?",
   *IEEE Security & Privacy*, 16(5):38–41, September/October 2018.
   https://doi.org/10.1109/MSP.2018.3761723
3. BSI, ANSSI, et al., *Position Paper on Transitioning to Post-Quantum Cryptography*,
   November 2024.
   https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Crypto/PQC-joint-statement.pdf?__blob=publicationFile&v=3
4. ANSSI, *ANSSI views on the Post-Quantum Cryptography transition* (EN).
   https://messervices.cyber.gouv.fr/guides/en-anssi-views-post-quantum-cryptography-transition
5. NSA, *CNSA Suite* resource hub (CNSA 2.0 requirements & timelines).
   https://www.nsa.gov/resources/cnsa-suite/
6. NSA, *NSA Advises Immediate Transition to Post-Quantum Cryptography*, 2 December 2026.
   https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/
7. NIST, *SP 800-227: Recommendations for Key-Encapsulation Mechanisms*, September 2025.
   https://csrc.nist.gov/pubs/sp/800/227/final
8. NIST, *IR 8545: Status Report on the Fourth Round of the NIST Post-Quantum Cryptography
   Standardization Process*, March 2025 (SIKE break & HQC selection).
   https://csrc.nist.gov/pubs/ir/8545/final
9. NIST, *Round 3 Additional Signatures* (HAWK withdrawal notice, 29 July 2026).
   https://csrc.nist.gov/projects/pqc-dig-sig/round-3-additional-signatures
10. IETF, *RFC 7696 / BCP 201: Guidelines for Cryptographic Algorithm Agility and Selecting
    Mandatory-to-Implement Algorithms*, November 2015.
    https://www.rfc-editor.org/info/rfc7696/

---

← [01. Where PQC standardization stands](01-standardization-status.md) · [Index](../README.md) · Next: [03. From LWE to Module-LWE](03-lwe-and-module-lwe.md) →
