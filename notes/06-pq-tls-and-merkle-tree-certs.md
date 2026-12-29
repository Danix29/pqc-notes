# 06. Post-quantum TLS 1.3 and Merkle Tree Certificates

Last verified: 29 December 2026 · Primary sources: RFC 8446, RFC 6928, RFC 8879, RFC 10024, `draft-ietf-tls-mldsa`, `draft-ietf-plants-merkle-tree-certs`, FIPS 205 · Related lab: [pq-tls-lab](https://github.com/Danix29/pq-tls-lab)

Numbers in brackets point to the primary sources at the end of this note. Earlier notes focused on
algorithms and math; this note puts the pieces on the wire and asks why post-quantum
*authentication* breaks assumptions that TCP and TLS 1.3 quietly relied on for decades.

## 1. Wire anatomy of a post-quantum TLS 1.3 handshake

In a full 1-RTT TLS 1.3 handshake ([RFC 8446](https://www.rfc-editor.org/rfc/rfc8446)) [1]:

- **Client flight 1** carries `ClientHello`, including the `key_share` extension. Under
  **RFC 10024** [2], switching from `X25519` (32 B share) to `X25519MLKEM768` (`1,184 + 32 = 1,216 B`
  share) increases `ClientHello` by **+1,184 B** (`+1,176 B` in OpenSSL 3.5, which omits TLS 1.2's
  8-byte `ec_point_formats` extension when no pure ECDHE group is offered; `rustls 0.23` grows by the
  exact `+1,184 B`).
- **Server flight 1** carries `ServerHello` (key share: **+1,088 B** for ML-KEM-768 ciphertext),
  `EncryptedExtensions`, `Certificate` (leaf + any intermediate CAs; offline Root CA omitted per
  RFC 8446 §4.4.2 [1]), `CertificateVerify` (server signature over the handshake transcript), and
  `Finished`.

Notice the asymmetry measured in [pq-tls-lab](https://github.com/Danix29/pq-tls-lab) (Linux, OpenSSL
3.5.10, `X25519MLKEM768`):

| Configuration | ClientHello (B) | Server flight (B) | Wire segs (eff. MSS 1,448 B) | 100 ms RTT p50 |
|---|--:|--:|--:|--:|
| `ECDSA P-256` · `X25519` (leaf) | 212 | 756 | 1 | 205.3 ms |
| `ECDSA P-256` · `X25519MLKEM768` (leaf) | 1,388 | 1,844 | 2 | 206.1 ms |
| `ECDSA P-256` · `MLKEM1024` (leaf) | 1,740 | 2,294 | 2 (client: **2**) | 205.7 ms |
| `ML-DSA-65` · `X25519MLKEM768` (leaf) | 1,388 | 10,207 | 8 | 208.0 ms |
| **`ML-DSA-65` · `X25519MLKEM768` (+1 CA)** | 1,388 | **15,837** | **12** | **306.6 ms (+98.5 ms)** |
| **`ML-DSA-87` · `X25519MLKEM768` (+1 CA)** | 1,388 | **21,071** | **17** | **308.5 ms (+100.5 ms)** |

## 2. Two packet boundaries that bite before crypto CPU does

1. **`ClientHello` vs single-packet MTU:** under standard Ethernet IPv4 (`1,500 B` MTU → `1,460 B`
   MSS, or `1,448 B` with TCP timestamps), `X25519MLKEM768` (`1,388 B` OpenSSL / `1,399 B` `rustls`)
   barely fits in one segment — but exceeds the **IPv6 minimum-MTU MSS (`1,220 B`)** and many
   PPPoE/VPN paths. CNSA 2.0's `MLKEM1024` (`1,740 B`) and `SecP384r1MLKEM1024` (`1,837 B`) split
   into **2 TCP segments** even on IPv4 Ethernet, raising the chance of a tail-loss **1-second TCP
   RTO** (`p90 = 1,145.6 ms` at 60 ms / 1% loss in `pq-tls-lab`).
2. **Server flight vs `IW10` ([RFC 6928](https://www.rfc-editor.org/rfc/rfc6928)) [3]:** TCP starts
   each fresh connection with an initial congestion window of **10 MSS segments** (`14,600 B`
   without timestamps; `14,480 B` with timestamps). A single `ML-DSA-65` intermediate CA pushes the
   server flight to `15,837 B` (12 segments), forcing the server to pause after segment 10 and wait
   one **extra round trip** for the client's ACK (`+22.9 ms` at 25 ms RTT, `U = 0.0, p = 0.0088`;
   **`+98.5 ms` at 100 ms RTT**, `U = 0.0, p = 0.0090`; `+58.8 ms` at 60 ms / 1% loss, `p = 0.0001`).

## 3. Why RFC 8879 certificate compression does not save `ML-DSA`

TLS 1.3 certificate compression ([RFC 8879](https://www.rfc-editor.org/rfc/rfc8879)) [4] shrinks
classical X.509 chains nicely because ASN.1 metadata, DN strings, and OIDs repeat. Does it rescue
`ML-DSA-65 (+1 CA)` back below `IW10`?

Measured directly on OpenSSL 3.5.10 DER chains in
[`pq-tls-lab` (`scripts/cert_compression_check.py`)](https://github.com/Danix29/pq-tls-lab/blob/main/results/linux-openssl-3.5.10-compression.md):

| Chain scenario | DER bytes | Shannon entropy (bits/B) | `zlib-9` (savings) | `LZMA` (savings) | Est. flight w/ `zlib` | `IW10` (14,600 B) |
|---|--:|--:|--:|--:|--:|---|
| `ECDSA P-256 (+1 CA)` | 885 | 6.978 | 672 B (24.1%) | 716 B (19.1%) | 2,128 B | Fits |
| `Ed25519 (+1 CA)` | 757 | 6.851 | 576 B (23.9%) | 624 B (17.6%) | 2,024 B | Fits |
| `RSA-2048 (+1 CA)` | 1,677 | 7.583 | 1,489 B (11.2%) | 1,500 B (10.6%) | 3,129 B | Fits |
| **`ML-DSA-65 (+1 CA)`** | **11,135** | **7.976** | **10,953 B (1.6%)** | **11,084 B (0.5%)** | **15,646 B** | **Exceeds (+1,046 B)** |
| **`ML-DSA-87 (+1 CA)`** | **15,051** | **7.984** | **14,894 B (1.0%)** | **15,064 B (-0.1%)** | **20,905 B** | **Exceeds (+6,305 B)** |

The bottleneck is information-theoretic: packed ML-DSA public keys and signatures have nearly maximal
Shannon entropy (**~`7.98` of `8.00` bits/byte**). No general-purpose compressor (`zlib`, Brotli,
Zstd, or LZMA) can reclaim meaningful bytes from incompressible lattice material — and SLH-DSA
([FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)) [7] is worse still, with signatures starting
at `7,856 B` (`128s`) and reaching `49,856 B` (`256f`).

> [!NOTE]
> **My reading:** RFC 8879 certificate compression is still valuable for classical chains and
> cross-signing boilerplate, and *static* dictionaries can strip repeated DN/extension headers —
> but they cannot touch the `ML-DSA` key and signature bytes themselves. Solving `IW10` requires
> removing signatures from the handshake altogether.

## 4. Merkle Tree Certificates (MTC)

> [!WARNING]
> **Draft standard:** `draft-ietf-plants-merkle-tree-certs` is in IETF Working Group Last Call as
> of December 2026 [5] — wire encodings and operational profiles may still change before RFC
> publication.

Instead of signing every leaf certificate individually and sending intermediate CA certificates on
every handshake, **Merkle Tree Certificates (MTC)** batch millions of leaf entries inside a public,
append-only binary Merkle tree managed by a CA (cosigned by monitors/trust stores) [5]:

```mermaid
flowchart TD
    R["Signed Tree Head (CA root, cached by browsers)"]
    A["Internal SHA-256 node"]
    B["Sibling hash (sent in proof)"]
    C["Leaf hash (site public key + domain)"]
    D["Sibling leaf hash (sent in proof)"]
    R --> A
    R --> B
    A --> C
    A --> D
```

What goes on the wire per TLS handshake:

- **Proof size scales logarithmically:** proving inclusion among $N$ certificates requires only
  $h = \lceil \log_2 N \rceil$ sibling hashes of 32 bytes each (verified by
  [`scripts/verify_sizes.py`](../scripts/verify_sizes.py)):
  - $N = 2^{20}$ (~1 million certs) → $20 \times 32 = 640\text{ B}$ inclusion proof.
  - $N = 2^{24}$ (~16.8 million certs) → $24 \times 32 = 768\text{ B}$ inclusion proof.
- **Zero intermediate CA signatures on the wire:** the client already caches the CA's cosigned tree
  head (the MTC equivalent of a root update). Even with an `ML-DSA-65` leaf public key (`1,952 B`)
  and `CertificateVerify` signature (`3,309 B`), replacing a `5,547 B` intermediate CA + `3,309 B`
  leaf issuer signature with a `640–768 B` Merkle path pulls the total server flight comfortably back
  **under `IW10` (`14,600 B`)**.

### Operational trade-offs of MTC

| Advantage | Cost / limitation |
|---|---|
| Removes intermediate CA + issuer signature bytes from every handshake | Requires **online CA/log coupling** and periodic tree-head distribution to clients |
| Unifies transparency logging and issuance (CT-like auditability by construction) | Favors **short-lived certificates** (days rather than months), complicating offline/IoT devices |
| Keeps `ML-DSA` and even `SLH-DSA` root CAs practical for the web | Legacy devices without MTC cosigned roots need fallback X.509 chains (extra deployment complexity) |

## 5. Summary of mitigation levers

| Lever | Saves bytes on `ClientHello`? | Saves bytes on server flight? | Ready in OpenSSL 3.5 / browsers? |
|---|---:|---:|---|
| Hybrid `X25519MLKEM768` over `SecP384r1MLKEM1024` | Yes (`-449 B`) | Yes (`-545 B`) | Yes (RFC 10024 [2]) |
| Omit Root CA / keep chain depth = 1 | No | Yes (`-5.5 KB` vs +2 CAs) | Yes (RFC 8446 §4.4.2 [1]) |
| Mixed chain (`ML-DSA-65` leaf + `ECDSA` CA) | No | Yes (`-2.7 KB` vs self-signed leaf) | Transitional only (CA still quantum-vulnerable) |
| RFC 8879 `zlib` certificate compression | No | Minimal (`1.0–2.4%` on ML-DSA) | Yes, but does **not** beat `IW10` |
| **Merkle Tree Certificates (MTC)** | No | **Yes (~8 KB saved; back under `IW10`)** | Draft (WGLC Dec 2026 [5]) |

## Sources

1. E. Rescorla, *RFC 8446: The Transport Layer Security (TLS) Protocol Version 1.3*, IETF, August
   2018. https://www.rfc-editor.org/rfc/rfc8446
2. IETF, *RFC 10024: Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3*,
   August 2026. https://datatracker.ietf.org/doc/rfc10024/
3. J. Chu, N. Dukkipati, Y. Cheng, M. Mathis, *RFC 6928: Increasing TCP's Initial Window*, IETF,
   April 2013. https://www.rfc-editor.org/rfc/rfc6928
4. A. Ghedini, V. Vasiliev, *RFC 8879: TLS Certificate Compression*, IETF, December 2020.
   https://www.rfc-editor.org/rfc/rfc8879
5. IETF PLANTS WG, *Merkle Tree Certificates (`draft-ietf-plants-merkle-tree-certs`)*, Working
   Group Last Call, December 2026.
   https://datatracker.ietf.org/doc/draft-ietf-plants-merkle-tree-certs/
6. IETF TLS WG, *Use of ML-DSA in TLS 1.3 (`draft-ietf-tls-mldsa`)*, September 2026.
   https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/
7. NIST, *FIPS 205: Stateless Hash-Based Digital Signature Standard*, August 2024.
   https://csrc.nist.gov/pubs/fips/205/final
8. Cloudflare, *State of the post-quantum Internet*, 2024. https://blog.cloudflare.com/pq-2024/

---

← [05. HQC and assumption diversity](05-hqc-and-assumption-diversity.md) · [Index](../README.md) · Next: [07. Implementing constant-time ML-KEM in practice](07-constant-time-mlkem-in-practice.md) →
