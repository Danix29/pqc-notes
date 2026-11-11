<h1 align="center">pqc-notes</h1>

<p align="center">
  <strong>Post-quantum cryptography, studied from the primary sources.</strong><br>
  Where the standards stand, why the migration has a deadline, the mathematics behind the
  lattice schemes, and how implementations fail.
</p>

<p align="center">
  <img alt="Last verified 2026-11-11" src="https://img.shields.io/badge/last%20verified-2026--11--11-2ea043">
  <img alt="Sources: NIST, IETF, ePrint" src="https://img.shields.io/badge/sources-NIST%20%C2%B7%20IETF%20%C2%B7%20ePrint-555">
  <img alt="Notes: 1 of 5" src="https://img.shields.io/badge/notes-1%20of%205-1f6feb">
  <a href="LICENSE"><img alt="CC BY 4.0" src="https://img.shields.io/badge/license-CC%20BY%204.0-lightgrey"></a>
</p>

---

I am a Computer Engineering student at Universidad de Alcalá, learning post-quantum
cryptography. These are my study notes. Every factual claim links to a primary source, every
note carries the date its facts were last checked, and anything that is my own interpretation
is marked as such. Corrections are welcome as [issues](https://github.com/Danix29/pqc-notes/issues).

The measurements I cite come from my own lab,
**[pq-tls-lab](https://github.com/Danix29/pq-tls-lab)**, which measures TLS 1.3 handshakes with
ML-KEM and ML-DSA byte by byte.

## The notes

| # | Note | What you get from it | Status |
|:-:|---|---|:-:|
| 01 | **[Where PQC standardization stands](notes/01-standardization-status.md)** | The NIST standards and their status, the 9 signature candidates still in play, the US and EU deadlines, and the IETF documents that put PQC into TLS and X.509 | Done · verified 2026-11-11 |
| 02 | Harvest now, decrypt later, and crypto-agility | How to decide what to migrate first, and why systems must be able to swap algorithms | Planned |
| 03 | LWE and Module-LWE from first principles | The hard problem under ML-KEM and ML-DSA, built up from linear algebra | Planned |
| 04 | Side channels in ML-KEM and ML-DSA | KyberSlash, constant-time code, and what "a correct implementation" really requires | Planned |
| 05 | HQC and diversity of assumptions | Why NIST wants a second KEM that does not rely on lattices | Planned |

## The landscape in one picture

**What has been published** (all sourced in [note 01](notes/01-standardization-status.md)):

```mermaid
timeline
    2024 : FIPS 203 ML-KEM
         : FIPS 204 ML-DSA
         : FIPS 205 SLH-DSA
         : Signatures round 2 (14)
    2025 : HQC selected
         : EU PQC roadmap
         : SP 800-227 (KEMs)
         : RFC 9881 ML-DSA in X.509
    2026 : RFC 9935 ML-KEM in X.509
         : Signatures round 3 (9)
         : RFC 10024 hybrid TLS
         : NIST IR 8547 final
```

**What is coming:**

```mermaid
timeline
    2030 : NIST deprecates RSA/ECC after 2030
         : US high-impact systems use PQC key exchange
         : EU high-risk use cases migrated
    2031 : US high-impact systems use PQC signatures
    2035 : NIST disallows RSA/ECC after 2035
         : EU medium-risk use cases migrated
```

## At a glance: the algorithms

| Algorithm | Role | Hard problem | Status (Nov 2026) |
|---|---|---|---|
| **ML-KEM** (FIPS 203) | Key encapsulation | Module lattices | Final. ML-KEM-768 is NIST's recommended default |
| **ML-DSA** (FIPS 204) | Signature | Module lattices | Final |
| **SLH-DSA** (FIPS 205) | Signature | Hash functions (stateless) | Final |
| **LMS/HSS, XMSS** (SP 800-208) | Signature | Hash functions (stateful) | Approved |
| **FN-DSA** (FIPS 206) | Signature | NTRU lattices | Selected; standard not yet final |
| **HQC** | Key encapsulation | Error-correcting codes | Selected March 2025; FIPS in development |

Each row is sourced and explained in [note 01](notes/01-standardization-status.md).

## How I write these notes

1. **Primary sources first.** A blog post can point me somewhere, but the note cites the
   standard, the RFC or the paper.
2. **Absolute dates and a "last verified" stamp,** because this field changes month to month.
3. **Drafts, estimates and my own reading are labelled** as such in the text.
4. **Measured beats asserted.** When a claim can be measured, I measure it in
   [pq-tls-lab](https://github.com/Danix29/pq-tls-lab) and link the data.

## License

The text is under [CC BY 4.0](LICENSE): you can reuse it with attribution. Quotations from
standards remain under their own terms.
