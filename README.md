# pqc-notes

Study notes on post-quantum cryptography (PQC): where the standards stand, why the migration
is urgent, the mathematics behind the lattice schemes, and how implementations fail.

I am a Computer Engineering student at Universidad de Alcalá learning this field. These notes
are how I study it: every factual claim links to a primary source (NIST, IETF, ePrint, official
documentation), and each note says when its facts were last checked. If you find a mistake,
please open an issue.

The measurements I mention come from my own lab,
[pq-tls-lab](https://github.com/Danix29/pq-tls-lab), which measures TLS 1.3 handshakes with
ML-KEM and ML-DSA.

## Notes

| # | Note | Status | Last verified |
|---|---|---|---|
| 01 | [Where PQC standardization stands](notes/01-standardization-status.md) | Done | 2026-11-11 |
| 02 | Harvest now, decrypt later, and crypto-agility | Planned | |
| 03 | LWE and Module-LWE from first principles | Planned | |
| 04 | Side channels in ML-KEM and ML-DSA implementations (KyberSlash, constant time) | Planned | |
| 05 | HQC and why a second KEM from different assumptions | Planned | |

## Rules I follow

- Primary sources first. A blog post can point me to something, but the note cites the standard,
  the RFC or the paper.
- Dates are absolute and every note has a "last verified" date, because this field moves fast.
- If something is a draft, an estimate or my own interpretation, the note says so.

## License

Text under [CC BY 4.0](LICENSE). Quotations from standards remain under their own terms.
