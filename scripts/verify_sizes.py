#!/usr/bin/env python3
"""Verify FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA) sizes from parameter formulas
and cross-check wire deltas against sibling pq-tls-lab measurements when present.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class MLKEMParams:
    name: str
    n: int
    q: int
    k: int
    eta1: int
    eta2: int
    du: int
    dv: int
    ek_bytes: int
    dk_bytes: int
    ct_bytes: int
    ss_bytes: int


@dataclass(frozen=True)
class MLDSAParams:
    name: str
    n: int
    q: int
    d: int
    tau: int
    lam: int
    gamma1: int
    gamma2_div: int
    k: int
    ell: int
    eta: int
    beta: int
    omega: int
    pk_bytes: int
    sk_bytes: int
    sig_bytes: int


# NIST FIPS 203, Tables 2 and 3.
ML_KEM_SETS = (
    MLKEMParams("ML-KEM-512", 256, 3329, 2, 3, 2, 10, 4, 800, 1632, 768, 32),
    MLKEMParams("ML-KEM-768", 256, 3329, 3, 2, 2, 10, 4, 1184, 2400, 1088, 32),
    MLKEMParams("ML-KEM-1024", 256, 3329, 4, 2, 2, 11, 5, 1568, 3168, 1568, 32),
)

# NIST FIPS 204, Tables 1 and 2.
ML_DSA_SETS = (
    MLDSAParams("ML-DSA-44", 256, 8380417, 13, 39, 128, 1 << 17, 88, 4, 4, 2, 78, 80,
                1312, 2560, 2420),
    MLDSAParams("ML-DSA-65", 256, 8380417, 13, 49, 192, 1 << 19, 32, 6, 5, 4, 196, 55,
                1952, 4032, 3309),
    MLDSAParams("ML-DSA-87", 256, 8380417, 13, 60, 256, 1 << 19, 32, 8, 7, 2, 120, 75,
                2592, 4896, 4627),
)


def check_ml_kem(p: MLKEMParams) -> None:
    assert p.n == 256 and p.q == 3329
    # (q - 1) must be divisible by 256 for the incomplete 256-point NTT in FIPS 203.
    assert (p.q - 1) % 256 == 0
    ek = (12 * p.n // 8) * p.k + 32
    dk = (12 * p.n // 8) * p.k + ek + 32 + 32
    ct = (p.du * p.k + p.dv) * (p.n // 8)
    assert ek == p.ek_bytes, f"{p.name} ek: {ek} != {p.ek_bytes}"
    assert dk == p.dk_bytes, f"{p.name} dk: {dk} != {p.dk_bytes}"
    assert ct == p.ct_bytes, f"{p.name} ct: {ct} != {p.ct_bytes}"
    assert p.ss_bytes == 32
    print(f"OK  {p.name:11s}  ek={ek:4d} B  dk={dk:4d} B  ct={ct:4d} B  ss=32 B")


def check_ml_dsa(p: MLDSAParams) -> None:
    assert p.n == 256 and p.q == 8380417
    # (q - 1) must be divisible by 512 for the full 256-point NTT over Z_q in FIPS 204.
    assert (p.q - 1) % 512 == 0
    assert (p.q - 1) % p.gamma2_div == 0
    assert p.beta == p.tau * p.eta
    t1_bits = (p.q - 1).bit_length() - p.d
    s_bits = (2 * p.eta).bit_length()
    z_bits = (2 * p.gamma1 - 1).bit_length()
    pk = 32 + (t1_bits * p.n // 8) * p.k
    sk = 32 + 32 + 64 + ((p.k + p.ell) * s_bits + p.k * p.d) * (p.n // 8)
    sig = (p.lam // 4) + (z_bits * p.n // 8) * p.ell + (p.omega + p.k)
    assert pk == p.pk_bytes, f"{p.name} pk: {pk} != {p.pk_bytes}"
    assert sk == p.sk_bytes, f"{p.name} sk: {sk} != {p.sk_bytes}"
    assert sig == p.sig_bytes, f"{p.name} sig: {sig} != {p.sig_bytes}"
    print(f"OK  {p.name:11s}  pk={pk:4d} B  sk={sk:4d} B  sig={sig:4d} B  (beta={p.beta})")


def check_pq_tls_lab() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    lab_json = repo_root.parent / "pq-tls-lab" / "results" / "linux-openssl-3.5.10.json"
    if not lab_json.exists():
        print(f"SKIP pq-tls-lab cross-check ({lab_json} not found)")
        return
    data = json.loads(lab_json.read_text(encoding="utf-8"))
    by_key = {(r["signature"], r["group"]): r for r in data["results"]}

    # ClientHello: +1184 B (ML-KEM-768 ek) - 8 B (omitted ec_point_formats) = +1176 B.
    base = by_key[("ecdsa-p256", "X25519")]["handshake"]
    hyb = by_key[("ecdsa-p256", "X25519MLKEM768")]["handshake"]
    pure1024 = by_key[("ecdsa-p256", "MLKEM1024")]["handshake"]

    ch_delta_768 = hyb["sent"]["ClientHello"] - base["sent"]["ClientHello"]
    sh_delta_768 = hyb["received"]["ServerHello"] - base["received"]["ServerHello"]
    assert ch_delta_768 == 1184 - 8, f"X25519MLKEM768 CH delta: {ch_delta_768}"
    assert sh_delta_768 == 1088, f"X25519MLKEM768 SH delta: {sh_delta_768}"

    ch_delta_1024 = pure1024["sent"]["ClientHello"] - base["sent"]["ClientHello"]
    sh_delta_1024 = pure1024["received"]["ServerHello"] - base["received"]["ServerHello"]
    assert ch_delta_1024 == 1568 - 32 - 8, f"MLKEM1024 CH delta: {ch_delta_1024}"
    assert sh_delta_1024 == 1568 - 32, f"MLKEM1024 SH delta: {sh_delta_1024}"

    # TLS 1.3 CertificateVerify adds 4 B handshake header + 2 B scheme + 2 B sig len = +8 B.
    for lab_alg, p in (("mldsa44", ML_DSA_SETS[0]),
                       ("mldsa65", ML_DSA_SETS[1]),
                       ("mldsa87", ML_DSA_SETS[2])):
        row = by_key[(lab_alg, "X25519")]["handshake"]
        cv = row["received"]["CertificateVerify"]
        assert cv == p.sig_bytes + 8, f"{lab_alg} CertificateVerify: {cv} != {p.sig_bytes + 8}"
        print(f"OK  pq-tls-lab {lab_alg}: CertificateVerify={cv} B == sig({p.sig_bytes}) + 8 B")

    print(
        f"OK  pq-tls-lab deltas: X25519MLKEM768 CH={ch_delta_768:+d} SH={sh_delta_768:+d}; "
        f"MLKEM1024 CH={ch_delta_1024:+d} SH={sh_delta_1024:+d}"
    )


def check_mceliece_amortization() -> None:
    # Level 1 public key + N * ciphertext (FIPS 203 & NIST IR 8545 Tables 7–8).
    def crossover(pk_big: int, ct_small: int, pk_small: int, ct_big: int) -> int:
        exact = (pk_big - pk_small) / (ct_big - ct_small)
        return int(exact) + 1 if exact > int(exact) else int(exact)

    n_vs_mlkem512 = crossover(261120, 96, 800, 768)
    n_vs_hqc128 = crossover(261120, 96, 2249, 4497)
    assert n_vs_mlkem512 == 388, f"crossover vs ML-KEM-512: {n_vs_mlkem512}"
    assert n_vs_hqc128 == 59, f"crossover vs hqc-128: {n_vs_hqc128}"
    print(f"OK  McEliece-348864 crossover: N={n_vs_mlkem512} vs ML-KEM-512, N={n_vs_hqc128} vs hqc-128")


def main() -> int:
    for p in ML_KEM_SETS:
        check_ml_kem(p)
    for p in ML_DSA_SETS:
        check_ml_dsa(p)
    check_mceliece_amortization()
    check_pq_tls_lab()
    print("All checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
