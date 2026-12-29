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


@dataclass(frozen=True)
class SLHDSAParams:
    name: str
    n: int
    h: int
    d: int
    a: int
    k: int
    pk_bytes: int
    sk_bytes: int
    sig_bytes: int


# NIST FIPS 205, Table 2 (SHA2 and SHAKE share identical byte lengths).
SLH_DSA_SETS = (
    SLHDSAParams("SLH-DSA-128s", 16, 63, 7, 12, 14, 32, 64, 7856),
    SLHDSAParams("SLH-DSA-128f", 16, 66, 22, 6, 33, 32, 64, 17088),
    SLHDSAParams("SLH-DSA-192s", 24, 63, 7, 14, 17, 48, 96, 16224),
    SLHDSAParams("SLH-DSA-192f", 24, 66, 22, 8, 33, 48, 96, 35664),
    SLHDSAParams("SLH-DSA-256s", 32, 64, 8, 14, 22, 64, 128, 29792),
    SLHDSAParams("SLH-DSA-256f", 32, 68, 17, 9, 35, 64, 128, 49856),
)


def check_slh_dsa(p: SLHDSAParams) -> None:
    wots_len = 2 * p.n + 3  # w = 16 -> ceil(8n/4) = 2n, plus 3 checksum digits
    pk = 2 * p.n
    sk = 4 * p.n
    sig = p.n * (1 + p.k * (1 + p.a) + p.h + p.d * wots_len)
    assert pk == p.pk_bytes, f"{p.name} pk: {pk} != {p.pk_bytes}"
    assert sk == p.sk_bytes, f"{p.name} sk: {sk} != {p.sk_bytes}"
    assert sig == p.sig_bytes, f"{p.name} sig: {sig} != {p.sig_bytes}"
    print(f"OK  {p.name:12s} pk={pk:2d} B  sk={sk:3d} B  sig={sig:5d} B")


def check_ntt_roots() -> None:
    # FIPS 203: zeta = 17 is a primitive 256th root of unity mod 3329 (17^128 == -1 mod 3329).
    assert pow(17, 128, 3329) == 3328
    assert pow(17, 256, 3329) == 1
    # FIPS 204: zeta = 1753 is a primitive 512th root of unity mod 8380417 (1753^256 == -1).
    assert pow(1753, 256, 8380417) == 8380416
    assert pow(1753, 512, 8380417) == 1
    print("OK  NTT roots: 17^128 == -1 (mod 3329), 1753^256 == -1 (mod 8380417)")


def check_mtc_proof_sizes() -> None:
    for exp, expected in ((20, 640), (24, 768)):
        proof_b = exp * 32
        assert proof_b == expected
        print(f"OK  MTC proof (N=2^{exp}): {proof_b} B")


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


def check_pq_tls_lab_chains_and_wan() -> None:
    lab_res = Path(__file__).resolve().parent.parent.parent / "pq-tls-lab" / "results"
    chains_json = lab_res / "linux-openssl-3.5.10-chains.json"
    wan_json = lab_res / "linux-openssl-3.5.10-wan.json"
    if chains_json.exists():
        cdata = json.loads(chains_json.read_text(encoding="utf-8"))
        by_lbl = {r["label"]: r for r in cdata["results"]}
        ca1 = by_lbl["ML-DSA-65 (+1 CA)"]
        assert ca1["exceeds_iw10"] is True
        assert ca1["handshake"]["bytes_read"] == 15837
        print("OK  pq-tls-lab chains: ML-DSA-65 (+1 CA) = 15,837 B (> IW10)")
    if wan_json.exists():
        wdata = json.loads(wan_json.read_text(encoding="utf-8"))
        wby_lbl = {r["label"]: r for r in wdata["results"]}
        leaf_ta = wby_lbl["ML-DSA-65 · X25519MLKEM768 (leaf)"]["profiles"]["transatlantic_100ms"][
            "p50_ms"
        ]
        ca1_ta = wby_lbl["ML-DSA-65 · X25519MLKEM768 (+1 CA)"]["profiles"]["transatlantic_100ms"][
            "p50_ms"
        ]
        assert round(ca1_ta - leaf_ta, 1) == 98.5
        print(f"OK  pq-tls-lab WAN 100 ms: {leaf_ta:.1f} -> {ca1_ta:.1f} ms (+98.5 ms)")


def check_barrett_compress() -> None:
    # Exact Barrett multiplier M = ceil(2^36 / 3329) = 20_642_679 (zero division instructions).
    q = 3329
    m = 20_642_679
    shift = 36
    for d in (1, 4, 5, 10, 11):
        mask = (1 << d) - 1
        for x in range(q):
            exact = (((x << d) + q // 2) // q) & mask
            barrett = ((((x << d) + q // 2) * m) >> shift) & mask
            assert barrett == exact, f"Barrett Compress_d mismatch d={d} x={x}: {barrett} != {exact}"
    print("OK  Barrett Compress_d (M=20,642,679, >>36): exact on all x in 0..3328, d in {1,4,5,10,11}")


def check_mlkem_ct_lab_acvp() -> None:
    acvp_json = (
        Path(__file__).resolve().parent.parent.parent
        / "mlkem-ct-lab"
        / "results"
        / "nist-acvp-fips203.json"
    )
    if not acvp_json.exists():
        print(f"SKIP mlkem-ct-lab ACVP cross-check ({acvp_json} not found)")
        return
    data = json.loads(acvp_json.read_text(encoding="utf-8"))
    passed = int(data["total_passed"])
    total = int(data["total_vectors"])
    assert passed == total == 240, f"ACVP mismatch: {passed}/{total}"
    print(f"OK  mlkem-ct-lab NIST ACVP FIPS 203: {passed}/{total} PASS")


def main() -> int:
    for p in ML_KEM_SETS:
        check_ml_kem(p)
    for p in ML_DSA_SETS:
        check_ml_dsa(p)
    for s in SLH_DSA_SETS:
        check_slh_dsa(s)
    check_ntt_roots()
    check_barrett_compress()
    check_mtc_proof_sizes()
    check_mceliece_amortization()
    check_pq_tls_lab()
    check_pq_tls_lab_chains_and_wan()
    check_mlkem_ct_lab_acvp()
    print("All checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
