"""Tests for the scoring engine (no network)."""
from datetime import UTC, datetime, timedelta

from certainly.models import (
    CertificateInfo,
    CipherResult,
    HostResult,
    KeyExchangeGroup,
    ProtocolResult,
)
from certainly.scanner.scoring import score_host


def _cert(**overrides) -> CertificateInfo:
    now = datetime.now(UTC)
    defaults = dict(
        subject="example.com",
        subject_alt_names=["example.com", "www.example.com"],
        issuer="Example CA",
        serial_number="ABCD",
        not_before=now - timedelta(days=10),
        not_after=now + timedelta(days=200),
        days_until_expiry=200,
        is_expired=False,
        is_not_yet_valid=False,
        is_self_signed=False,
        signature_algorithm="sha256WithRSAEncryption",
        key_type="RSA",
        key_bits=2048,
        sha256_fingerprint="AA:BB",
        version="v3",
        hostname_matches=True,
        weak_signature=False,
    )
    defaults.update(overrides)
    return CertificateInfo(**defaults)


def _protocols(names_supported):
    all_protos = ["SSLv3", "TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"]
    secure = {"TLSv1.2", "TLSv1.3"}
    return [
        ProtocolResult(name=n, supported=n in names_supported, secure=n in secure)
        for n in all_protos
    ]


def _modern_host() -> HostResult:
    return HostResult(
        target="example.com", hostname="example.com", port=443, reachable=True,
        protocols=_protocols({"TLSv1.2", "TLSv1.3"}),
        ciphers=[
            CipherResult(name="TLS_AES_256_GCM_SHA384", protocol="TLSv1.3",
                         bits=256, forward_secrecy=True, strong=True, aead=True),
            CipherResult(name="ECDHE-RSA-AES128-GCM-SHA256", protocol="TLSv1.2",
                         bits=128, forward_secrecy=True, strong=True, aead=True),
        ],
        forward_secrecy=True,
        certificate=_cert(),
        supports_tls13=True,
    )


def test_modern_config_scores_high():
    host = _modern_host()
    host.hsts = True
    host.hsts_max_age = 63072000
    score_host(host)
    assert host.score >= 90
    assert host.grade in {"A", "A+"}


def test_hsts_required_for_a_plus():
    host = _modern_host()
    host.hsts = False
    score_host(host)
    # Even with a perfect config, no HSTS means at most A.
    assert host.grade != "A+"


def test_expired_certificate_fails():
    host = _modern_host()
    host.certificate = _cert(
        is_expired=True,
        not_after=datetime.now(UTC) - timedelta(days=1),
        days_until_expiry=-1,
    )
    score_host(host)
    assert host.grade == "F"
    assert host.score <= 20


def test_hostname_mismatch_fails():
    host = _modern_host()
    host.certificate = _cert(hostname_matches=False)
    score_host(host)
    assert host.grade == "F"


def test_self_signed_fails():
    host = _modern_host()
    host.certificate = _cert(is_self_signed=True)
    score_host(host)
    assert host.grade == "F"


def test_sslv3_and_weak_cipher_caps_score():
    host = HostResult(
        target="old.example", hostname="old.example", port=443, reachable=True,
        protocols=_protocols({"SSLv3", "TLSv1.0", "TLSv1.2"}),
        ciphers=[
            CipherResult(name="RC4-MD5", protocol="TLSv1.0", bits=128,
                         forward_secrecy=False, strong=False, aead=False),
            CipherResult(name="AES256-SHA", protocol="TLSv1.2", bits=256,
                         forward_secrecy=False, strong=True, aead=False),
        ],
        forward_secrecy=False,
        certificate=_cert(),
    )
    score_host(host)
    # SSLv3 + weak cipher + no FS should force a poor grade.
    assert host.score <= 50
    titles = {f.title for f in host.findings}
    assert "SSLv3 supported" in titles


def test_unreachable_host_scores_zero_and_f():
    host = HostResult(
        target="nope.invalid", hostname="nope.invalid", port=443,
        reachable=False, error="DNS resolution failed",
    )
    score_host(host)
    assert host.score == 0
    assert host.grade == "F"


def test_breakdown_is_populated():
    host = _modern_host()
    score_host(host)
    assert host.breakdown is not None
    assert 0 <= host.breakdown.protocol_support <= 100
    assert 0 <= host.breakdown.cipher_strength <= 100


# --- OCSP revocation status integrates with the grade -----------------------

def test_revoked_ocsp_gates_grade_to_f():
    # A validated "revoked" status must force a failing grade with a critical
    # finding, even on an otherwise perfect modern configuration.
    host = _modern_host()
    host.hsts = True
    host.certificate = _cert(ocsp_status="revoked")
    score_host(host)
    assert host.grade == "F"
    assert host.score <= 20
    titles = {f.title for f in host.findings}
    assert "Certificate revoked" in titles
    revoked = next(f for f in host.findings if f.title == "Certificate revoked")
    assert revoked.severity == "critical"


def test_good_ocsp_adds_positive_finding_without_penalty():
    host = _modern_host()
    host.hsts = True
    host.hsts_max_age = 63072000
    host.certificate = _cert(ocsp_status="good")
    score_host(host)
    # "good" is informational only — it must not lower an A/A+ config.
    assert host.grade in {"A", "A+"}
    assert host.score >= 90
    good = next((f for f in host.findings if f.title == "Not revoked (OCSP)"), None)
    assert good is not None and good.severity == "good"
    assert "Certificate revoked" not in {f.title for f in host.findings}


def test_unavailable_ocsp_is_silent():
    host = _modern_host()
    host.hsts = True
    host.certificate = _cert(ocsp_status="unavailable")
    score_host(host)
    titles = {f.title for f in host.findings}
    assert "Certificate revoked" not in titles
    assert "Not revoked (OCSP)" not in titles


# --- Post-quantum key-exchange findings (informational, no score impact) -----

def _group(name, code, kind, pq, preferred=False):
    return KeyExchangeGroup(name=name, code=code, kind=kind, post_quantum=pq,
                            preferred=preferred)


def test_negotiated_pq_kex_is_a_good_finding():
    host = _modern_host()
    host.hsts = True
    host.hsts_max_age = 63072000
    host.kex_groups_checked = True
    host.supports_pq_kex = True
    host.negotiated_pq_kex = True
    host.preferred_kex_group = "X25519MLKEM768"
    host.key_exchange_groups = [
        _group("X25519MLKEM768", 0x11EC, "hybrid", True, preferred=True),
        _group("x25519", 0x001D, "classical", False),
    ]
    score_host(host)
    f = next(f for f in host.findings if f.title == "Post-quantum key exchange negotiated")
    assert f.severity == "good"
    # Informational: it must not lower an otherwise top-grade config.
    assert host.grade in {"A", "A+"}


def test_available_but_not_preferred_pq_is_info():
    host = _modern_host()
    host.kex_groups_checked = True
    host.supports_pq_kex = True
    host.negotiated_pq_kex = False
    host.preferred_kex_group = "x25519"
    host.key_exchange_groups = [
        _group("x25519", 0x001D, "classical", False, preferred=True),
        _group("X25519MLKEM768", 0x11EC, "hybrid", True),
    ]
    score_host(host)
    f = next(f for f in host.findings if f.title == "Post-quantum key exchange available")
    assert f.severity == "info"


def test_classical_only_kex_reports_harvest_now_risk():
    host = _modern_host()
    host.kex_groups_checked = True
    host.preferred_kex_group = "x25519"
    host.key_exchange_groups = [_group("x25519", 0x001D, "classical", False, preferred=True)]
    score_host(host)
    f = next(f for f in host.findings if f.title == "No post-quantum key exchange")
    assert f.severity == "info"
    assert "harvest-now" in f.detail.lower()


def test_no_kex_finding_when_not_probed():
    host = _modern_host()  # kex_groups_checked defaults False
    score_host(host)
    assert not any("post-quantum key exchange" in f.title.lower() for f in host.findings)


def test_no_kex_claim_when_checked_but_nothing_detected():
    # TLS 1.3 present but the raw probe detected no groups (e.g. dropped en
    # route): must not assert "classical only" / harvest-now exposure.
    host = _modern_host()
    host.kex_groups_checked = True
    host.key_exchange_groups = []
    score_host(host)
    assert not any("key exchange" in f.title.lower() for f in host.findings)


def test_obsolete_only_pq_is_flagged_deprecated_not_available():
    host = _modern_host()
    host.kex_groups_checked = True
    host.supports_pq_kex = True
    host.key_exchange_groups = [
        KeyExchangeGroup(name="X25519Kyber768Draft00", code=0x6399, kind="hybrid",
                         post_quantum=True, obsolete=True),
        _group("x25519", 0x001D, "classical", False, preferred=True),
    ]
    host.preferred_kex_group = "x25519"
    score_host(host)
    titles = {f.title for f in host.findings}
    assert "Deprecated post-quantum key exchange" in titles
    assert "Post-quantum key exchange available" not in titles
