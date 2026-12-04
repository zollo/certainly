"""Tests for per-chain-certificate analysis and the Chrome P-256 CA-key finding.

All offline: certificates are synthesised with ``cryptography``; the scorer is
driven directly on constructed results (no network).
"""
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from certainly.models import CertificateInfo, CipherResult, HostResult, ProtocolResult
from certainly.scanner.certificate import classify_chain, parse_certificate
from certainly.scanner.scoring import score_host
from certainly.scanner.tls import _normalize_chain


# --------------------------------------------------------------------------- #
# Peer-chain normalisation (fetch_chain helper)
# --------------------------------------------------------------------------- #
def test_normalize_chain_accepts_der_bytes():
    # Current CPython's get_unverified_chain() yields DER bytes directly.
    assert _normalize_chain([b"der-a", b"der-b"]) == [b"der-a", b"der-b"]


def test_normalize_chain_accepts_certificate_objects():
    # Older builds returned objects exposing public_bytes(); both must work.
    class _FakeCert:
        def __init__(self, der):
            self._der = der

        def public_bytes(self, _encoding):
            return self._der

    assert _normalize_chain([_FakeCert(b"x"), _FakeCert(b"y")]) == [b"x", b"y"]


def test_normalize_chain_empty_or_none():
    assert _normalize_chain(None) == []
    assert _normalize_chain([]) == []


# --------------------------------------------------------------------------- #
# Certificate parsing: EC curve + CA flag
# --------------------------------------------------------------------------- #
def _cert_der(cn, *, curve=None, rsa_bits=None, ca=False, self_signed=True):
    if curve is not None:
        key = ec.generate_private_key(curve)
    else:
        key = rsa.generate_private_key(public_exponent=65537, key_size=rsa_bits or 2048)
    now = datetime.now(UTC)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    issuer = name if self_signed else x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "Issuing CA")]
    )
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=90))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    return builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


def test_parse_records_ec_curve_and_ca_flag():
    der = _cert_der("leaf.example.com", curve=ec.SECP256R1())
    leaf = parse_certificate(der, "leaf.example.com")
    assert leaf.key_type == "EC (secp256r1)"
    assert leaf.key_curve == "secp256r1"
    assert leaf.is_ca is False

    ca = parse_certificate(_cert_der("Example CA", curve=ec.SECP384R1(), ca=True), "x")
    assert ca.key_curve == "secp384r1"
    assert ca.is_ca is True


def test_parse_rsa_has_no_curve():
    info = parse_certificate(_cert_der("rsa.example.com", rsa_bits=2048), "rsa.example.com")
    assert info.key_curve is None


# --------------------------------------------------------------------------- #
# Chain role classification
# --------------------------------------------------------------------------- #
def _info(subject, *, self_signed=False, ca=False):
    now = datetime.now(UTC)
    return CertificateInfo(
        subject=subject, issuer="Issuer", serial_number="AB",
        not_before=now - timedelta(days=1), not_after=now + timedelta(days=90),
        days_until_expiry=90, is_expired=False, is_not_yet_valid=False,
        is_self_signed=self_signed, signature_algorithm="sha256WithRSAEncryption",
        key_type="RSA", key_bits=2048, sha256_fingerprint="AA", version="v3",
        hostname_matches=True, is_ca=ca,
    )


def test_classify_chain_assigns_roles():
    chain = [
        _info("leaf"),
        _info("Intermediate CA", ca=True),
        _info("Root CA", self_signed=True, ca=True),
    ]
    classify_chain(chain)
    assert [c.chain_role for c in chain] == ["leaf", "intermediate", "root"]


def test_classify_chain_leaf_only():
    chain = [_info("leaf")]
    classify_chain(chain)
    assert chain[0].chain_role == "leaf"


def test_classify_chain_empty_is_noop():
    classify_chain([])  # must not raise


def _named_cert_der(subject_cn, issuer_cn, *, ca):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn)]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=90))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.DER)
    )


def test_classify_chain_on_real_parsed_pipeline():
    # Mirror analyzer.analyze_target's chain construction: get_unverified_chain()
    # returns the peer chain leaf-first, so certificate_chain = [leaf, …, root].
    # Parse real DER (not hand-built CertificateInfo) and classify, so the
    # leaf/intermediate/root labelling and is_ca are exercised end to end.
    leaf = _named_cert_der("leaf.example.com", "Issuing CA", ca=False)
    intermediate = _named_cert_der("Issuing CA", "Root CA", ca=True)
    root = _named_cert_der("Root CA", "Root CA", ca=True)  # self-signed

    chain = [parse_certificate(der, "leaf.example.com")
             for der in (leaf, intermediate, root)]
    classify_chain(chain)

    assert [c.chain_role for c in chain] == ["leaf", "intermediate", "root"]
    assert [c.is_ca for c in chain] == [False, True, True]
    assert chain[2].is_self_signed is True


# --------------------------------------------------------------------------- #
# Chrome P-256 CA-key finding + grade impact
# --------------------------------------------------------------------------- #
def _ec_info(subject, curve, *, ca, key_curve="unset"):
    now = datetime.now(UTC)
    kwargs = dict(
        subject=subject, issuer="Issuer", serial_number="AB",
        not_before=now - timedelta(days=1), not_after=now + timedelta(days=90),
        days_until_expiry=90, is_expired=False, is_not_yet_valid=False,
        is_self_signed=False, signature_algorithm="ecdsa-with-SHA256",
        key_type=f"EC ({curve})", key_bits=256, sha256_fingerprint="AA",
        version="v3", hostname_matches=True, is_ca=ca,
    )
    if key_curve != "unset":
        kwargs["key_curve"] = key_curve
    else:
        kwargs["key_curve"] = curve
    return CertificateInfo(**kwargs)


def _modern_host(chain):
    now = datetime.now(UTC)
    leaf = CertificateInfo(
        subject="example.com", subject_alt_names=["example.com"], issuer="CA",
        serial_number="AB", not_before=now - timedelta(days=1),
        not_after=now + timedelta(days=90), days_until_expiry=90,
        is_expired=False, is_not_yet_valid=False, is_self_signed=False,
        signature_algorithm="ecdsa-with-SHA256", key_type="EC (secp256r1)",
        key_bits=256, key_curve="secp256r1", sha256_fingerprint="AA",
        version="v3", hostname_matches=True, chain_role="leaf",
    )
    return HostResult(
        target="example.com", hostname="example.com", port=443, reachable=True,
        protocols=[
            ProtocolResult(name="TLSv1.2", supported=True, secure=True),
            ProtocolResult(name="TLSv1.3", supported=True, secure=True),
        ],
        ciphers=[CipherResult(name="TLS_AES_256_GCM_SHA384", protocol="TLSv1.3",
                              bits=256, forward_secrecy=True, strong=True, aead=True)],
        forward_secrecy=True, certificate=leaf, certificate_chain=[leaf, *chain],
        supports_tls13=True, hsts=True, hsts_max_age=63072000,
    )


def test_p256_ca_key_warns_and_caps_at_a():
    host = _modern_host([_ec_info("Intermediate CA", "secp256r1", ca=True)])
    score_host(host)
    f = next(f for f in host.findings if "P-256" in f.title)
    assert f.severity == "medium"
    assert "2027-03-15" in f.detail
    # Valid today, so not an F, but a P-256 CA caps below the top grade.
    assert host.grade == "A"
    assert host.score <= 80


def test_leaf_p256_key_is_not_flagged():
    # The leaf's own P-256 key is out of scope; with only an RSA CA there is no
    # finding and the grade is untouched.
    host = _modern_host([
        CertificateInfo(
            subject="Intermediate CA", issuer="Root", serial_number="CD",
            not_before=datetime.now(UTC) - timedelta(days=1),
            not_after=datetime.now(UTC) + timedelta(days=90), days_until_expiry=90,
            is_expired=False, is_not_yet_valid=False, is_self_signed=False,
            signature_algorithm="sha256WithRSAEncryption", key_type="RSA",
            key_bits=2048, sha256_fingerprint="BB", version="v3",
            hostname_matches=False, is_ca=True, chain_role="intermediate",
        )
    ])
    score_host(host)
    assert not any("P-256" in f.title for f in host.findings)
    assert host.grade == "A+"


def test_p384_ca_key_is_not_flagged():
    host = _modern_host([_ec_info("Intermediate CA", "secp384r1", ca=True)])
    score_host(host)
    assert not any("P-256" in f.title for f in host.findings)
    assert host.grade == "A+"


def test_p256_detection_falls_back_to_key_type_for_legacy_payloads():
    # A result captured before key_curve existed only carries the key_type string.
    host = _modern_host([_ec_info("Intermediate CA", "secp256r1", ca=True, key_curve=None)])
    score_host(host)
    assert any("P-256" in f.title for f in host.findings)
