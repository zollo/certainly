"""Tests for Chrome Root Store distrust detection and its grade impact (no network)."""
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from certainly.models import (
    CertificateInfo,
    CipherResult,
    DistrustedRoot,
    HostResult,
    ProtocolResult,
)
from certainly.scanner.distrust import _CHROME_CUTOFF, assess_distrust
from certainly.scanner.scoring import score_host

_OID = {
    "commonName": NameOID.COMMON_NAME,
    "organizationName": NameOID.ORGANIZATION_NAME,
    "organizationalUnitName": NameOID.ORGANIZATIONAL_UNIT_NAME,
}

# Distrusted root identities (as named in the Chrome 139 action).
NETLOCK = {"commonName": "NetLock Arany (Class Gold) Főtanúsítvány"}
EPKI = {
    "organizationName": "Chunghwa Telecom Co., Ltd.",
    "organizationalUnitName": "ePKI Root Certification Authority",
}
HIPKI = {
    "organizationName": "Chunghwa Telecom Co., Ltd.",
    "commonName": "HiPKI Root CA - G1",
}
AFTER = _CHROME_CUTOFF + timedelta(days=15)
BEFORE = _CHROME_CUTOFF - timedelta(days=60)


def _name(attrs: dict[str, str]) -> x509.Name:
    return x509.Name([x509.NameAttribute(_OID[k], v) for k, v in attrs.items()])


def _cert_der(subject: dict, issuer: dict, not_before: datetime) -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(subject))
        .issuer_name(_name(issuer))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_before + timedelta(days=365))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


# --------------------------------------------------------------------------- #
# Chain matching
# --------------------------------------------------------------------------- #
def test_leaf_issued_by_distrusted_root_matches_via_issuer():
    # Server sends only the leaf; it is issued by the distrusted root.
    leaf = _cert_der({"commonName": "example.com"}, NETLOCK, AFTER)
    d = assess_distrust(leaf, [])
    assert d is not None
    assert d.ca_owner == "NETLOCK"
    assert d.matched_on == "issuer"
    assert d.leaf_after_cutoff is True


def test_root_present_in_chain_matches_via_subject():
    leaf = _cert_der({"commonName": "example.com"}, EPKI, BEFORE)
    root = _cert_der(EPKI, EPKI, BEFORE)  # self-signed distrusted root
    d = assess_distrust(leaf, [root])
    assert d is not None
    assert d.ca_owner == "Chunghwa Telecom"
    assert d.root_name == "ePKI Root Certification Authority"
    assert d.matched_on == "root-in-chain"


def test_hipki_matches():
    leaf = _cert_der({"commonName": "example.com"}, HIPKI, AFTER)
    d = assess_distrust(leaf, [])
    assert d is not None and d.root_name == "HiPKI Root CA - G1"


def test_before_cutoff_is_grandfathered():
    leaf = _cert_der({"commonName": "example.com"}, NETLOCK, BEFORE)
    d = assess_distrust(leaf, [])
    assert d is not None
    assert d.leaf_after_cutoff is False


def test_trusted_chain_is_not_flagged():
    leaf = _cert_der(
        {"commonName": "example.com"},
        {"commonName": "R10", "organizationName": "Let's Encrypt"},
        AFTER,
    )
    assert assess_distrust(leaf, []) is None


def test_no_certificates_returns_none():
    assert assess_distrust(None, []) is None


def test_unparseable_leaf_is_dated_conservatively():
    # A malformed leaf plus a chain-present distrusted root: the leaf must not be
    # dated from the intermediate (which would wrongly grandfather it). With no
    # leaf date, the cutoff is applied conservatively (treated as affected).
    root = _cert_der(NETLOCK, NETLOCK, BEFORE)
    d = assess_distrust(b"\x00not-a-cert", [root])
    assert d is not None
    assert d.leaf_not_before is None
    assert d.leaf_after_cutoff is True


def test_distrust_finding_emitted_without_leaf_certificate():
    # ca_distrust is set but the leaf failed to parse (host.certificate is None):
    # the distrust finding must still be emitted (it was gated behind the cert
    # component's early return before).
    host = _modern_host()
    host.certificate = None
    host.ca_distrust = _distrust(after=True)
    score_host(host)
    assert host.grade == "F"
    assert "Distrusted by Chrome" in {f.title for f in host.findings}


# --------------------------------------------------------------------------- #
# Grade impact
# --------------------------------------------------------------------------- #
def _distrust(after: bool) -> DistrustedRoot:
    return DistrustedRoot(
        ca_owner="NETLOCK",
        root_name="NetLock Arany (Class Gold) Főtanúsítvány",
        program="Chrome Root Store",
        browser="Chrome",
        effective_date=_CHROME_CUTOFF,
        reference_url="https://blog.google/security/keeping-https-connections-safe-in-chrome/",
        leaf_not_before=AFTER if after else BEFORE,
        leaf_after_cutoff=after,
        matched_on="issuer",
    )


def _modern_host() -> HostResult:
    now = datetime.now(UTC)
    cert = CertificateInfo(
        subject="example.com", subject_alt_names=["example.com"], issuer="CA",
        serial_number="AB", not_before=now - timedelta(days=10),
        not_after=now + timedelta(days=200), days_until_expiry=200,
        is_expired=False, is_not_yet_valid=False, is_self_signed=False,
        signature_algorithm="sha256WithRSAEncryption", key_type="RSA", key_bits=2048,
        sha256_fingerprint="AA:BB", version="v3", hostname_matches=True,
    )
    return HostResult(
        target="example.com", hostname="example.com", port=443, reachable=True,
        protocols=[
            ProtocolResult(name=n, supported=n in {"TLSv1.2", "TLSv1.3"},
                           secure=n in {"TLSv1.2", "TLSv1.3"})
            for n in ["SSLv3", "TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"]
        ],
        ciphers=[CipherResult(name="TLS_AES_256_GCM_SHA384", protocol="TLSv1.3",
                              bits=256, forward_secrecy=True, strong=True, aead=True)],
        forward_secrecy=True, certificate=cert, supports_tls13=True,
        hsts=True, hsts_max_age=63072000,
    )


def test_distrust_after_cutoff_gates_grade_to_f():
    host = _modern_host()
    host.ca_distrust = _distrust(after=True)
    score_host(host)
    assert host.grade == "F"
    assert host.score <= 20
    f = next(f for f in host.findings if f.title == "Distrusted by Chrome")
    assert f.severity == "critical"
    # The misleading "valid certificate" good note must be suppressed.
    assert "Valid certificate" not in {f.title for f in host.findings}


def test_distrust_before_cutoff_warns_and_caps_below_a_plus():
    host = _modern_host()
    host.ca_distrust = _distrust(after=False)
    score_host(host)
    # Still validates today, so not an F, but capped below the top grade.
    assert host.grade == "A"
    assert host.score <= 80
    f = next(f for f in host.findings
             if f.title == "CA being removed from Chrome's trust store")
    assert f.severity == "medium"


def test_no_distrust_leaves_grade_untouched():
    host = _modern_host()
    score_host(host)
    assert host.grade == "A+"
    assert not any("distrust" in f.title.lower() or "trust store" in f.title.lower()
                   for f in host.findings)
