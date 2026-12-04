"""Detection of chains anchored to a CA a browser root program is distrusting.

Browser root programs periodically remove trust from a CA owner. The first such
action Certainly tracks is the Chrome Root Store's removal of **Chunghwa Telecom**
and **NETLOCK**: beginning with Chrome 139, Chrome no longer trusts TLS
server-authentication certificates that chain to the affected roots when the
certificate's earliest Signed Certificate Timestamp (SCT) is dated after
2025-07-31 23:59:59 UTC. Certificates issued on or before that moment keep
validating for now but have to be migrated.

References:
- https://blog.google/security/keeping-https-connections-safe-in-chrome/
- https://g.co/chrome/root-policy

Detection is by **root identity** — the distinguished-name attributes of the
affected root, matched against:

* the *subject* of any certificate in the presented chain (catches the root
  itself when the server sends it), and
* the *issuer* of any certificate in the chain (catches the intermediate the
  root signed, which servers almost always present even when they omit the
  root).

This mirrors how Chrome specifies the constraint (per root) and needs no
constantly-updated intermediate list. The leaf's ``notBefore`` is used as a
conservative proxy for the SCT date: Certainly counts embedded SCTs but does not
parse their timestamps, and ``notBefore`` is at or before the SCT time for a
normally issued certificate.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime

from cryptography import x509

from ..models import DistrustedRoot

# Cutoff shared by the Chrome 139 action: certificates whose earliest SCT (here
# proxied by notBefore) is *after* this instant are no longer trusted.
_CHROME_CUTOFF = datetime(2025, 7, 31, 23, 59, 59, tzinfo=UTC)
_CHROME_PROGRAM = "Chrome Root Store"
_CHROME_BROWSER = "Chrome"
_CHROME_REFERENCE = "https://blog.google/security/keeping-https-connections-safe-in-chrome/"


@dataclass(frozen=True)
class _Root:
    """A distrusted root and the name attributes that identify it."""

    ca_owner: str
    root_name: str
    program: str
    browser: str
    effective_date: datetime
    reference_url: str
    # All of these ``(attribute, value)`` pairs must be present in a Name for it
    # to match. Attribute keys are cryptography's canonical short names
    # (``commonName``, ``organizationName``, ``organizationalUnitName``, ...).
    match: dict[str, str]


# The roots named in the Chrome 139 distrust action. Chunghwa Telecom's ePKI
# root is identified by its organisational unit (it carries no commonName).
_DISTRUSTED_ROOTS: tuple[_Root, ...] = (
    _Root(
        ca_owner="Chunghwa Telecom",
        root_name="ePKI Root Certification Authority",
        program=_CHROME_PROGRAM,
        browser=_CHROME_BROWSER,
        effective_date=_CHROME_CUTOFF,
        reference_url=_CHROME_REFERENCE,
        match={
            "organizationName": "Chunghwa Telecom Co., Ltd.",
            "organizationalUnitName": "ePKI Root Certification Authority",
        },
    ),
    _Root(
        ca_owner="Chunghwa Telecom",
        root_name="HiPKI Root CA - G1",
        program=_CHROME_PROGRAM,
        browser=_CHROME_BROWSER,
        effective_date=_CHROME_CUTOFF,
        reference_url=_CHROME_REFERENCE,
        match={
            "organizationName": "Chunghwa Telecom Co., Ltd.",
            "commonName": "HiPKI Root CA - G1",
        },
    ),
    _Root(
        ca_owner="NETLOCK",
        root_name="NetLock Arany (Class Gold) Főtanúsítvány",
        program=_CHROME_PROGRAM,
        browser=_CHROME_BROWSER,
        effective_date=_CHROME_CUTOFF,
        reference_url=_CHROME_REFERENCE,
        match={"commonName": "NetLock Arany (Class Gold) Főtanúsítvány"},
    ),
)


def _name_values(name: x509.Name) -> dict[str, set[str]]:
    """Map each attribute's canonical short name to the set of its values."""
    out: dict[str, set[str]] = {}
    for attr in name:
        try:
            key = attr.oid._name  # type: ignore[attr-defined]
        except AttributeError:  # pragma: no cover - defensive
            key = attr.oid.dotted_string
        out.setdefault(key, set()).add(str(attr.value))
    return out


def _name_matches(name: x509.Name, wanted: dict[str, str]) -> bool:
    values = _name_values(name)
    return all(expected in values.get(key, set()) for key, expected in wanted.items())


def _not_before(cert: x509.Certificate) -> datetime:
    value = getattr(cert, "not_valid_before_utc", None)
    if value is None:  # pragma: no cover - older cryptography
        value = cert.not_valid_before.replace(tzinfo=UTC)
    return value


def assess_distrust(
    leaf_der: bytes | None, chain_der: list[bytes]
) -> DistrustedRoot | None:
    """Return a :class:`DistrustedRoot` if the chain anchors to a distrusted CA.

    ``leaf_der`` is the server's leaf certificate and ``chain_der`` the
    intermediates/root it additionally presented (the leaf excluded). Returns
    ``None`` when nothing matches or no certificate could be parsed.
    """
    # The leaf is dated strictly from ``leaf_der``: an unparseable leaf must not
    # let an intermediate stand in for it (its much older notBefore would wrongly
    # grandfather a certificate past the cutoff).
    leaf: x509.Certificate | None = None
    if leaf_der:
        try:
            leaf = x509.load_der_x509_certificate(leaf_der)
        except Exception:  # pragma: no cover - malformed leaf
            leaf = None

    certs: list[x509.Certificate] = [leaf] if leaf is not None else []
    for der in chain_der:
        if not der:
            continue
        try:
            certs.append(x509.load_der_x509_certificate(der))
        except Exception:  # pragma: no cover - malformed cert
            continue
    if not certs:
        return None

    for root in _DISTRUSTED_ROOTS:
        matched_on: str | None = None
        if any(_name_matches(cert.subject, root.match) for cert in certs):
            matched_on = "root-in-chain"
        elif any(_name_matches(cert.issuer, root.match) for cert in certs):
            matched_on = "issuer"
        if matched_on is None:
            continue
        leaf_nb = _not_before(leaf) if leaf is not None else None
        # If the leaf couldn't be dated, be conservative and treat it as past the
        # cutoff (actively distrusted) rather than silently grandfathering it.
        after = leaf_nb > root.effective_date if leaf_nb is not None else True
        return DistrustedRoot(
            ca_owner=root.ca_owner,
            root_name=root.root_name,
            program=root.program,
            browser=root.browser,
            effective_date=root.effective_date,
            reference_url=root.reference_url,
            leaf_not_before=leaf_nb,
            leaf_after_cutoff=after,
            matched_on=matched_on,
        )
    return None
