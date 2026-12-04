"""Security scoring for a scanned host.

The methodology is inspired by the Qualys SSL Labs rating guide: component
scores for protocol support, key exchange, and cipher strength are combined
with fixed weights, and then a series of caps are applied for conditions that
materially weaken the configuration (obsolete protocols, weak ciphers, missing
forward secrecy, certificate problems, ...).

The result is a 0-100 numeric score plus a convenience letter grade.
"""
from __future__ import annotations

from ..models import CertificateInfo, Finding, HostResult, ScoreBreakdown

# Component weights (must sum to 1.0).
WEIGHT_PROTOCOL = 0.30
WEIGHT_KEY_EXCHANGE = 0.30
WEIGHT_CIPHER = 0.40

# Numeric value of each protocol version for the protocol component.
PROTOCOL_VALUE = {
    "SSLv3": 0,
    "TLSv1.0": 40,
    "TLSv1.1": 55,
    "TLSv1.2": 95,
    "TLSv1.3": 100,
}


# Chrome Root Program: starting 2027-03-15 00:00 UTC, Chrome stops trusting any
# chain to a Chrome Root Store root that includes a CA certificate with an ECDSA
# P-256 (secp256r1) key. This is about *CA* keys — a leaf's own P-256 key is not
# affected. Announced 2026-12 via the CCADB public group.
_CHROME_P256_CUTOFF = "2027-03-15"
_CHROME_P256_REFERENCE = "https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o"


def _severity_finding(sev: str, title: str, detail: str) -> Finding:
    return Finding(severity=sev, title=title, detail=detail)


def _is_p256(cert: CertificateInfo) -> bool:
    """Return True if ``cert`` carries an ECDSA P-256 (secp256r1) key."""
    if cert.key_curve:
        return cert.key_curve.lower() == "secp256r1"
    # Results captured before key_curve existed only carry the key_type string.
    return cert.key_type == "EC (secp256r1)"


def _chrome_p256_ca_findings(result: HostResult, findings: list[Finding]) -> bool:
    """Flag CA certificates in the chain with an ECDSA P-256 key; return True if any.

    Chrome's Root Program will stop trusting any chain that includes a CA
    certificate with a P-256 key from 2027-03-15. The leaf's own key is out of
    scope, so only certificates marked as CAs in the presented chain are checked.
    """
    cas = [c for c in result.certificate_chain if c.is_ca and _is_p256(c)]
    if not cas:
        return False
    # Count and name the same way (distinct subjects) so the text can't read as
    # contradictory for an unusual cross-signed chain with repeated subjects.
    subjects = sorted({c.subject for c in cas})
    names = "; ".join(subjects)
    noun = "certificate" if len(subjects) == 1 else "certificates"
    findings.append(_severity_finding(
        "medium", "CA key Chrome will distrust (ECDSA P-256)",
        f"The presented chain includes a CA {noun} with an ECDSA P-256 "
        f"(secp256r1) key ({names}). The Chrome Root Store stops trusting any "
        f"chain that includes a P-256 CA key from {_CHROME_P256_CUTOFF}, so "
        "Chrome will reject this certificate from that date even though it is "
        "valid today. Obtain a replacement from a CA that uses a non-P-256 "
        f"key (e.g. P-384 or RSA) before then. See {_CHROME_P256_REFERENCE}.",
    ))
    return True


def _protocol_component(result: HostResult, findings: list[Finding]) -> int:
    supported = [p.name for p in result.protocols if p.supported]
    if not supported:
        return 0

    values = [PROTOCOL_VALUE.get(name, 0) for name in supported]
    best, worst = max(values), min(values)
    score = (best + worst) // 2

    if "SSLv3" in supported:
        findings.append(_severity_finding(
            "critical", "SSLv3 supported",
            "SSLv3 is obsolete and vulnerable (e.g. POODLE). It should be disabled.",
        ))
    if "TLSv1.0" in supported or "TLSv1.1" in supported:
        findings.append(_severity_finding(
            "medium", "Obsolete TLS versions supported",
            "TLS 1.0 / 1.1 are deprecated. Only TLS 1.2 and TLS 1.3 should be enabled.",
        ))
    if "TLSv1.3" in supported:
        findings.append(_severity_finding(
            "good", "TLS 1.3 supported", "The server supports the latest TLS version.",
        ))
    if "TLSv1.2" not in supported and "TLSv1.3" not in supported:
        findings.append(_severity_finding(
            "high", "No modern TLS", "Neither TLS 1.2 nor TLS 1.3 is supported.",
        ))
    return score


def _key_exchange_component(result: HostResult, findings: list[Finding]) -> int:
    cert = result.certificate
    if cert is None or cert.key_bits is None:
        return 40

    key_type = cert.key_type
    bits = cert.key_bits or 0

    if key_type.startswith("EC") or key_type in {"Ed25519", "Ed448"}:
        score = 100 if bits >= 256 else 80
    else:  # RSA / DSA
        if bits >= 4096:
            score = 100
        elif bits >= 3072:
            score = 95
        elif bits >= 2048:
            score = 90
        elif bits >= 1024:
            score = 40
            findings.append(_severity_finding(
                "high", "Weak key size", f"The {key_type} key is only {bits} bits.",
            ))
        else:
            score = 20
            findings.append(_severity_finding(
                "critical", "Very weak key size", f"The {key_type} key is only {bits} bits.",
            ))

    if not result.forward_secrecy:
        findings.append(_severity_finding(
            "medium", "No forward secrecy",
            "The server does not offer any forward-secret (ECDHE/DHE) cipher suites.",
        ))
        score = min(score, 70)
    else:
        findings.append(_severity_finding(
            "good", "Forward secrecy", "Forward-secret key exchange is supported.",
        ))
    return score


def _cipher_component(result: HostResult, findings: list[Finding]) -> int:
    if not result.ciphers:
        return 40

    bits_list = [c.bits for c in result.ciphers if c.bits is not None]
    if not bits_list:
        return 60
    strongest = max(bits_list)
    weakest = min(bits_list)

    def value(bits: int) -> int:
        if bits == 0:
            return 0
        if bits < 128:
            return 20
        if bits < 256:
            return 80
        return 100

    score = (value(strongest) + value(weakest)) // 2

    weak = [c for c in result.ciphers if not c.strong]
    if weak:
        names = ", ".join(sorted({c.name for c in weak})[:5])
        findings.append(_severity_finding(
            "high", "Weak cipher suites offered",
            f"The server offers weak or broken ciphers: {names}.",
        ))
    non_aead = [c for c in result.ciphers if not c.aead]
    if non_aead and not any(c.aead for c in result.ciphers):
        findings.append(_severity_finding(
            "low", "No AEAD ciphers",
            "No AEAD (GCM/ChaCha20) cipher suites are offered.",
        ))
    return score


def _certificate_component(result: HostResult, findings: list[Finding]) -> tuple[int, bool]:
    """Return (component_score, cert_is_valid)."""
    cert = result.certificate
    if cert is None:
        findings.append(_severity_finding(
            "critical", "No certificate", "No certificate could be retrieved.",
        ))
        return 0, False

    valid = True
    score = 100

    if cert.is_expired:
        findings.append(_severity_finding(
            "critical", "Certificate expired",
            f"The certificate expired on {cert.not_after.date()}.",
        ))
        valid = False
        score = 0
    elif cert.days_until_expiry < 15:
        findings.append(_severity_finding(
            "medium", "Certificate expiring soon",
            f"The certificate expires in {cert.days_until_expiry} day(s).",
        ))
        score = min(score, 80)

    if cert.is_not_yet_valid:
        findings.append(_severity_finding(
            "critical", "Certificate not yet valid",
            f"The certificate is not valid until {cert.not_before.date()}.",
        ))
        valid = False
        score = 0

    if not cert.hostname_matches:
        findings.append(_severity_finding(
            "critical", "Hostname mismatch",
            "The certificate is not valid for the requested hostname.",
        ))
        valid = False
        score = min(score, 20)

    if cert.is_self_signed:
        findings.append(_severity_finding(
            "high", "Self-signed certificate",
            "The certificate is self-signed and will not be trusted by browsers.",
        ))
        valid = False
        score = min(score, 30)

    if cert.weak_signature:
        findings.append(_severity_finding(
            "high", "Weak signature algorithm",
            f"The certificate uses a weak signature ({cert.signature_algorithm}).",
        ))
        score = min(score, 60)

    # --- Revocation status (validated live OCSP) ---
    # Only a fully validated OCSP response (CertID match, freshness, trusted
    # signature — see scanner/revocation.py) ever reaches here, so "revoked"
    # is safe to treat as a hard gate.
    if cert.ocsp_status == "revoked":
        findings.append(_severity_finding(
            "critical", "Certificate revoked",
            "A validated OCSP response reports this certificate as revoked.",
        ))
        valid = False
        score = 0
    elif cert.ocsp_status == "good":
        findings.append(_severity_finding(
            "good", "Not revoked (OCSP)",
            "A validated OCSP response reports the certificate as good.",
        ))

    # --- Revocation information (endpoints published by the certificate) ---
    if cert.ocsp_urls or cert.crl_urls:
        parts = []
        if cert.ocsp_urls:
            parts.append(f"OCSP {cert.ocsp_urls[0]}")
        if cert.crl_urls:
            parts.append(f"CRL {cert.crl_urls[0]}")
        findings.append(_severity_finding(
            "info", "Revocation information published", "; ".join(parts) + ".",
        ))
    elif valid:
        findings.append(_severity_finding(
            "info", "No revocation endpoints",
            "The certificate advertises neither an OCSP responder nor a CRL.",
        ))

    if cert.must_staple:
        findings.append(_severity_finding(
            "good", "OCSP Must-Staple",
            "The certificate requires a stapled OCSP response (TLS feature extension).",
        ))

    # --- Certificate Transparency ---
    if cert.sct_count > 0:
        findings.append(_severity_finding(
            "good", "Certificate Transparency",
            f"{cert.sct_count} SCT(s) embedded — the certificate is logged in CT.",
        ))
    elif valid:
        findings.append(_severity_finding(
            "info", "No embedded SCTs",
            "No Certificate Transparency timestamps are embedded in the certificate.",
        ))

    # --- Post-quantum cryptography (certificate algorithm) ---
    # This reflects the certificate's signature/key algorithm, which authenticates
    # the connection. Confidentiality against "harvest-now, decrypt-later" instead
    # depends on the key-exchange group, reported separately (see below).
    if cert.is_post_quantum is True:
        findings.append(_severity_finding(
            "info", "Post-quantum certificate algorithm",
            f"The certificate uses a post-quantum signature algorithm "
            f"({cert.signature_algorithm}).",
        ))
    elif cert.is_post_quantum is False:
        findings.append(_severity_finding(
            "info", "Classical certificate algorithms",
            f"The certificate uses classical algorithms ({cert.key_type}, "
            f"{cert.signature_algorithm}), which are not quantum-resistant. "
            "Certificate signatures authenticate the handshake in real time, so "
            "the larger 'harvest-now, decrypt-later' concern is the key exchange "
            "(see the key-exchange findings).",
        ))

    if valid:
        findings.append(_severity_finding(
            "good", "Valid certificate",
            f"Trusted for {cert.subject}, expires in {cert.days_until_expiry} days.",
        ))
    return score, valid


def _key_exchange_readiness_findings(result: HostResult, findings: list[Finding]) -> None:
    """Report post-quantum readiness of the TLS 1.3 key exchange.

    Informational only (it does not change the numeric score): hybrid/PQ key
    exchange is still rolling out, so its absence is noted but not penalised,
    matching how mainstream analysers treat it today.
    """
    if not result.kex_groups_checked:
        return  # No TLS 1.3 offered: key-exchange groups could not be probed.
    if not result.key_exchange_groups:
        return  # TLS 1.3 present but no groups detected: say nothing rather than
        # claim "classical only" — the probe may have been dropped en route.

    current_pq = [g for g in result.key_exchange_groups if g.post_quantum and not g.obsolete]
    obsolete_pq = [g for g in result.key_exchange_groups if g.post_quantum and g.obsolete]

    if result.negotiated_pq_kex:
        findings.append(_severity_finding(
            "good", "Post-quantum key exchange negotiated",
            f"The server negotiates {result.preferred_kex_group} for a modern "
            "client — a post-quantum (hybrid) key exchange that protects this "
            "traffic against 'harvest-now, decrypt-later' attacks.",
        ))
    elif current_pq:
        names = ", ".join(g.name for g in current_pq)
        if result.preferred_kex_group:
            tail = (f"prefers {result.preferred_kex_group} for a modern client, so a "
                    "typical handshake is not yet quantum-resistant. Prioritising the "
                    "hybrid group would close the gap.")
        else:
            tail = ("does not appear to prioritise it for a modern client, so a typical "
                    "handshake may not be quantum-resistant.")
        findings.append(_severity_finding(
            "info", "Post-quantum key exchange available",
            f"The server supports post-quantum key exchange ({names}) but {tail}",
        ))
    elif obsolete_pq:
        names = ", ".join(g.name for g in obsolete_pq)
        findings.append(_severity_finding(
            "info", "Deprecated post-quantum key exchange",
            f"The server only offers obsolete pre-standardisation PQ groups ({names}), "
            "which current clients no longer use. Enabling a standardised hybrid such "
            "as X25519MLKEM768 would provide quantum resistance for modern clients.",
        ))
    else:
        classical = ", ".join(g.name for g in result.key_exchange_groups)
        findings.append(_severity_finding(
            "info", "No post-quantum key exchange",
            "The server offers only classical key-exchange groups "
            f"({classical}), so recorded traffic is exposed to 'harvest-now, "
            "decrypt-later' attacks. Enabling a hybrid group such as "
            "X25519MLKEM768 would mitigate this.",
        ))


def _distrust_findings(result: HostResult, findings: list[Finding]) -> bool:
    """Append a browser root-program distrust finding; return True for a hard fail.

    A certificate the program actively rejects is untrusted for most users, so it
    is a hard trust failure (like an untrusted/self-signed cert). One still inside
    the grace window validates today but its CA is being wound down. This is
    assessed independently of leaf parsing, so it is reported even when no leaf
    certificate could be retrieved.
    """
    d = result.ca_distrust
    if d is None:
        return False
    when = d.effective_date.date()
    if d.leaf_after_cutoff:
        dated = (f"dates from {d.leaf_not_before.date()}" if d.leaf_not_before
                 else "could not be dated")
        findings.append(_severity_finding(
            "critical", f"Distrusted by {d.browser}",
            f"The chain is anchored to {d.ca_owner} ({d.root_name}), which the "
            f"{d.program} no longer trusts for certificates issued after {when}. "
            f"This certificate {dated}, so {d.browser} rejects the connection as "
            f"untrusted — reissue from a trusted CA. See {d.reference_url}.",
        ))
        return True
    findings.append(_severity_finding(
        "medium", f"CA being removed from {d.browser}'s trust store",
        f"The chain is anchored to {d.ca_owner} ({d.root_name}), which the "
        f"{d.program} is distrusting: certificates issued after {when} are no longer "
        "trusted. This one predates the cutoff and still validates for now, but any "
        f"renewal or reissue must use a trusted CA. See {d.reference_url}.",
    ))
    return False


def _grade_for_score(score: int) -> str:
    if score >= 95:
        return "A+"
    if score >= 80:
        return "A"
    if score >= 65:
        return "B"
    if score >= 50:
        return "C"
    if score >= 35:
        return "D"
    if score >= 20:
        return "E"
    return "F"


def score_host(result: HostResult) -> None:
    """Compute score, grade, breakdown, and findings for ``result`` in place."""
    # An unreachable host cannot be assessed; it scores zero.
    if not result.reachable:
        result.score = 0
        result.grade = "F"
        result.breakdown = ScoreBreakdown(
            protocol_support=0, key_exchange=0, cipher_strength=0, certificate=0,
        )
        if not result.findings:
            result.findings = [_severity_finding(
                "critical", "Host unreachable",
                result.error or "The host could not be reached over TLS.",
            )]
        return

    findings: list[Finding] = []

    protocol = _protocol_component(result, findings)
    key_exchange = _key_exchange_component(result, findings)
    cipher = _cipher_component(result, findings)
    certificate, cert_valid = _certificate_component(result, findings)

    # Browser root-program distrust is a trust judgement independent of the
    # certificate's own validity, so it is assessed here (always runs, even when
    # there is no leaf cert) and an active distrust gates the grade like any other
    # trust failure.
    if _distrust_findings(result, findings):
        cert_valid = False
        # Drop the now-misleading "valid certificate" note: the cert is classically
        # valid but the browser rejects it, which the distrust finding explains.
        findings[:] = [f for f in findings if f.title != "Valid certificate"]

    # A CA certificate in the chain with an ECDSA P-256 key is on Chrome's 2027
    # distrust path: warn and (below) cap the grade. Assessed on the presented
    # chain, independently of leaf validity.
    p256_ca = _chrome_p256_ca_findings(result, findings)

    numeric = round(
        WEIGHT_PROTOCOL * protocol
        + WEIGHT_KEY_EXCHANGE * key_exchange
        + WEIGHT_CIPHER * cipher
    )

    supported = {p.name for p in result.protocols if p.supported}

    # --- Caps for materially weakening conditions -------------------------
    if "SSLv3" in supported:
        numeric = min(numeric, 50)
    if "TLSv1.0" in supported or "TLSv1.1" in supported:
        numeric = min(numeric, 65)
    if not result.forward_secrecy:
        numeric = min(numeric, 80)
    if any(not c.strong for c in result.ciphers):
        numeric = min(numeric, 50)
    if "TLSv1.2" not in supported and "TLSv1.3" not in supported:
        numeric = min(numeric, 50)

    # Certificate problems are a hard gate.
    if not cert_valid:
        numeric = min(numeric, 20)

    # A CA on a browser's distrust path (still within the grace window) is a
    # weakened trust anchor: cap below the top grade even if everything else is
    # perfect. An already-distrusted cert is handled by the cert_valid gate above.
    if result.ca_distrust is not None and not result.ca_distrust.leaf_after_cutoff:
        numeric = min(numeric, 80)

    # A P-256 CA key in the chain is a dated, confirmed browser distrust (Chrome,
    # 2027-03-15): the certificate validates today, so it is not a hard failure,
    # but it is a weakened trust anchor and must not score as pristine. Capped at
    # 80 (grade A, never A+), matching the grace-window CA-distrust treatment.
    if p256_ca:
        numeric = min(numeric, 80)

    numeric = max(0, min(100, numeric))
    grade = _grade_for_score(numeric)

    # HSTS is required to reach the very top grade.
    if grade == "A+" and not result.hsts:
        grade = "A"
    if result.hsts:
        findings.append(_severity_finding(
            "good", "HSTS enabled",
            "HTTP Strict Transport Security is enabled"
            + (f" (max-age={result.hsts_max_age})." if result.hsts_max_age else "."),
        ))
    elif cert_valid:
        findings.append(_severity_finding(
            "low", "HSTS not enabled",
            "HTTP Strict Transport Security is not enabled.",
        ))

    # DNS CAA (Certification Authority Authorization). Report neutrally: an
    # RRset may contain only iodef (reporting) records and authorise no CA, so
    # we don't claim issuance is "restricted".
    if result.caa_checked:
        if result.caa_records:
            findings.append(_severity_finding(
                "good", "DNS CAA records published",
                f"{len(result.caa_records)} CAA record(s) are published for this "
                "name: " + "; ".join(result.caa_records[:5]) + ".",
            ))
        else:
            findings.append(_severity_finding(
                "info", "No DNS CAA records",
                "No CAA records are published at this name, so CAA does not "
                "constrain certificate issuance for it.",
            ))

    # Post-quantum readiness of the key exchange (informational, no score impact).
    _key_exchange_readiness_findings(result, findings)

    if not cert_valid:
        grade = "F"

    result.score = numeric
    result.grade = grade
    result.breakdown = ScoreBreakdown(
        protocol_support=protocol,
        key_exchange=key_exchange,
        cipher_strength=cipher,
        certificate=certificate,
    )
    # Order findings by severity for presentation.
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "good": 5}
    result.findings = sorted(findings, key=lambda f: order.get(f.severity, 9))
