"""Orchestration for analyzing hosts.

``analyze_target`` runs the full pipeline for a single host; ``analyze_targets``
fans out across many hosts using a thread pool (network I/O bound work).
"""
from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import UTC, datetime
from urllib.parse import urlparse

from ..models import CipherResult, HostResult, KeyExchangeGroup, ProtocolResult
from . import tls
from .caa import DEFAULT_DOH_URL, lookup_caa
from .certificate import classify_chain, parse_certificate
from .distrust import assess_distrust
from .http_checks import check_hsts
from .revocation import check_ocsp, fetch_issuer, select_issuer
from .scoring import score_host
from .tls import SECURE_PROTOCOLS


class ParsedTarget:
    __slots__ = ("raw", "hostname", "port")

    def __init__(self, raw: str, hostname: str, port: int):
        self.raw = raw
        self.hostname = hostname
        self.port = port


def parse_target(raw: str, default_port: int) -> ParsedTarget:
    """Parse a user-supplied target into a hostname and port.

    Accepts bare hostnames (``example.com``), host:port (``example.com:8443``),
    and full URLs (``https://example.com/path``).
    """
    value = raw.strip()
    if not value:
        raise ValueError("empty target")

    if "://" in value:
        parsed = urlparse(value)
        hostname = parsed.hostname or ""
        port = parsed.port or default_port
    elif value.count(":") == 1 and not value.startswith("["):
        host, _, port_str = value.partition(":")
        hostname = host
        try:
            port = int(port_str)
        except ValueError:
            raise ValueError(f"invalid port {port_str!r} in target {raw!r}") from None
    else:
        hostname = value
        port = default_port

    hostname = hostname.strip().strip("/")
    if not hostname:
        raise ValueError(f"could not parse hostname from {raw!r}")
    return ParsedTarget(raw=raw, hostname=hostname, port=port)


def analyze_target(raw: str, default_port: int, timeout: float,
                   probe_workers: int, check_caa: bool = True,
                   doh_url: str = DEFAULT_DOH_URL,
                   check_revocation: bool = True) -> HostResult:
    """Run the complete analysis pipeline for a single target."""
    start = time.monotonic()
    try:
        target = parse_target(raw, default_port)
    except ValueError as exc:
        return HostResult(
            target=raw, hostname=raw, port=default_port,
            reachable=False, error=str(exc),
            scanned_at=datetime.now(UTC),
        )

    result = HostResult(
        target=raw,
        hostname=target.hostname,
        port=target.port,
        reachable=False,
        scanned_at=datetime.now(UTC),
    )

    outcome = tls.probe_host(target.hostname, target.port, timeout, probe_workers)
    result.ip_address = outcome.ip_address
    result.reachable = outcome.reachable

    if not outcome.reachable:
        result.error = outcome.error
        result.duration_seconds = round(time.monotonic() - start, 3)
        # Still score it (will be F) so the response shape is consistent.
        score_host(result)
        return result

    # Protocols
    result.protocols = [
        ProtocolResult(
            name=name,
            supported=outcome.supported_protocols.get(name, False),
            secure=name in SECURE_PROTOCOLS,
        )
        for name, _version in tls.PROTOCOL_VERSIONS
    ]
    result.supports_tls13 = outcome.supported_protocols.get("TLSv1.3", False)

    # Ciphers
    result.ciphers = [
        CipherResult(
            name=c.name, protocol=c.protocol, bits=c.bits,
            forward_secrecy=c.forward_secrecy, strong=c.strong, aead=c.aead,
        )
        for c in outcome.ciphers
    ]
    result.forward_secrecy = any(c.forward_secrecy for c in outcome.ciphers)

    # Key-exchange groups (TLS 1.3 supported groups, including post-quantum).
    if outcome.kex_groups is not None:
        kex = outcome.kex_groups
        preferred_code = kex.preferred.code if kex.preferred else None
        result.key_exchange_groups = [
            KeyExchangeGroup(
                name=g.name, code=g.code, kind=g.kind,
                post_quantum=g.post_quantum, recommended=g.recommended,
                obsolete=g.obsolete, preferred=g.code == preferred_code,
            )
            for g in kex.supported
        ]
        result.kex_groups_checked = kex.checked
        # "Supports/negotiates PQ" counts only current (non-obsolete) groups, so a
        # server offering only deprecated Kyber drafts is not reported as PQ-ready.
        result.supports_pq_kex = any(
            g.post_quantum and not g.obsolete for g in kex.supported)
        result.negotiated_pq_kex = bool(
            kex.preferred and kex.preferred.post_quantum and not kex.preferred.obsolete)
        result.preferred_kex_group = kex.preferred.name if kex.preferred else None

    # Certificate(s)
    if outcome.leaf_cert_der:
        try:
            result.certificate = parse_certificate(outcome.leaf_cert_der, target.hostname)
            result.certificate.chain_role = "leaf"
        except Exception as exc:  # pragma: no cover - malformed cert
            result.error = f"certificate parse error: {exc}"
    for der in outcome.chain_der:
        try:
            result.certificate_chain.append(parse_certificate(der, target.hostname))
        except Exception:  # pragma: no cover
            continue
    # Label each presented certificate's position so the leaf and each CA
    # certificate in the chain can be analysed separately.
    classify_chain(result.certificate_chain)

    # Flag chains anchored to a CA a browser root program is distrusting
    # (e.g. Chrome's removal of Chunghwa Telecom / NETLOCK).
    if outcome.leaf_cert_der:
        result.ca_distrust = assess_distrust(
            outcome.leaf_cert_der, list(outcome.chain_der[1:])
        )

    # Validated live OCSP revocation status (best-effort, fully verified).
    if check_revocation and result.certificate is not None and result.certificate.ocsp_urls:
        # The probe chain is from an unverified (CERT_NONE) connection, so the
        # issuer candidate must be proven to have issued the leaf before its key
        # is trusted for the OCSP CertID and signature.
        issuer_der = select_issuer(outcome.leaf_cert_der, list(outcome.chain_der[1:]))
        if issuer_der is None and result.certificate.ca_issuer_urls:
            # Server didn't supply a usable chain (e.g. older TLS stack) — fetch
            # the issuer from the AIA caIssuers URL (SSRF-guarded + verified).
            issuer_der = fetch_issuer(
                outcome.leaf_cert_der, result.certificate.ca_issuer_urls, timeout
            )
        if issuer_der is not None:
            result.certificate.ocsp_status = check_ocsp(
                outcome.leaf_cert_der, issuer_der,
                result.certificate.ocsp_urls[0], timeout,
            )
        else:
            result.certificate.ocsp_status = "not_checked"

    # DNS CAA for the hostname (DNS-over-HTTPS, best-effort).
    if check_caa:
        caa = lookup_caa(target.hostname, timeout, doh_url)
        result.caa_checked = caa is not None
        result.caa_records = caa or []

    # HSTS (application layer)
    hsts = check_hsts(target.hostname, target.port, timeout)
    result.hsts = hsts.present
    result.hsts_max_age = hsts.max_age

    score_host(result)
    result.duration_seconds = round(time.monotonic() - start, 3)
    return result


def analyze_targets(raws: list[str], default_port: int, timeout: float,
                    concurrency: int, probe_workers: int,
                    check_caa: bool = True,
                    doh_url: str = DEFAULT_DOH_URL,
                    check_revocation: bool = True) -> list[HostResult]:
    """Analyze many targets in parallel, preserving input order."""
    if not raws:
        return []
    results: list[HostResult | None] = [None] * len(raws)
    with ThreadPoolExecutor(max_workers=max(1, concurrency)) as pool:
        future_to_index = {
            pool.submit(analyze_target, raw, default_port, timeout, probe_workers,
                        check_caa, doh_url, check_revocation): i
            for i, raw in enumerate(raws)
        }
        # Consume as each host finishes so a slow host doesn't hold up writing
        # results that are already done; the index keeps input order intact.
        for future in as_completed(future_to_index):
            index = future_to_index[future]
            results[index] = future.result()
    return [r for r in results if r is not None]
