"""Pydantic models describing API requests, responses, and scan results."""
from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field


class JobStatus(str, Enum):
    """Lifecycle states for a scan job."""

    QUEUED = "queued"
    RUNNING = "running"
    FINISHED = "finished"
    FAILED = "failed"


class ScanRequest(BaseModel):
    """Incoming request to scan one or more targets."""

    targets: list[str] = Field(
        ...,
        min_length=1,
        description="Hostnames or URLs to analyze, e.g. 'example.com' or 'https://example.com:443'.",
        examples=[["example.com", "badssl.com", "https://github.com"]],
    )
    bypass_cache: bool = Field(
        default=False,
        description="Force a fresh scan even if a cached result exists.",
    )
    share: bool = Field(
        default=False,
        description=(
            "Save the results and make them publicly shareable via a unique URL. "
            "Disabled by default; shared results expire after a configured TTL."
        ),
    )
    simulate_clients: bool = Field(
        default=False,
        description=(
            "Also simulate how a set of reference clients (older and modern "
            "browsers/devices, e.g. IE 6 on Windows XP, Android, Chrome, Firefox) "
            "would handshake with each server: whether they connect and, if so, "
            "the protocol and cipher they negotiate. Off by default; adds a "
            "'client_simulations' list to each reachable host result."
        ),
    )


class SubmitResponse(BaseModel):
    """Response returned immediately after a scan is queued."""

    job_id: str
    status: JobStatus
    targets: list[str]
    status_url: str
    result_url: str
    share_id: str | None = None
    share_url: str | None = None


class ProtocolResult(BaseModel):
    """Support status for a single TLS/SSL protocol version."""

    name: str
    supported: bool
    secure: bool = Field(description="Whether the protocol is considered secure.")


class CipherResult(BaseModel):
    """A cipher suite offered by the server."""

    name: str
    protocol: str
    bits: int | None = None
    forward_secrecy: bool = False
    strong: bool = True
    aead: bool = False


class KeyExchangeGroup(BaseModel):
    """A TLS 1.3 key-exchange ("supported") group offered by the server."""

    name: str = Field(description="Group name, e.g. 'X25519MLKEM768' or 'x25519'.")
    code: int = Field(description="IANA TLS supported-group code point.")
    kind: str = Field(
        description="One of: classical, hybrid (classical+ML-KEM), pure-pq (standalone ML-KEM)."
    )
    post_quantum: bool = Field(
        default=False, description="True for hybrid or pure post-quantum groups."
    )
    recommended: bool = Field(
        default=True,
        description="IANA 'Recommended' status (e.g. True for X25519MLKEM768).",
    )
    obsolete: bool = Field(
        default=False,
        description="True for pre-standardisation draft code points (e.g. Kyber draft hybrids).",
    )
    preferred: bool = Field(
        default=False,
        description="True for the group the server selects (negotiates) for a modern client.",
    )


class CertificateInfo(BaseModel):
    """Parsed details of an X.509 certificate."""

    subject: str
    subject_alt_names: list[str] = Field(default_factory=list)
    issuer: str
    serial_number: str
    not_before: datetime
    not_after: datetime
    days_until_expiry: int
    is_expired: bool
    is_not_yet_valid: bool
    is_self_signed: bool
    signature_algorithm: str
    key_type: str
    key_bits: int | None = None
    key_curve: str | None = Field(
        default=None,
        description=(
            "Named elliptic curve for EC keys (e.g. 'secp256r1' for NIST P-256); "
            "null for non-EC keys or when not assessed."
        ),
    )
    sha256_fingerprint: str
    version: str
    hostname_matches: bool
    weak_signature: bool = Field(
        default=False, description="True for MD5/SHA-1 based signatures."
    )

    # --- Role within the presented certificate chain ---
    is_ca: bool = Field(
        default=False,
        description="True if this is a CA certificate (basicConstraints CA:TRUE).",
    )
    chain_role: Literal["leaf", "intermediate", "root"] | None = Field(
        default=None,
        description=(
            "Position in the presented chain: 'leaf', 'intermediate', or 'root'; "
            "null when the certificate is assessed outside a chain context."
        ),
    )

    # --- Revocation information (from the certificate's extensions) ---
    ocsp_urls: list[str] = Field(
        default_factory=list, description="OCSP responder URLs (from AIA)."
    )
    crl_urls: list[str] = Field(
        default_factory=list, description="CRL distribution point URLs."
    )
    ca_issuer_urls: list[str] = Field(
        default_factory=list, description="AIA CA Issuers URLs (for fetching the issuer cert)."
    )
    ocsp_status: str | None = Field(
        default=None,
        description=(
            "Validated live OCSP status: good, revoked, unknown, unavailable, or not_checked."
        ),
    )
    must_staple: bool = Field(
        default=False,
        description="True if the certificate carries the OCSP Must-Staple (TLS feature) extension.",
    )

    # --- Certificate Transparency ---
    sct_count: int = Field(
        default=0,
        description="Number of Signed Certificate Timestamps embedded in the certificate.",
    )

    # --- Post-quantum cryptography ---
    # Tri-state: True/False once assessed, None for results from before this
    # was collected (so legacy cached/shared payloads aren't mislabelled).
    is_post_quantum: bool | None = Field(
        default=None,
        description=(
            "True if the certificate's signature/key uses a recognised post-quantum "
            "algorithm; None if not assessed."
        ),
    )


class DistrustedRoot(BaseModel):
    """A CA/root the presented chain is anchored to that a browser root program
    is removing trust from."""

    ca_owner: str = Field(description="The CA owner being distrusted, e.g. 'Chunghwa Telecom'.")
    root_name: str = Field(description="The affected root certificate's name.")
    program: str = Field(
        description="The root program removing trust, e.g. 'Chrome Root Store'."
    )
    browser: str = Field(
        description="The browser the program belongs to, for short labels, e.g. 'Chrome'."
    )
    effective_date: datetime = Field(
        description=(
            "Certificates issued after this instant (UTC) are no longer trusted by "
            "the program."
        )
    )
    reference_url: str = Field(description="Announcement / policy reference.")
    leaf_not_before: datetime | None = Field(
        default=None,
        description=(
            "The leaf certificate's notBefore, used as a proxy for its issuance "
            "(SCT) date when deciding whether the cutoff applies. Null when the leaf "
            "could not be parsed (the cutoff is then applied conservatively)."
        ),
    )
    leaf_after_cutoff: bool = Field(
        description=(
            "True if the leaf was issued after the cutoff and is therefore actively "
            "distrusted now; False if issued on/before it (still trusted for now, but "
            "the CA is being removed and any renewal must use a trusted CA)."
        )
    )
    matched_on: str = Field(
        description=(
            "How the chain matched: 'root-in-chain' (the distrusted root was "
            "presented) or 'issuer' (an intermediate issued by the root was presented)."
        )
    )


class ClientSimulation(BaseModel):
    """How one reference client would handshake with the scanned server.

    Derived analytically from the capabilities already observed for the host
    (supported protocols, the cipher suites enumerated per protocol, the TLS 1.3
    key-exchange groups, and the leaf certificate) — no extra connection is made.
    The negotiated cipher is chosen by the client's own preference order among the
    suites the server accepts, because the server's cipher ordering is not probed;
    treat the exact suite as indicative, while connect/fail and the negotiated
    protocol are authoritative.
    """

    client_id: str = Field(description="Stable identifier, e.g. 'ie6-xp' or 'chrome-131-win10'.")
    name: str = Field(description="Client name and version, e.g. 'Chrome 131'.")
    platform: str = Field(description="Operating system / platform, e.g. 'Windows 10'.")
    connects: bool = Field(description="True if the client could complete a handshake.")
    protocol: str | None = Field(
        default=None,
        description="Protocol version negotiated (e.g. 'TLSv1.2'); null when it cannot connect.",
    )
    cipher: str | None = Field(
        default=None,
        description="Cipher suite the client would negotiate; null when it cannot connect.",
    )
    forward_secrecy: bool = Field(
        default=False, description="True if the negotiated cipher provides forward secrecy."
    )
    key_exchange_group: str | None = Field(
        default=None,
        description="TLS 1.3 key-exchange group negotiated, when the handshake is TLS 1.3.",
    )
    sni: bool = Field(
        description=(
            "True if the client sends Server Name Indication. A client without SNI "
            "may receive the default certificate on a name-based virtual host."
        )
    )
    warnings: list[str] = Field(
        default_factory=list,
        description=(
            "Compatibility caveats for a successful handshake "
            "(weak protocol/cipher, no SNI)."
        ),
    )
    incompatible_reason: str | None = Field(
        default=None,
        description=(
            "Why the client cannot connect (e.g. 'No protocol version in "
            "common'); null when it connects."
        ),
    )


class Finding(BaseModel):
    """A single observation that affects the security posture / score."""

    severity: str = Field(description="one of: good, info, low, medium, high, critical")
    title: str
    detail: str


class ScoreBreakdown(BaseModel):
    """Component scores that combine into the overall grade."""

    protocol_support: int
    key_exchange: int
    cipher_strength: int
    certificate: int


class HostResult(BaseModel):
    """Full analysis result for one host."""

    target: str
    hostname: str
    port: int
    ip_address: str | None = None
    reachable: bool
    error: str | None = None

    score: int = Field(default=0, ge=0, le=100)
    grade: str = "F"

    breakdown: ScoreBreakdown | None = None
    certificate: CertificateInfo | None = None
    certificate_chain: list[CertificateInfo] = Field(
        default_factory=list,
        description=(
            "Every certificate the server presented, parsed and analysed "
            "individually, ordered leaf first then intermediate(s) and the root "
            "if sent. Each entry carries its own 'chain_role' and 'is_ca' so the "
            "leaf and each CA certificate can be inspected separately. The first "
            "entry (the leaf) is the same certificate exposed as 'certificate'."
        ),
    )
    ca_distrust: DistrustedRoot | None = Field(
        default=None,
        description=(
            "Set when the presented certificate chain is anchored to a CA/root that "
            "a browser root program (currently the Chrome Root Store) is removing "
            "trust from; null otherwise."
        ),
    )
    protocols: list[ProtocolResult] = Field(default_factory=list)
    ciphers: list[CipherResult] = Field(default_factory=list)

    # --- Key-exchange groups (TLS 1.3 "supported groups", incl. post-quantum) ---
    key_exchange_groups: list[KeyExchangeGroup] = Field(
        default_factory=list,
        description="TLS 1.3 key-exchange groups the server supports (empty without TLS 1.3).",
    )
    kex_groups_checked: bool = Field(
        default=False,
        description="True once key-exchange groups were probed (requires TLS 1.3).",
    )
    supports_pq_kex: bool = Field(
        default=False,
        description="True if the server offers a current (non-obsolete) post-quantum group.",
    )
    negotiated_pq_kex: bool = Field(
        default=False,
        description="True if the server's preferred group for a modern client is post-quantum.",
    )
    preferred_kex_group: str | None = Field(
        default=None,
        description="Name of the key-exchange group the server prefers for a modern client.",
    )

    # --- Client handshake simulation (opt-in; see ScanRequest.simulate_clients) ---
    client_sim_checked: bool = Field(
        default=False,
        description="True if reference-client handshake simulation was run for this host.",
    )
    client_simulations: list[ClientSimulation] = Field(
        default_factory=list,
        description=(
            "How reference clients (older and modern browsers/devices) would "
            "handshake with this server. Populated only when the scan opted into "
            "client simulation; empty otherwise."
        ),
    )

    forward_secrecy: bool = False
    hsts: bool = False
    hsts_max_age: int | None = None
    supports_tls13: bool = False

    # DNS CAA (Certification Authority Authorization) for the hostname.
    caa_checked: bool = False
    caa_records: list[str] = Field(default_factory=list)

    findings: list[Finding] = Field(default_factory=list)
    duration_seconds: float = 0.0
    scanned_at: datetime | None = None
    from_cache: bool = False


class JobResult(BaseModel):
    """The complete result payload for a scan job."""

    job_id: str
    status: JobStatus
    submitted_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None
    targets: list[str]
    results: list[HostResult] = Field(default_factory=list)
    error: str | None = None

    # Public sharing: set when the scan opted into a shareable public URL.
    share_id: str | None = None
    share_expires_at: datetime | None = None
