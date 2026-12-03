"""TLS 1.3 key-exchange ("supported groups") probing, including post-quantum.

Python's :mod:`ssl` exposes no way to choose or read the key-exchange group, and
its OpenSSL build usually does not even know the post-quantum code points. So we
speak just enough of the TLS 1.3 handshake ourselves: for each candidate group we
send a ClientHello that offers *only* that group with an **empty** ``key_share``.
A TLS 1.3 server that supports the group must answer with a HelloRetryRequest
selecting it (RFC 8446 §4.1.4); a server that supports none of the offered groups
answers with a ``handshake_failure`` alert. Reading the selected group out of the
response therefore tells us whether the group is supported — for arbitrary code
points, regardless of what the local OpenSSL understands.

This keeps the module at the raw-socket level (no external ``openssl`` binary and
no key generation), consistent with :mod:`certainly.scanner.tls`, and lets us
probe hybrid and pure-ML-KEM groups that are otherwise invisible to Python.
"""
from __future__ import annotations

import os
import socket
import ssl
import struct
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass

# ``kind`` classifies a group for presentation and scoring:
#   "classical"  — ECDHE / FFDHE; no quantum resistance.
#   "hybrid"     — classical ⊕ ML-KEM/Kyber; secure if either half holds.
#   "pure-pq"    — standalone ML-KEM; quantum-resistant but no classical hedge.
KIND_CLASSICAL = "classical"
KIND_HYBRID = "hybrid"
KIND_PURE_PQ = "pure-pq"


@dataclass(frozen=True)
class GroupSpec:
    """A named TLS supported-group code point and how to describe it."""

    name: str
    code: int
    kind: str
    recommended: bool = True  # IANA "Recommended" column (Y for X25519MLKEM768).
    obsolete: bool = False     # Pre-standardisation draft code point (e.g. Kyber).

    @property
    def post_quantum(self) -> bool:
        return self.kind in (KIND_HYBRID, KIND_PURE_PQ)


# Registry of the key-exchange groups we probe for, newest/strongest first.
# Code points: IANA TLS Supported Groups registry (RFC 8446, RFC 7919, RFC 9794
# / "ML-KEM for TLS" drafts). Legacy Kyber draft code points (pre-standardisation,
# deployed by Chrome/Cloudflare in 2022-2024) are included so older PQ rollouts
# are still recognised and flagged as obsolete.
GROUP_SPECS: list[GroupSpec] = [
    # --- Post-quantum hybrids (standardised, RFC 9794 family) ---
    GroupSpec("X25519MLKEM768", 0x11EC, KIND_HYBRID, recommended=True),
    GroupSpec("SecP256r1MLKEM768", 0x11EB, KIND_HYBRID, recommended=False),
    GroupSpec("SecP384r1MLKEM1024", 0x11ED, KIND_HYBRID, recommended=False),
    # --- Pure ML-KEM (standalone; no classical hedge) ---
    GroupSpec("MLKEM512", 0x0200, KIND_PURE_PQ, recommended=False),
    GroupSpec("MLKEM768", 0x0201, KIND_PURE_PQ, recommended=False),
    GroupSpec("MLKEM1024", 0x0202, KIND_PURE_PQ, recommended=False),
    # --- Legacy pre-standardisation Kyber draft hybrids (obsolete) ---
    GroupSpec("X25519Kyber768Draft00", 0x6399, KIND_HYBRID, recommended=False, obsolete=True),
    GroupSpec("SecP256r1Kyber768Draft00", 0x639A, KIND_HYBRID, recommended=False, obsolete=True),
    GroupSpec("X25519Kyber512Draft00", 0xFE30, KIND_HYBRID, recommended=False, obsolete=True),
    # --- Classical elliptic-curve groups ---
    GroupSpec("x25519", 0x001D, KIND_CLASSICAL, recommended=True),
    GroupSpec("secp256r1", 0x0017, KIND_CLASSICAL, recommended=True),
    GroupSpec("secp384r1", 0x0018, KIND_CLASSICAL, recommended=True),
    GroupSpec("secp521r1", 0x0019, KIND_CLASSICAL, recommended=True),
    GroupSpec("x448", 0x001E, KIND_CLASSICAL, recommended=True),
    # --- Classical finite-field (FFDHE) groups ---
    GroupSpec("ffdhe2048", 0x0100, KIND_CLASSICAL, recommended=True),
    GroupSpec("ffdhe3072", 0x0101, KIND_CLASSICAL, recommended=True),
    GroupSpec("ffdhe4096", 0x0102, KIND_CLASSICAL, recommended=True),
    GroupSpec("ffdhe6144", 0x0103, KIND_CLASSICAL, recommended=True),
    GroupSpec("ffdhe8192", 0x0104, KIND_CLASSICAL, recommended=True),
]

GROUP_BY_CODE: dict[int, GroupSpec] = {g.code: g for g in GROUP_SPECS}

# The groups a current mainstream browser actually offers in its key_share /
# supported_groups (Chrome/Firefox 2024+). The server's pick from *this* list is
# what a real modern client negotiates — so "preferred" is probed with these,
# not the whole registry (which includes pure-ML-KEM, FFDHE and obsolete drafts
# that no mainstream client sends).
MODERN_CLIENT_GROUP_CODES: list[int] = [
    0x11EC,  # X25519MLKEM768
    0x001D,  # x25519
    0x0017,  # secp256r1
    0x0018,  # secp384r1
    0x0019,  # secp521r1
]

# The 32-byte "magic" SHA-256 value a HelloRetryRequest carries in place of the
# server random (RFC 8446 §4.1.3), used to recognise an HRR.
_HRR_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
)

# TLS 1.3 cipher suites offered in our ClientHello (any one is fine; we never
# complete the handshake).
_CIPHER_SUITES = (0x1301, 0x1302, 0x1303)  # AES-128-GCM, AES-256-GCM, ChaCha20

# A minimal, widely accepted signature_algorithms list (required extension).
_SIG_ALGS = (0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601)

_CONTENT_HANDSHAKE = 22
_CONTENT_ALERT = 21
_CONTENT_CCS = 20
_HS_SERVER_HELLO = 2
_EXT_SUPPORTED_GROUPS = 10
_EXT_SIG_ALGS = 13
_EXT_SNI = 0
_EXT_SUPPORTED_VERSIONS = 43
_EXT_KEY_SHARE = 51


@dataclass
class GroupProbeResult:
    """Outcome of key-exchange group probing for one host."""

    supported: list[GroupSpec]
    preferred: GroupSpec | None  # server's choice when offered a broad group list.
    checked: bool = True  # False when the host offered no TLS 1.3 to probe.


def _u16(value: int) -> bytes:
    return struct.pack(">H", value)


def _ext(ext_type: int, body: bytes) -> bytes:
    return _u16(ext_type) + _u16(len(body)) + body


def _list16(items: tuple[int, ...] | list[int]) -> bytes:
    """Encode a vector of u16s prefixed by its own u16 byte-length."""
    payload = b"".join(_u16(v) for v in items)
    return _u16(len(payload)) + payload


def build_client_hello(hostname: str, group_codes: list[int],
                       cipher_suites: tuple[int, ...] | list[int] = _CIPHER_SUITES) -> bytes:
    """Build a TLS 1.3 ClientHello offering ``group_codes`` with no key_share.

    An empty ``key_share`` forces a supporting server to answer with a
    HelloRetryRequest naming the group it selected (and the cipher suite it
    chose), which is exactly what we read back to decide support.
    """
    host_bytes = hostname.encode("idna") if hostname else b""
    # server_name extension (RFC 6066): a list with one host_name (type 0) entry.
    sni_name = b"\x00" + _u16(len(host_bytes)) + host_bytes
    sni = _u16(len(sni_name)) + sni_name

    extensions = b"".join([
        _ext(_EXT_SNI, sni) if host_bytes else b"",
        _ext(_EXT_SUPPORTED_GROUPS, _list16(group_codes)),
        _ext(_EXT_SIG_ALGS, _list16(_SIG_ALGS)),
        # supported_versions: a u8-length-prefixed list with just TLS 1.3 (0x0304).
        _ext(_EXT_SUPPORTED_VERSIONS, b"\x02" + _u16(0x0304)),
        # key_share: an empty client_shares vector (u16 length = 0).
        _ext(_EXT_KEY_SHARE, _u16(0)),
    ])

    suites = b"".join(_u16(c) for c in cipher_suites)
    body = b"".join([
        _u16(0x0303),              # legacy_version = TLS 1.2
        os.urandom(32),            # random
        b"\x00",                   # legacy_session_id (empty)
        _u16(len(suites)) + suites,
        b"\x01\x00",               # compression methods: [null]
        _u16(len(extensions)) + extensions,
    ])

    handshake = struct.pack(">I", len(body))[1:]  # 3-byte length
    handshake = bytes([1]) + handshake + body     # type 1 = ClientHello
    # TLS record: handshake content type, legacy version TLS 1.0, length, payload.
    return bytes([_CONTENT_HANDSHAKE]) + _u16(0x0301) + _u16(len(handshake)) + handshake


def _recv_exact(sock: socket.socket, length: int) -> bytes | None:
    buf = bytearray()
    while len(buf) < length:
        chunk = sock.recv(length - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def _read_record(sock: socket.socket) -> tuple[int, bytes] | None:
    """Read one TLS record; return ``(content_type, payload)`` or ``None``."""
    header = _recv_exact(sock, 5)
    if header is None or len(header) < 5:
        return None
    content_type = header[0]
    length = (header[3] << 8) | header[4]
    if length == 0 or length > 0x4000 + 2048:  # guard against absurd lengths
        return None
    payload = _recv_exact(sock, length)
    if payload is None:
        return None
    return content_type, payload


def _parse_server_hello(payload: bytes) -> tuple[int | None, int | None]:
    """Parse a HelloRetryRequest; return ``(cipher_suite, key_share_group)``.

    We offer an empty ``key_share``, so a server that accepts one of our groups
    must answer with a HelloRetryRequest — a ServerHello whose random is the
    fixed HRR magic value (RFC 8446 §4.1.3). Any other ServerHello (e.g. a server
    that ignored the empty key_share) is not trusted for support detection.
    """
    # Handshake header: type(1) + length(3).
    if len(payload) < 4 or payload[0] != _HS_SERVER_HELLO:
        return None, None
    pos = 4
    # legacy_version(2) + random(32)
    if len(payload) < pos + 34:
        return None, None
    if payload[pos + 2:pos + 34] != _HRR_RANDOM:
        return None, None  # not a HelloRetryRequest — ignore.
    pos += 34
    # legacy_session_id
    sid_len = payload[pos]
    pos += 1 + sid_len
    if pos + 3 > len(payload):
        return None, None
    cipher_suite = (payload[pos] << 8) | payload[pos + 1]
    pos += 3  # cipher_suite(2) + compression(1)
    if pos + 2 > len(payload):
        return cipher_suite, None
    ext_total = (payload[pos] << 8) | payload[pos + 1]
    pos += 2
    end = min(len(payload), pos + ext_total)
    group: int | None = None
    while pos + 4 <= end:
        ext_type = (payload[pos] << 8) | payload[pos + 1]
        ext_len = (payload[pos + 2] << 8) | payload[pos + 3]
        pos += 4
        if pos + ext_len > end:
            break
        if ext_type == _EXT_KEY_SHARE and ext_len >= 2:
            # HRR: body is just selected_group(2). ServerHello: group(2)+key.
            group = (payload[pos] << 8) | payload[pos + 1]
        pos += ext_len
    return cipher_suite, group


def _exchange_hello(hostname: str, port: int, hello: bytes,
                    timeout: float) -> tuple[int | None, int | None]:
    """Send ``hello`` and return the server's ``(cipher_suite, key_share_group)``."""
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(hello)
            # The first non-CCS record is the ServerHello/HRR or an alert.
            for _ in range(3):
                record = _read_record(sock)
                if record is None:
                    return None, None
                content_type, payload = record
                if content_type == _CONTENT_CCS:
                    continue  # middlebox-compat change_cipher_spec; skip.
                if content_type == _CONTENT_ALERT:
                    return None, None  # handshake_failure / no common group.
                if content_type == _CONTENT_HANDSHAKE:
                    return _parse_server_hello(payload)
                return None, None
    except (OSError, ssl.SSLError, ValueError):
        return None, None
    return None, None


def _probe(hostname: str, port: int, group_codes: list[int],
           timeout: float) -> int | None:
    """Send one ClientHello and return the group the server selected, or None."""
    _cipher, group = _exchange_hello(
        hostname, port, build_client_hello(hostname, group_codes), timeout)
    return group


def probe_groups(hostname: str, port: int, timeout: float,
                 max_workers: int) -> GroupProbeResult:
    """Probe every known group for support and determine the server's preference.

    Each group is probed independently (offered alone) so support is exact. One
    extra probe offers all groups at once; the group the server selects is its
    preferred choice — i.e. what a modern client actually negotiates.
    """
    supported_codes: set[int] = set()
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {
            pool.submit(_probe, hostname, port, [spec.code], timeout): spec
            for spec in GROUP_SPECS
        }
        for future in as_completed(futures):
            spec = futures[future]
            if future.result() == spec.code:
                supported_codes.add(spec.code)

    supported = [g for g in GROUP_SPECS if g.code in supported_codes]

    # Determine what a modern client actually negotiates by offering the
    # mainstream-client group list and reading the server's choice. Only trust it
    # when the chosen group is one we independently detected as supported — never
    # fabricate a preference when the probe fails or returns an unexpected group.
    preferred: GroupSpec | None = None
    if supported:
        chosen = _probe(hostname, port, MODERN_CLIENT_GROUP_CODES, timeout)
        if chosen is not None and chosen in supported_codes:
            preferred = GROUP_BY_CODE.get(chosen)

    return GroupProbeResult(supported=supported, preferred=preferred)


# --- TLS 1.3 cipher suites -------------------------------------------------
# code point -> (OpenSSL-style name, symmetric key bits). Python's ssl cannot
# restrict TLS 1.3 suites, so we enumerate them the same way as groups: offer a
# single suite and read the suite the server echoes in its HelloRetryRequest.
TLS13_CIPHERS: dict[int, tuple[str, int]] = {
    0x1301: ("TLS_AES_128_GCM_SHA256", 128),
    0x1302: ("TLS_AES_256_GCM_SHA384", 256),
    0x1303: ("TLS_CHACHA20_POLY1305_SHA256", 256),
    0x1304: ("TLS_AES_128_CCM_SHA256", 128),
    0x1305: ("TLS_AES_128_CCM_8_SHA256", 128),
}


def probe_tls13_ciphers(hostname: str, port: int, group_codes: list[int],
                        timeout: float, max_workers: int) -> list[int]:
    """Return the TLS 1.3 cipher-suite code points the server supports.

    ``group_codes`` must contain at least one group the server supports so the
    handshake reaches a HelloRetryRequest; the server echoes its chosen cipher
    suite there, which confirms support for the single suite we offered.
    """
    if not group_codes:
        return []
    supported: list[int] = []
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {
            pool.submit(
                _exchange_hello, hostname, port,
                build_client_hello(hostname, group_codes, [code]), timeout,
            ): code
            for code in TLS13_CIPHERS
        }
        for future in as_completed(futures):
            code = futures[future]
            chosen_cipher, _group = future.result()
            if chosen_cipher == code:
                supported.append(code)
    return sorted(supported)
