"""Client handshake simulation: how reference clients would connect to a host.

A pure analytical join over capabilities the scanner already measured (protocols,
per-protocol cipher suites, TLS 1.3 groups, certificate) — no extra network, so
it is deterministic and offline-testable. Profiles reflect each client's default
TLS config at the named release. Design and the fidelity caveats (cipher-ordering
approximation, signature-algorithm and TLS 1.3 group handling) are in ADR 0003.
"""
from __future__ import annotations

from dataclasses import dataclass

from ..models import ClientSimulation, HostResult

# Protocol versions ordered weakest → strongest; the negotiated version is the
# highest both peers support where a cipher (and, for TLS 1.3, a group) agree.
_PROTOCOL_ORDER: list[str] = ["SSLv3", "TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"]
_OBSOLETE_PROTOCOLS = {"SSLv3", "TLSv1.0", "TLSv1.1"}
_PROTOCOL_LABEL = {
    "SSLv3": "SSL 3.0",
    "TLSv1.0": "TLS 1.0",
    "TLSv1.1": "TLS 1.1",
    "TLSv1.2": "TLS 1.2",
    "TLSv1.3": "TLS 1.3",
}

# The three TLS 1.3 cipher suites every TLS 1.3-capable reference client offers,
# in the usual browser preference order (AES-GCM first where AES hardware is
# assumed, then ChaCha20). Names match certainly.scanner.groups.TLS13_CIPHERS.
_TLS13_CIPHERS: tuple[str, ...] = (
    "TLS_AES_128_GCM_SHA256",
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
)

# Classical EC groups a modern mainstream client offers. Names match
# certainly.scanner.groups GroupSpec.name.
_CLASSIC_GROUPS: tuple[str, ...] = ("x25519", "secp256r1", "secp384r1")
# Current clients that also offer the standardised post-quantum hybrid first.
_PQ_GROUPS: tuple[str, ...] = ("X25519MLKEM768", *_CLASSIC_GROUPS)

# --- Cipher-suite preference lists (OpenSSL names, matching scanner.tls) ----
# Modern browsers/devices: ECDHE + AEAD only, no DHE / 3DES / RC4.
_MODERN_CIPHERS: tuple[str, ...] = (
    "ECDHE-ECDSA-AES128-GCM-SHA256",
    "ECDHE-RSA-AES128-GCM-SHA256",
    "ECDHE-ECDSA-CHACHA20-POLY1305",
    "ECDHE-RSA-CHACHA20-POLY1305",
    "ECDHE-ECDSA-AES256-GCM-SHA384",
    "ECDHE-RSA-AES256-GCM-SHA384",
)
# Late-2010s browsers/devices: as modern, plus CBC and a 3DES last-resort that
# those releases still carried for reaching legacy servers.
_LEGACY2018_CIPHERS: tuple[str, ...] = (
    *_MODERN_CIPHERS,
    "ECDHE-ECDSA-AES256-SHA384",
    "ECDHE-RSA-AES256-SHA384",
    "ECDHE-RSA-AES128-SHA256",
    "ECDHE-RSA-AES128-SHA",
    "ECDHE-RSA-AES256-SHA",
    "AES128-GCM-SHA256",
    "AES256-GCM-SHA384",
    "AES128-SHA",
    "AES256-SHA",
    "DES-CBC3-SHA",
)
# IE 6 / Windows XP SP3 Schannel: SSL 3.0 / TLS 1.0 only, RSA key exchange,
# no AES (AES arrived with Vista), no ECDHE, no AEAD.
_IE6_CIPHERS: tuple[str, ...] = (
    "RC4-SHA",
    "RC4-MD5",
    "DES-CBC3-SHA",
    "EXP-RC4-MD5",
    "EXP-DES-CBC-SHA",
)
# General-purpose TLS toolkits (OpenSSL, Java/JSSE): a broad list that, unlike a
# browser's, also carries DHE and plain-RSA key exchange for reaching legacy
# servers, plus CBC and a 3DES last resort.
_BROAD_CIPHERS: tuple[str, ...] = (
    *_MODERN_CIPHERS,
    "DHE-RSA-AES128-GCM-SHA256",
    "DHE-RSA-AES256-GCM-SHA384",
    "DHE-RSA-CHACHA20-POLY1305",
    "ECDHE-RSA-AES128-SHA256",
    "ECDHE-RSA-AES256-SHA384",
    "ECDHE-RSA-AES128-SHA",
    "ECDHE-RSA-AES256-SHA",
    "DHE-RSA-AES128-SHA256",
    "DHE-RSA-AES256-SHA256",
    "AES128-GCM-SHA256",
    "AES256-GCM-SHA384",
    "AES128-SHA",
    "AES256-SHA",
    "DES-CBC3-SHA",
)
# IE 11 / Windows 7 Schannel: ECDHE/RSA key exchange with CBC only — no AEAD for
# RSA certificates (Win7 offers AES-GCM only with ECDSA), no ChaCha20, no TLS 1.3.
_WIN7_SCHANNEL_CIPHERS: tuple[str, ...] = (
    "ECDHE-RSA-AES256-SHA384",
    "ECDHE-RSA-AES128-SHA256",
    "ECDHE-RSA-AES256-SHA",
    "ECDHE-RSA-AES128-SHA",
    "AES256-SHA256",
    "AES128-SHA256",
    "AES256-SHA",
    "AES128-SHA",
    "DES-CBC3-SHA",
    "RC4-SHA",
)
# Modern Android platform (Conscrypt, Android 10+): a broader TLS 1.2 list than a
# browser's — ECDHE CBC and plain-RSA key-exchange fallbacks the platform keeps for
# compatibility — but no 3DES or RC4 (dropped from the Conscrypt default). TLS 1.3
# suites are offered separately via tls13_ciphers.
_ANDROID_MODERN_CIPHERS: tuple[str, ...] = (
    *_MODERN_CIPHERS,
    "ECDHE-ECDSA-AES128-SHA",
    "ECDHE-RSA-AES128-SHA",
    "ECDHE-ECDSA-AES256-SHA",
    "ECDHE-RSA-AES256-SHA",
    "AES128-GCM-SHA256",
    "AES256-GCM-SHA384",
    "AES128-SHA",
    "AES256-SHA",
)
# Android 4.4 (KitKat): SSL 3.0 / TLS 1.0 enabled by default (TLS 1.1/1.2 present
# but off by default in HttpsURLConnection), RC4 and 3DES still in the default list.
_ANDROID_KITKAT_CIPHERS: tuple[str, ...] = (
    "ECDHE-RSA-AES128-SHA",
    "ECDHE-RSA-AES256-SHA",
    "AES128-SHA",
    "AES256-SHA",
    "DES-CBC3-SHA",
    "RC4-SHA",
    "RC4-MD5",
)


@dataclass(frozen=True)
class ClientProfile:
    """A reference client's default TLS capabilities."""

    client_id: str
    name: str
    platform: str
    protocols: frozenset[str]
    ciphers: tuple[str, ...]
    sni: bool
    tls13_ciphers: tuple[str, ...] = ()
    groups: tuple[str, ...] = ()  # TLS 1.3 key-exchange groups offered.


def _modern(client_id: str, name: str, platform: str, *, pq: bool = False,
            tls13: bool = True, include_legacy: bool = False) -> ClientProfile:
    """A current browser/device profile (TLS 1.2[/1.3], ECDHE AEAD, SNI).

    ``include_legacy`` also offers TLS 1.0/1.1 (true for the 2018-2020 browsers
    that still had them enabled before Chrome 84 / Firefox 74 removed them).
    """
    protos = {"TLSv1.2"}
    if include_legacy:
        protos |= {"TLSv1.0", "TLSv1.1"}
    if tls13:
        protos.add("TLSv1.3")
    return ClientProfile(
        client_id=client_id, name=name, platform=platform,
        protocols=frozenset(protos), ciphers=_MODERN_CIPHERS, sni=True,
        tls13_ciphers=_TLS13_CIPHERS if tls13 else (),
        groups=_PQ_GROUPS if pq else _CLASSIC_GROUPS,
    )


# The reference clients requested for Certainly, spanning the crypto-capability
# spectrum from a legacy Schannel stack to current post-quantum-ready browsers.
CLIENT_PROFILES: list[ClientProfile] = [
    # --- Legacy ---
    ClientProfile(
        client_id="ie6-xp", name="Internet Explorer 6", platform="Windows XP SP3",
        protocols=frozenset({"SSLv3", "TLSv1.0"}), ciphers=_IE6_CIPHERS, sni=False,
    ),
    # --- Android (Conscrypt/BoringSSL; TLS 1.3 arrived in Android 10) ---
    ClientProfile(
        client_id="android-8.1", name="Android 8.1", platform="Android (Oreo)",
        protocols=frozenset({"TLSv1.0", "TLSv1.1", "TLSv1.2"}),
        ciphers=_LEGACY2018_CIPHERS, sni=True, groups=_CLASSIC_GROUPS,
    ),
    ClientProfile(
        client_id="android-9.0", name="Android 9.0", platform="Android (Pie)",
        protocols=frozenset({"TLSv1.0", "TLSv1.1", "TLSv1.2"}),
        ciphers=_LEGACY2018_CIPHERS, sni=True, groups=_CLASSIC_GROUPS,
    ),
    # TLS 1.3 arrived in Android 10; 11 and 14 default to TLS 1.2/1.3 (older
    # versions are filtered out of the platform default) with classical groups —
    # no post-quantum hybrid by default — and the broader platform cipher list.
    ClientProfile(
        client_id="android-11", name="Android 11", platform="Android (R)",
        protocols=frozenset({"TLSv1.2", "TLSv1.3"}),
        ciphers=_ANDROID_MODERN_CIPHERS, sni=True,
        tls13_ciphers=_TLS13_CIPHERS, groups=_CLASSIC_GROUPS,
    ),
    ClientProfile(
        client_id="android-14", name="Android 14", platform="Android (U)",
        protocols=frozenset({"TLSv1.2", "TLSv1.3"}),
        ciphers=_ANDROID_MODERN_CIPHERS, sni=True,
        tls13_ciphers=_TLS13_CIPHERS, groups=_CLASSIC_GROUPS,
    ),
    # --- Chrome (bundled BoringSSL; RFC TLS 1.3 from Chrome 70) ---
    ClientProfile(
        client_id="chrome-69-win7", name="Chrome 69", platform="Windows 7",
        protocols=frozenset({"TLSv1.0", "TLSv1.1", "TLSv1.2"}),
        ciphers=_LEGACY2018_CIPHERS, sni=True, groups=_CLASSIC_GROUPS,
    ),
    _modern("chrome-70-win10", "Chrome 70", "Windows 10", include_legacy=True),
    _modern("chrome-80-win10", "Chrome 80", "Windows 10", include_legacy=True),
    _modern("chrome-131-win10", "Chrome 131", "Windows 10", pq=True),
    # --- Edge (Chromium/BoringSSL; same TLS stack as Chrome, PQ hybrid by default) ---
    _modern("edge-131-win11", "Microsoft Edge 131", "Windows 11", pq=True),
    # --- Firefox (NSS; RFC TLS 1.3 from Firefox 63) ---
    ClientProfile(
        client_id="firefox-62-win7", name="Firefox 62", platform="Windows 7",
        protocols=frozenset({"TLSv1.0", "TLSv1.1", "TLSv1.2"}),
        ciphers=_LEGACY2018_CIPHERS, sni=True, groups=_CLASSIC_GROUPS,
    ),
    _modern("firefox-73-win10", "Firefox 73", "Windows 10", include_legacy=True),
    _modern("firefox-135-win10", "Firefox 135", "Windows 10", pq=True),
    # --- Safari / Apple (Secure Transport; TLS 1.3 from Safari 12.1 / iOS 12.2) ---
    ClientProfile(
        client_id="safari-12-ios12", name="Safari 12", platform="iOS 12 / macOS 10.14",
        protocols=frozenset({"TLSv1.0", "TLSv1.1", "TLSv1.2"}),
        ciphers=_LEGACY2018_CIPHERS, sni=True, groups=_CLASSIC_GROUPS,
    ),
    _modern("safari-15", "Safari 15", "iOS 15 / macOS 12"),
    _modern("safari-16", "Safari 16", "iOS 16 / macOS 13"),
    _modern("safari-17", "Safari 17", "iOS 17 / macOS 14"),
    # --- IE 11 (Windows 7 Schannel; no TLS 1.3, no RSA AES-GCM) ---
    ClientProfile(
        client_id="ie11-win7", name="Internet Explorer 11", platform="Windows 7",
        protocols=frozenset({"TLSv1.0", "TLSv1.1", "TLSv1.2"}),
        ciphers=_WIN7_SCHANNEL_CIPHERS, sni=True, groups=_CLASSIC_GROUPS,
    ),
    # --- Android (older defaults) ---
    ClientProfile(
        client_id="android-4.4", name="Android 4.4", platform="Android (KitKat)",
        protocols=frozenset({"SSLv3", "TLSv1.0"}),
        ciphers=_ANDROID_KITKAT_CIPHERS, sni=True,
    ),
    ClientProfile(
        client_id="android-7.0", name="Android 7.0", platform="Android (Nougat)",
        protocols=frozenset({"TLSv1.0", "TLSv1.1", "TLSv1.2"}),
        ciphers=_LEGACY2018_CIPHERS, sni=True, groups=_CLASSIC_GROUPS,
    ),
    # --- Java / JSSE (TLS 1.3 from Java 11; Java 8's default tops out at TLS 1.2) ---
    ClientProfile(
        client_id="java-8", name="Java 8", platform="OpenJDK 8u202",
        protocols=frozenset({"TLSv1.0", "TLSv1.1", "TLSv1.2"}),
        ciphers=_BROAD_CIPHERS, sni=True, groups=("secp256r1", "secp384r1"),
    ),
    ClientProfile(
        client_id="java-11", name="Java 11", platform="OpenJDK 11",
        protocols=frozenset({"TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"}),
        ciphers=_BROAD_CIPHERS, sni=True, tls13_ciphers=_TLS13_CIPHERS,
        groups=_CLASSIC_GROUPS,
    ),
    ClientProfile(
        client_id="java-17", name="Java 17", platform="OpenJDK 17",
        protocols=frozenset({"TLSv1.2", "TLSv1.3"}),
        ciphers=_BROAD_CIPHERS, sni=True, tls13_ciphers=_TLS13_CIPHERS,
        groups=_CLASSIC_GROUPS,
    ),
    # --- OpenSSL toolkit (TLS 1.3 from 1.1.1; x25519 from 1.1.0) ---
    ClientProfile(
        client_id="openssl-1.0.2", name="OpenSSL 1.0.2", platform="toolkit",
        protocols=frozenset({"TLSv1.0", "TLSv1.1", "TLSv1.2"}),
        ciphers=_BROAD_CIPHERS, sni=True, groups=("secp256r1", "secp384r1"),
    ),
    ClientProfile(
        client_id="openssl-1.1.1", name="OpenSSL 1.1.1", platform="toolkit",
        protocols=frozenset({"TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"}),
        ciphers=_BROAD_CIPHERS, sni=True, tls13_ciphers=_TLS13_CIPHERS,
        groups=_CLASSIC_GROUPS,
    ),
    ClientProfile(
        client_id="openssl-3", name="OpenSSL 3.x", platform="toolkit",
        protocols=frozenset({"TLSv1.2", "TLSv1.3"}),
        ciphers=_BROAD_CIPHERS, sni=True, tls13_ciphers=_TLS13_CIPHERS,
        groups=_CLASSIC_GROUPS,
    ),
]


@dataclass
class _HostObservation:
    """The server capabilities a simulation reads, extracted once per host."""

    protocols: set[str]
    ciphers_by_protocol: dict[str, list[str]]  # protocol -> cipher names, server-observed
    cipher_lookup: dict[tuple[str, str], object]  # (protocol, name) -> CipherResult
    groups: set[str]
    preferred_group: str | None


def _observe(host: HostResult) -> _HostObservation:
    by_proto: dict[str, list[str]] = {}
    lookup: dict[tuple[str, str], object] = {}
    for c in host.ciphers:
        by_proto.setdefault(c.protocol, []).append(c.name)
        lookup[(c.protocol, c.name)] = c
    return _HostObservation(
        protocols={p.name for p in host.protocols if p.supported},
        ciphers_by_protocol=by_proto,
        cipher_lookup=lookup,
        groups={g.name for g in host.key_exchange_groups},
        preferred_group=host.preferred_kex_group,
    )


def _choose_group(profile: ClientProfile, obs: _HostObservation) -> str | None:
    """Pick the TLS 1.3 group the server negotiates for ``profile``.

    Prefer the group the server is known to prefer for a modern client when the
    client offers it; otherwise the client's first group the server supports.
    """
    if obs.preferred_group and obs.preferred_group in profile.groups:
        return obs.preferred_group
    for g in profile.groups:
        if g in obs.groups:
            return g
    return None


def _simulate_tls13(profile: ClientProfile,
                    obs: _HostObservation) -> tuple[str, str | None] | str:
    """Negotiate a TLS 1.3 handshake.

    Return ``(cipher, group)`` on success, or a reason string when the client
    and server share no TLS 1.3 cipher or key-exchange group. Cipher and group
    are treated symmetrically: when the server enumerated some but none the
    client sends, it is a genuine mismatch (fall back / fail); when enumeration
    returned *nothing* (a dropped ClientHello), the client's own choice is
    assumed, because a tooling gap must not fabricate an incompatibility.
    """
    server_13 = obs.ciphers_by_protocol.get("TLSv1.3", [])
    cipher = next((c for c in profile.tls13_ciphers if c in server_13), None)
    if cipher is None:
        if server_13:
            return "No shared TLS 1.3 cipher suite"
        cipher = profile.tls13_ciphers[0] if profile.tls13_ciphers else None
        if cipher is None:
            return "Client offers no TLS 1.3 cipher suite"

    group = _choose_group(profile, obs)
    if group is None and obs.groups:
        return "No shared TLS 1.3 key-exchange group"
    # group is None here only when groups were unprobed: assume a common group.
    return cipher, group


def simulate_client(host: HostResult, profile: ClientProfile,
                    obs: _HostObservation | None = None) -> ClientSimulation:
    """Work out how one client would handshake with ``host``."""
    obs = obs or _observe(host)
    sim = ClientSimulation(
        client_id=profile.client_id, name=profile.name,
        platform=profile.platform, connects=False, sni=profile.sni,
    )

    mutual = [p for p in _PROTOCOL_ORDER if p in profile.protocols and p in obs.protocols]
    if not mutual:
        sim.incompatible_reason = "No protocol version in common"
        return sim

    # Negotiate the highest protocol where a full agreement (cipher, and for
    # TLS 1.3 a group) exists, falling back to lower versions otherwise. The
    # reason kept is the one from the lowest protocol actually tried, so a client
    # with only TLS 1.3 in common reports the real TLS 1.3 blocker.
    reason = "No cipher suite in common"
    for proto in reversed(mutual):
        if proto == "TLSv1.3":
            outcome = _simulate_tls13(profile, obs)
            if isinstance(outcome, str):
                reason = outcome
                continue
            cipher, group = outcome
            sim.connects = True
            sim.protocol = proto
            sim.cipher = cipher
            sim.forward_secrecy = True  # all TLS 1.3 suites are forward-secret.
            sim.key_exchange_group = group
            break
        server_ciphers = obs.ciphers_by_protocol.get(proto, [])
        cipher = next((c for c in profile.ciphers if c in server_ciphers), None)
        if cipher is None:
            reason = "No cipher suite in common"
            continue
        sim.connects = True
        sim.protocol = proto
        sim.cipher = cipher
        info = obs.cipher_lookup.get((proto, cipher))
        sim.forward_secrecy = bool(getattr(info, "forward_secrecy", False))
        break

    if not sim.connects:
        sim.incompatible_reason = reason
        return sim

    _add_warnings(sim, obs)
    return sim


def _add_warnings(sim: ClientSimulation, obs: _HostObservation) -> None:
    """Attach compatibility caveats to a successful handshake."""
    if sim.protocol in _OBSOLETE_PROTOCOLS:
        sim.warnings.append(
            f"Negotiates obsolete {_PROTOCOL_LABEL[sim.protocol]}"
        )
    if not sim.forward_secrecy:
        sim.warnings.append("No forward secrecy (recorded traffic is at risk if the key leaks)")
    info = obs.cipher_lookup.get((sim.protocol, sim.cipher)) if sim.cipher else None
    if info is not None and not getattr(info, "strong", True):
        sim.warnings.append("Negotiates a weak cipher suite")
    if not sim.sni:
        sim.warnings.append(
            "No SNI — may receive the default certificate on a name-based virtual host"
        )


def simulate_host(host: HostResult) -> list[ClientSimulation]:
    """Simulate every reference client against ``host`` (empty if unreachable)."""
    if not host.reachable:
        return []
    obs = _observe(host)
    return [simulate_client(host, profile, obs) for profile in CLIENT_PROFILES]
