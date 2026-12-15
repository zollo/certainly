"""Tests for client handshake simulation (certainly.scanner.client_sim).

Fully offline: simulations are a pure function of a constructed HostResult, so no
network or real scan is involved.
"""
from certainly.models import (
    CipherResult,
    HostResult,
    KeyExchangeGroup,
    ProtocolResult,
)
from certainly.scanner.client_sim import (
    CLIENT_PROFILES,
    simulate_client,
    simulate_host,
)

_ALL_PROTOCOLS = ["SSLv3", "TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"]
_SECURE = {"TLSv1.2", "TLSv1.3"}


def _protocols(supported: set[str]) -> list[ProtocolResult]:
    return [
        ProtocolResult(name=n, supported=n in supported, secure=n in _SECURE)
        for n in _ALL_PROTOCOLS
    ]


def _cipher(name: str, protocol: str, *, bits: int = 128, fs: bool = True,
            strong: bool = True, aead: bool = True) -> CipherResult:
    return CipherResult(name=name, protocol=protocol, bits=bits,
                        forward_secrecy=fs, strong=strong, aead=aead)


def _profile(client_id: str):
    return next(p for p in CLIENT_PROFILES if p.client_id == client_id)


def _modern_server() -> HostResult:
    """A current server: TLS 1.2 + 1.3, ECDHE AEAD, x25519, PQ hybrid group."""
    return HostResult(
        target="modern.example", hostname="modern.example", port=443, reachable=True,
        supports_tls13=True,
        protocols=_protocols({"TLSv1.2", "TLSv1.3"}),
        ciphers=[
            _cipher("TLS_AES_128_GCM_SHA256", "TLSv1.3", bits=128),
            _cipher("TLS_AES_256_GCM_SHA384", "TLSv1.3", bits=256),
            _cipher("ECDHE-RSA-AES128-GCM-SHA256", "TLSv1.2", bits=128),
            _cipher("ECDHE-RSA-AES256-GCM-SHA384", "TLSv1.2", bits=256),
        ],
        key_exchange_groups=[
            KeyExchangeGroup(name="X25519MLKEM768", code=0x11EC, kind="hybrid",
                             post_quantum=True, preferred=True),
            KeyExchangeGroup(name="x25519", code=0x001D, kind="classical"),
            KeyExchangeGroup(name="secp256r1", code=0x0017, kind="classical"),
        ],
        kex_groups_checked=True,
        preferred_kex_group="X25519MLKEM768",
        forward_secrecy=True,
    )


def _legacy_server() -> HostResult:
    """An old server: TLS 1.0 only, 3DES + RC4, no forward secrecy, no SNI need."""
    return HostResult(
        target="legacy.example", hostname="legacy.example", port=443, reachable=True,
        supports_tls13=False,
        protocols=_protocols({"TLSv1.0"}),
        ciphers=[
            _cipher("DES-CBC3-SHA", "TLSv1.0", bits=112, fs=False, strong=False, aead=False),
            _cipher("RC4-SHA", "TLSv1.0", bits=128, fs=False, strong=False, aead=False),
        ],
        forward_secrecy=False,
    )


# --------------------------------------------------------------------------- #
# simulate_host basics
# --------------------------------------------------------------------------- #
def test_unreachable_host_has_no_simulations():
    host = HostResult(target="x", hostname="x", port=443, reachable=False)
    assert simulate_host(host) == []


def test_simulate_host_covers_every_profile():
    sims = simulate_host(_modern_server())
    assert len(sims) == len(CLIENT_PROFILES)
    assert {s.client_id for s in sims} == {p.client_id for p in CLIENT_PROFILES}


# --------------------------------------------------------------------------- #
# Modern server
# --------------------------------------------------------------------------- #
def test_ie6_cannot_reach_a_modern_server():
    sim = simulate_client(_modern_server(), _profile("ie6-xp"))
    assert sim.connects is False
    assert sim.incompatible_reason == "No protocol version in common"
    assert sim.protocol is None and sim.cipher is None


def test_modern_chrome_negotiates_tls13_pq_group():
    sim = simulate_client(_modern_server(), _profile("chrome-131-win10"))
    assert sim.connects is True
    assert sim.protocol == "TLSv1.3"
    assert sim.forward_secrecy is True
    # Offers the hybrid group and the server prefers it → PQ key exchange.
    # (gitleaks:allow — "X25519MLKEM768" is a TLS key-exchange group name, not a secret.)
    assert sim.key_exchange_group == "X25519MLKEM768"  # gitleaks:allow
    assert sim.warnings == []  # modern, SNI, forward-secret, strong


def test_tls12_only_client_negotiates_tls12_on_modern_server():
    # Android 9 tops out at TLS 1.2; it should negotiate TLS 1.2, not fail.
    sim = simulate_client(_modern_server(), _profile("android-9.0"))
    assert sim.connects is True
    assert sim.protocol == "TLSv1.2"
    assert sim.cipher.startswith("ECDHE-")
    assert sim.forward_secrecy is True


# --------------------------------------------------------------------------- #
# Legacy server
# --------------------------------------------------------------------------- #
def test_ie6_connects_to_legacy_server_with_warnings():
    sim = simulate_client(_legacy_server(), _profile("ie6-xp"))
    assert sim.connects is True
    assert sim.protocol == "TLSv1.0"
    assert sim.cipher in {"DES-CBC3-SHA", "RC4-SHA"}
    assert sim.forward_secrecy is False
    joined = " ".join(sim.warnings)
    assert "obsolete TLS 1.0" in joined
    assert "No forward secrecy" in joined
    assert "weak cipher" in joined
    assert "No SNI" in joined


def test_modern_client_cannot_reach_a_tls10_only_server():
    # Chrome 131 dropped TLS 1.0/1.1, so a TLS 1.0-only server is unreachable.
    sim = simulate_client(_legacy_server(), _profile("chrome-131-win10"))
    assert sim.connects is False
    assert sim.incompatible_reason == "No protocol version in common"


def test_protocol_matches_but_no_shared_cipher_is_reported():
    # Server speaks TLS 1.2 but offers only a cipher no profile sends.
    host = HostResult(
        target="odd", hostname="odd", port=443, reachable=True,
        protocols=_protocols({"TLSv1.2"}),
        ciphers=[_cipher("CAMELLIA256-SHA", "TLSv1.2", bits=256, fs=False,
                         strong=True, aead=False)],
    )
    sim = simulate_client(host, _profile("chrome-80-win10"))
    assert sim.connects is False
    assert sim.incompatible_reason == "No cipher suite in common"


# --------------------------------------------------------------------------- #
# TLS 1.3 group probing gaps must not fabricate incompatibility
# --------------------------------------------------------------------------- #
def test_tls13_with_unprobed_groups_still_connects():
    # TLS 1.3 offered, but group/cipher enumeration returned nothing (dropped
    # ClientHello). A TLS 1.3 client should still be reported as connecting.
    host = HostResult(
        target="t13", hostname="t13", port=443, reachable=True,
        supports_tls13=True,
        protocols=_protocols({"TLSv1.3"}),
        ciphers=[], key_exchange_groups=[], kex_groups_checked=True,
    )
    sim = simulate_client(host, _profile("firefox-135-win10"))
    assert sim.connects is True
    assert sim.protocol == "TLSv1.3"
    assert sim.forward_secrecy is True


def test_tls13_only_group_mismatch_reports_group_reason():
    # TLS 1.3 only, with a shared cipher but a group no mainstream client sends.
    host = HostResult(
        target="g", hostname="g", port=443, reachable=True, supports_tls13=True,
        protocols=_protocols({"TLSv1.3"}),
        ciphers=[_cipher("TLS_AES_128_GCM_SHA256", "TLSv1.3", bits=128)],
        key_exchange_groups=[
            KeyExchangeGroup(name="ffdhe2048", code=0x0100, kind="classical"),
        ],
        kex_groups_checked=True, preferred_kex_group="ffdhe2048",
    )
    sim = simulate_client(host, _profile("chrome-70-win10"))
    assert sim.connects is False
    assert sim.incompatible_reason == "No shared TLS 1.3 key-exchange group"


def test_tls13_disjoint_cipher_does_not_fabricate_a_connection():
    # Server enumerated a TLS 1.3 suite no browser sends (CCM). A client must be
    # reported incompatible, not silently handed its own default GCM suite.
    host = HostResult(
        target="ccm", hostname="ccm", port=443, reachable=True, supports_tls13=True,
        protocols=_protocols({"TLSv1.3"}),
        ciphers=[_cipher("TLS_AES_128_CCM_SHA256", "TLSv1.3", bits=128)],
        key_exchange_groups=[
            KeyExchangeGroup(name="x25519", code=0x001D, kind="classical", preferred=True),
        ],
        kex_groups_checked=True, preferred_kex_group="x25519",
    )
    sim = simulate_client(host, _profile("firefox-135-win10"))
    assert sim.connects is False
    assert sim.incompatible_reason == "No shared TLS 1.3 cipher suite"


# --------------------------------------------------------------------------- #
# Additional client tiers (toolkits, Apple, Win7 Schannel, old Android)
# --------------------------------------------------------------------------- #
def test_ie11_win7_cannot_reach_a_gcm_only_server():
    # IE 11 on Windows 7 has no TLS 1.3 and no RSA AES-GCM; a server offering only
    # ECDHE-RSA-GCM (TLS 1.2) + TLS 1.3 shares TLS 1.2 but no cipher.
    sim = simulate_client(_modern_server(), _profile("ie11-win7"))
    assert sim.connects is False
    assert sim.incompatible_reason == "No cipher suite in common"


def test_safari17_negotiates_tls13_classic_group_not_pq():
    sim = simulate_client(_modern_server(), _profile("safari-17"))
    assert sim.connects is True
    assert sim.protocol == "TLSv1.3"
    # Safari 17 does not send the PQ hybrid, so it lands on a classical group.
    assert sim.key_exchange_group == "x25519"
    assert sim.forward_secrecy is True


def test_java17_negotiates_tls13_on_modern_server():
    sim = simulate_client(_modern_server(), _profile("java-17"))
    assert sim.connects is True
    assert sim.protocol == "TLSv1.3"
    assert sim.forward_secrecy is True


def test_openssl_102_tops_out_at_tls12():
    sim = simulate_client(_modern_server(), _profile("openssl-1.0.2"))
    assert sim.connects is True
    assert sim.protocol == "TLSv1.2"
    assert sim.cipher.startswith("ECDHE-RSA-")
    assert sim.forward_secrecy is True


def test_android_kitkat_cannot_reach_a_modern_server():
    # Android 4.4 enables only SSL 3.0 / TLS 1.0 by default.
    sim = simulate_client(_modern_server(), _profile("android-4.4"))
    assert sim.connects is False
    assert sim.incompatible_reason == "No protocol version in common"


def test_android_kitkat_connects_to_legacy_server():
    sim = simulate_client(_legacy_server(), _profile("android-4.4"))
    assert sim.connects is True
    assert sim.protocol == "TLSv1.0"
    assert sim.sni is True  # unlike IE 6, KitKat sends SNI


def test_edge_131_negotiates_tls13_pq_group_like_chrome():
    # Edge is Chromium/BoringSSL and offers the PQ hybrid by default, same as
    # Chrome 131, so it lands on the server-preferred X25519MLKEM768.
    sim = simulate_client(_modern_server(), _profile("edge-131-win11"))
    assert sim.connects is True
    assert sim.protocol == "TLSv1.3"
    assert sim.forward_secrecy is True
    assert sim.key_exchange_group == "X25519MLKEM768"  # gitleaks:allow
    assert sim.warnings == []


def test_safari_15_and_16_negotiate_tls13_classic_group_not_pq():
    # Modern Apple clients (Safari 15/16) send classical groups only, so they
    # land on x25519 rather than the PQ hybrid.
    for client_id in ("safari-15", "safari-16"):
        sim = simulate_client(_modern_server(), _profile(client_id))
        assert sim.connects is True, client_id
        assert sim.protocol == "TLSv1.3", client_id
        assert sim.key_exchange_group == "x25519", client_id
        assert sim.forward_secrecy is True, client_id


def test_modern_android_negotiates_tls13_on_modern_server():
    # Android 11 and 14 have TLS 1.3 (classical groups) and connect to a modern
    # server, unlike the TLS 1.2-only Android 8.1/9.0.
    for client_id in ("android-11", "android-14"):
        sim = simulate_client(_modern_server(), _profile(client_id))
        assert sim.connects is True, client_id
        assert sim.protocol == "TLSv1.3", client_id
        assert sim.key_exchange_group == "x25519", client_id
        assert sim.forward_secrecy is True, client_id


def test_modern_android_cannot_reach_a_tls10_only_server():
    # TLS 1.3-era Android dropped TLS 1.0/1.1 from its default, so a TLS 1.0-only
    # server is unreachable.
    sim = simulate_client(_legacy_server(), _profile("android-14"))
    assert sim.connects is False
    assert sim.incompatible_reason == "No protocol version in common"


def test_modern_android_keeps_broader_tls12_ciphers_than_a_browser():
    # The Android platform stack keeps ECDHE-CBC / RSA-kx TLS 1.2 fallbacks for
    # compatibility, so it connects to a CBC-only TLS 1.2 server that a browser
    # (ECDHE-AEAD only) cannot reach.
    host = HostResult(
        target="cbc", hostname="cbc", port=443, reachable=True,
        protocols=_protocols({"TLSv1.2"}),
        ciphers=[_cipher("ECDHE-RSA-AES128-SHA", "TLSv1.2", bits=128, fs=True,
                         strong=True, aead=False)],
    )
    android = simulate_client(host, _profile("android-14"))
    assert android.connects is True
    assert android.protocol == "TLSv1.2"
    assert android.cipher == "ECDHE-RSA-AES128-SHA"
    browser = simulate_client(host, _profile("chrome-80-win10"))
    assert browser.connects is False
    assert browser.incompatible_reason == "No cipher suite in common"


def test_tls13_server_groups_without_a_match_falls_back_to_tls12():
    # Server offers TLS 1.3 only with an exotic group the client never sends,
    # plus TLS 1.2 ECDHE. The client should fall back to TLS 1.2.
    host = HostResult(
        target="fb", hostname="fb", port=443, reachable=True,
        supports_tls13=True,
        protocols=_protocols({"TLSv1.2", "TLSv1.3"}),
        ciphers=[
            _cipher("TLS_AES_128_GCM_SHA256", "TLSv1.3", bits=128),
            _cipher("ECDHE-RSA-AES128-GCM-SHA256", "TLSv1.2", bits=128),
        ],
        key_exchange_groups=[
            KeyExchangeGroup(name="ffdhe2048", code=0x0100, kind="classical"),
        ],
        kex_groups_checked=True,
        preferred_kex_group="ffdhe2048",
    )
    sim = simulate_client(host, _profile("chrome-70-win10"))
    assert sim.connects is True
    assert sim.protocol == "TLSv1.2"
    assert sim.key_exchange_group is None
