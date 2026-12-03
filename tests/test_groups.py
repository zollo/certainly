"""Tests for TLS 1.3 key-exchange group and cipher probing.

The wire format is checked with a crafted HelloRetryRequest (no network), and the
full probe path is exercised against a loopback TLS 1.3 server (no external
network), so a supporting group and the server's cipher suites are detected for
real.
"""
from __future__ import annotations

import datetime
import socket
import ssl
import struct
import threading

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from certainly.scanner import groups


def test_registry_is_consistent():
    # Code points are unique and the post_quantum flag follows the kind.
    codes = [g.code for g in groups.GROUP_SPECS]
    assert len(codes) == len(set(codes))
    x = groups.GROUP_BY_CODE[0x11EC]
    assert x.name == "X25519MLKEM768" and x.post_quantum and x.recommended
    assert not groups.GROUP_BY_CODE[0x001D].post_quantum  # x25519 is classical
    assert groups.GROUP_BY_CODE[0x6399].obsolete  # Kyber draft is obsolete
    assert not groups.GROUP_BY_CODE[0x11EB].obsolete  # SecP256r1MLKEM768 is standard


def test_client_hello_offers_group_with_empty_key_share():
    hello = groups.build_client_hello("example.com", [0x11EC])
    assert hello[0] == groups._CONTENT_HANDSHAKE
    # The offered group's code point appears in the (small) ClientHello body.
    assert b"\x11\xec" in hello
    # An empty key_share extension (type 51, length 2, body 0x0000) is present.
    assert struct.pack(">HHH", groups._EXT_KEY_SHARE, 2, 0) in hello


def _hrr(group_code: int, cipher: int = 0x1301) -> bytes:
    """Build a minimal HelloRetryRequest selecting ``group_code``."""
    key_share = struct.pack(">HHH", groups._EXT_KEY_SHARE, 2, group_code)
    sv = struct.pack(">HHH", groups._EXT_SUPPORTED_VERSIONS, 2, 0x0304)
    exts = key_share + sv
    body = (
        struct.pack(">H", 0x0303)        # legacy_version
        + groups._HRR_RANDOM             # the HRR magic random
        + b"\x00"                        # empty session id
        + struct.pack(">H", cipher)      # cipher_suite
        + b"\x00"                        # compression
        + struct.pack(">H", len(exts)) + exts
    )
    return bytes([groups._HS_SERVER_HELLO]) + struct.pack(">I", len(body))[1:] + body


def test_parse_server_hello_reads_cipher_and_group():
    cipher, group = groups._parse_server_hello(_hrr(0x11EC, 0x1302))
    assert cipher == 0x1302
    assert group == 0x11EC


def test_parse_rejects_non_hrr_server_hello():
    # A ServerHello whose random is not the HRR magic is not trusted for
    # support detection (we forced an empty key_share, so a real answer is HRR).
    hrr = bytearray(_hrr(0x11EC))
    # Flip a byte of the 32-byte random (starts after type(1)+len(3)+version(2)).
    hrr[6] ^= 0xFF
    assert groups._parse_server_hello(bytes(hrr)) == (None, None)


class _LoopbackTLS13:
    """A throwaway loopback TLS 1.3 server for end-to-end probing tests."""

    def __init__(self, tmp_dir):
        self._tmp_dir = tmp_dir
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
        now = datetime.datetime.now(datetime.UTC)
        cert = (
            x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(1)
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .sign(key, hashes.SHA256())
        )
        self._ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        self._ctx.load_cert_chain(
            self._write("cert.pem", cert.public_bytes(serialization.Encoding.PEM)),
            self._write("key.pem", key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption())),
        )
        self._sock = socket.socket()
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(32)
        self.port = self._sock.getsockname()[1]
        self._stop = False
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _write(self, name: str, data: bytes) -> str:
        path = self._tmp_dir / name
        path.write_bytes(data)
        return str(path)

    def _serve(self):
        while not self._stop:
            try:
                conn, _ = self._sock.accept()
            except OSError:
                break

            def handle(conn=conn):
                try:
                    tls = self._ctx.wrap_socket(conn, server_side=True)
                    tls.close()
                except Exception:
                    try:
                        conn.close()
                    except OSError:
                        pass

            threading.Thread(target=handle, daemon=True).start()

    def close(self):
        self._stop = True
        self._sock.close()


@pytest.fixture
def tls13_server(tmp_path):
    server = _LoopbackTLS13(tmp_path)
    try:
        yield server
    finally:
        server.close()


def test_probe_groups_detects_classical_group(tls13_server):
    result = groups.probe_groups("localhost", tls13_server.port, 4.0, 8)
    names = {g.name for g in result.supported}
    # OpenSSL always supports these classical groups.
    assert "x25519" in names
    assert "secp256r1" in names
    # The pre-standardisation Kyber draft code points are not supported.
    assert "X25519Kyber768Draft00" not in names
    # A preferred group is chosen and matches one of the supported groups.
    assert result.preferred is not None
    assert result.preferred.code in {g.code for g in result.supported}


def test_probe_tls13_ciphers_against_loopback(tls13_server):
    codes = groups.probe_tls13_ciphers("localhost", tls13_server.port, [0x001D], 4.0, 8)
    names = {groups.TLS13_CIPHERS[c][0] for c in codes}
    assert "TLS_AES_256_GCM_SHA384" in names
    assert "TLS_AES_128_GCM_SHA256" in names
