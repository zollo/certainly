# ADR 0003: Client handshake simulation

Status: accepted (2026-12-10)

## Context

Operators want to know not just *how good* a server's TLS configuration is, but
*who can actually connect to it*. A server that scores A+ by only offering TLS
1.3 is unreachable from an old Android handset or Internet Explorer; a server
that still accepts an IE 6 / Windows XP client is doing so with SSL 3.0 and
3DES. SSL Labs calls this "handshake simulation", and it is the missing piece
between Certainly's capability inventory and a real-world compatibility picture.

Certainly already measures everything a simulation needs: the protocol versions
a server accepts (`scanner.tls`), the exact cipher suites it offers **per
protocol** (cipher enumeration records the protocol each suite was seen on), the
TLS 1.3 key-exchange groups it supports and prefers (`scanner.groups`), and the
leaf certificate. So a client's outcome is fully determined by its own
capabilities intersected with those observations — no second probe is required.

## Decision

- **Simulate analytically, not over the wire.** A new module
  `scanner/client_sim.py` defines a `ClientProfile` (protocol range, ordered
  cipher-suite preference, TLS 1.3 groups, SNI support) for each reference
  client and computes a `ClientSimulation` per host by joining the profile with
  the host's measured capabilities. It makes no network calls, so it is
  deterministic, unit-testable offline, and free even across a 300-host scan.
  The negotiated protocol is the highest version both peers support where a
  cipher agreement exists (and, for TLS 1.3, a key-exchange group), with
  fall-back to lower versions — mirroring real version negotiation.

- **Opt-in per scan; off by default.** `ScanRequest.simulate_clients` (default
  `false`) gates it. The flag threads through `submit_scan_request` →
  the Celery task → `execute_job` → `_scan_with_cache`, where simulation is
  applied as a **post-step** over the final results (fresh or cached). Because
  the simulation is a pure function of a host's other fields, this keeps the
  per-host result **cache simulation-independent**: the cached scan is reused and
  simulations are layered on identically whether a host was freshly scanned or
  served from cache. The MCP `scan` tool gains the `simulate_clients` parameter
  automatically (it is generated from the OpenAPI schema).

- **Informational only — no score impact.** Like post-quantum readiness (ADR in
  the PQ work), client reachability does not change the numeric score or grade.
  It answers a different question (compatibility) from the posture score, and
  a well-configured modern server *should* turn legacy clients away.

- **Reference clients (initial set).** The ten clients requested for this
  feature, spanning the capability spectrum: IE 6 / Windows XP SP3 (SSL 3.0 /
  TLS 1.0, no SNI, RSA + 3DES/RC4, no AES/ECDHE/AEAD); Android 8.1 and 9.0
  (TLS ≤ 1.2, ECDHE AEAD, no TLS 1.3); Chrome 69 / Windows 7 (TLS ≤ 1.2);
  Chrome 70, 80 and 131 / Windows 10 (131 offers the `X25519MLKEM768`
  post-quantum hybrid group by default); Firefox 62 / Windows 7 (TLS ≤ 1.2) and
  Firefox 73 and 135 / Windows 10 (135 offers the PQ hybrid). Each profile
  reflects the client's *default* configuration at that release.

- **Surface everywhere.** Each reachable host result carries `client_sim_checked`
  and a `client_simulations` list (REST + MCP `get_job`, shared results). The UI
  adds a "Client handshake simulation (N/M connect)" section, enabled by an
  off-by-default checkbox on the scan form, showing each client's negotiated
  protocol, cipher, key-exchange group and compatibility warnings (obsolete
  protocol, no forward secrecy, weak cipher, no SNI), or why it cannot connect.

## Consequences

- **Cipher ordering is a known approximation.** Certainly does not probe the
  server's cipher *preference order*, so the negotiated suite is the first in the
  *client's* preference order that the server accepts. A server that enforces its
  own order may select a different (usually comparable) suite; connect/fail and
  the negotiated protocol version are unaffected and authoritative. This is
  documented in the module and the `ClientSimulation` model.
- **Signature-algorithm nuances are not modelled.** The enumerated cipher list
  already embeds the server's certificate auth type, so RSA-vs-ECDSA selection is
  correct; rare TLS 1.3-only signature-scheme incompatibilities are not.
- **SNI is reported, not inferred against the host.** A no-SNI client that
  connects is flagged ("may receive the default certificate on a name-based
  virtual host") rather than guessing whether this particular host is
  SNI-dependent.
- **Adding or trimming clients is data-only** — a new `ClientProfile` entry in
  `CLIENT_PROFILES`; the engine, API, MCP and UI are generic over the list.
  Candidate additions for a fuller picture (Safari/iOS, Java 8/11/17, OpenSSL
  1.0.2/1.1.1/3.x, Android 4.4/7, IE 11 / Windows 7) slot in the same way.
