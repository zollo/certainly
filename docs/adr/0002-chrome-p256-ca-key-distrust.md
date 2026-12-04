# ADR 0002: Analyse each chain certificate and flag Chrome's P-256 CA-key distrust

Status: accepted (2026-12-04)

## Context

Certainly already retrieved the server-presented certificate chain, but only the
**leaf** was analysed and surfaced; the intermediate(s) and root were parsed yet
never shown. Operators could not inspect a specific CA certificate in the chain.

Separately, the Chrome Root Program
([announcement](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o))
will, from **2027-03-15 00:00 UTC**, stop trusting any chain to a Chrome Root
Store root that includes a **CA certificate with an ECDSA P-256 (secp256r1)
key**. The scope is CA keys only — a leaf's own P-256 key is unaffected, and a
site with a P-256 leaf but P-384/RSA CA keys is fine. A certificate that
validates today will simply stop working in Chrome on that date, so operators
need advance warning and a way to see which CA certificate is the problem.

## Decision

- **Analyse every presented certificate individually.** Each entry of
  `HostResult.certificate_chain` is a full `CertificateInfo`. Two fields were
  added so the leaf and each CA certificate can be told apart:
  - `is_ca` — from `basicConstraints` (`CA:TRUE`).
  - `chain_role` — `leaf` (first entry), `root` (a later self-signed entry), or
    `intermediate`. Assigned by `scanner.certificate.classify_chain`.
  A `key_curve` field (the EC named curve, e.g. `secp256r1`) was also added so
  the curve is explicit rather than parsed out of the `key_type` string.
  All three default to safe values, so cached/shared payloads from before this
  change stay valid.
- **Flag P-256 CA keys.** `scoring._chrome_p256_ca_findings` scans the chain for
  certificates with `is_ca` **and** a P-256 key (the leaf is excluded because it
  is not a CA). It emits one **medium** finding naming the affected CA
  certificate(s), the 2027-03-15 cutoff, and the remediation (reissue from a
  non-P-256 CA).
- **Grade impact: cap at 80 (grade A, never A+), no hard fail.** The certificate
  is valid today, so failing it would be wrong; but it is a confirmed, dated
  browser distrust that *will* break the chain, so it must not score as
  pristine. This mirrors exactly how the grace-window CA distrust in ADR 0001 is
  treated. It is deliberately **not** an `F`: unlike an already-distrusted chain
  (ADR 0001, past cutoff), nothing is rejected yet.
- **Surface everywhere.** The finding flows through the UI Findings list, the
  REST API and the MCP `get_job` result like every other finding. The UI adds a
  "Certificate chain (N)" section where each certificate is individually
  expandable, with a role badge and a "Chrome will distrust" marker on any P-256
  CA certificate.

## Consequences

- Detection is on the **server-presented** chain. A P-256 root that the server
  omits (Chrome supplies it from its own store) is not seen; the subordinate CA,
  which servers almost always present, is what matters and is covered.
- P-256 CA keys are currently common, so many sites will now be capped at A until
  their CA migrates. That is intended: the warning is the point, and A (not A+)
  reflects a trust anchor on a near-term breakage path.
- Adding future key-distrust rules (another curve, another program) is a new
  predicate alongside `_is_p256`; the chain plumbing and presentation are
  generic.
