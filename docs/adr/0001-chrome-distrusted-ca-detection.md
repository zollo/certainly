# ADR 0001: Flag chains anchored to CAs distrusted by browser root programs

Status: accepted (2026-12-04)

## Context

Browser root programs periodically remove trust from a CA owner. The Chrome Root
Store's removal of **Chunghwa Telecom** and **NETLOCK**
([announcement](https://blog.google/security/keeping-https-connections-safe-in-chrome/))
is the first one Certainly tracks: beginning with Chrome 139, Chrome no longer
trusts TLS server-authentication certificates that chain to the affected roots
when the certificate's earliest Signed Certificate Timestamp (SCT) is dated
after **2025-07-31 23:59:59 UTC**. Certificates issued on or before that moment
keep validating for now but must be migrated.

Affected roots:

- Chunghwa Telecom — `OU=ePKI Root Certification Authority`
- Chunghwa Telecom — `CN=HiPKI Root CA - G1`
- NETLOCK — `CN=NetLock Arany (Class Gold) Főtanúsítvány`

A scanner that only validates a chain against the local trust store would miss
this: such certificates still chain to a locally-trusted root today, yet a
majority of real users (on Chrome) will see the connection rejected once their
certificate crosses the cutoff.

## Decision

- **Detect by root identity.** `certainly/scanner/distrust.py` holds a small
  registry of distrusted roots keyed by their distinguished-name attributes. A
  chain matches if any presented certificate's *subject* matches a root (the
  root itself was sent) or any certificate's *issuer* matches a root (the
  intermediate the root signed was sent — servers present this even when they
  omit the root). This mirrors how Chrome specifies the constraint (per root)
  and needs no constantly-updated intermediate list.
- **Proxy the SCT date with `notBefore`.** Certainly counts embedded SCTs but
  does not parse their timestamps; a certificate's `notBefore` is at or before
  its SCT time under normal issuance, so it is a safe, slightly conservative
  proxy for the cutoff comparison.
- **Grade impact:**
  - *Issued after the cutoff* → **critical** finding, treated as a hard trust
    failure (like an untrusted/self-signed certificate): the grade is forced to
    **F**. Rationale: Chrome actively rejects the connection, so for most users
    the site is broken — equivalent in severity to an untrusted certificate.
  - *Issued on or before the cutoff* (grace window) → **medium** finding and the
    score is capped at **80** (grade **A** at best, never **A+**). Rationale: it
    still validates everywhere today, so failing it would be wrong, but the
    trust anchor is being wound down and any renewal/reissue will break, so it
    should not score as pristine.
- **Surface everywhere.** The condition is reported as a per-host finding (so it
  appears in the UI Findings list, the REST API and the MCP `get_job` result
  like every other finding) and as a structured `ca_distrust` object on the host
  result, which the UI also renders as a summary tile and a certificate-detail
  row.

## Consequences

- Adding a future distrust action (another CA, another program, or a different
  cutoff) is a new entry in `_DISTRUSTED_ROOTS`; the matching, scoring and
  presentation are generic over the `program`/`effective_date` fields.
- Detection is identity-based, not cryptographic-chain-verified, so a
  certificate that merely *names* a distrusted root as its issuer without being
  signed by it would also be flagged. For a public advisory tool this is
  acceptable and matches how the distrust is specified.
