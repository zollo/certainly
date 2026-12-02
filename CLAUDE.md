# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

Certainly is a self-hostable SSL/TLS analyzer (an open-source alternative to Qualys SSL Labs).
It scans one or more servers' certificates, protocols and cipher suites and scores each 0–100
with a letter grade (A+ … F). The web UI is a thin client of an unauthenticated REST API.
Live at https://certainly.zollo.net.

## Commands

```bash
pip install -r requirements.txt -e ".[dev]"
pytest -q                                   # no Redis or network needed: the scanner is stubbed
pytest tests/test_scoring.py
uvicorn certainly.main:app --reload         # API + UI on :8000
python -m certainly.worker                  # RQ worker (needs CERTAINLY_REDIS_URL)
docker compose up --build                   # redis + api + worker
```

`CERTAINLY_USE_INLINE_WORKER=true` runs scans inside the API process (local dev only; no Redis).

## Architecture

**One package, one image** (`certainly/`, `Dockerfile`): the same image is the API/web process
(`uvicorn certainly.main:app`) or a worker (`python -m certainly.worker`), chosen by the command.
Redis is the RQ job queue, the result cache and the share store; there is no database.

- `main.py`: FastAPI app. `/api/health`, `/api/version`, `/api/config`, `POST /api/scan` (returns
  a job id), `GET /api/jobs/{id}` and `/status`, `GET /api/shares/{id}`; serves the static UI at
  `/` and `/s/{share_id}`. Interactive docs at `/docs`.
- `jobs.py`: job lifecycle. Jobs and shares are JSON in Redis (`certainly:job:`,
  `certainly:share:`), with an in-memory fallback when Redis isn't configured. If Redis is down
  in queue mode the API returns 503 (`QueueUnavailableError`) rather than scanning inline.
- `cache.py`: per `host:port` result cache in Redis (`CERTAINLY_CACHE_TTL_SECONDS`); a no-op
  without Redis.
- `scanner/`: `analyzer.py` (parse targets, run hosts concurrently), `tls.py` (protocol and
  cipher probes in parallel), `certificate.py`, `revocation.py` (OCSP/CRL, live OCSP status),
  `caa.py` (DNS CAA over DoH), `http_checks.py`, and `scoring.py` (weighted protocol / key
  exchange / cipher components plus caps for weak conditions; the methodology follows the SSL
  Labs rating guide).
- `mcp_server.py`: MCP server (FastMCP) whose tools (`health`, `version`, `get_config`,
  `scan`, `get_job`, `get_job_status`, `get_share`) mirror the REST API. Both front ends share
  `jobs.submit_scan_request` (validation + enqueue) and the `presenters.py` response shapers
  (`build_submit_response`, `job_status_view`, `public_config`), so they never drift. Run with
  `python -m certainly.mcp_server` (stdio default; `CERTAINLY_MCP_TRANSPORT=streamable-http`
  for HTTP). Same image, another role, like the worker.
- `presenters.py`: outward-facing response/presentation shaping shared by `main.py` and
  `mcp_server.py`, kept above the job/queue and settings layers so those don't depend on
  web-facing shapes.
- `config.py`: `pydantic-settings`, `CERTAINLY_` prefix, every field documented with
  `Field(description=...)`; `.env.example` lists them all.
- `web/static/`: vanilla HTML/CSS/JS UI (light/dark), logo and icons; no build step.

## Gotchas

- List settings from the environment use `NoDecode` plus a splitter: pydantic-settings would
  otherwise JSON-decode them and crash on an empty or comma-separated value (this crash-looped
  v1.5.0 on `CERTAINLY_CORS_ALLOW_ORIGINS`).
- CORS is closed by default on purpose: the API is unauthenticated, and an open CORS policy
  would let any web page drive scans from a visitor's browser.
- Tests stub `jobs.analyze_targets`; never let a unit test reach the network.
- Build metadata (`CERTAINLY_VERSION`, `_GIT_COMMIT`, `_BUILD_DATE`) are build args declared
  late in the Dockerfile so they don't bust the pip layer cache.

## CI, releases & deployments

`.github/workflows/release.yml`: tests and a multi-arch image build on every PR; on push to `main`
it computes the next semver (Conventional Commits, seeded at v1.0.0), creates the release,
publishes a signed image `ghcr.io/zollo/certainly` and the chart
`oci://ghcr.io/zollo/charts/certainly`. PR titles must be Conventional Commits (`pr-title.yml`);
squash merge.

- `charts/certainly/`: Helm chart (API, workers with HPA, Redis; optional MCP server via
  `mcp.enabled`, exposed at `mcp.path` on the ingress hosts). Deployed by Argo CD from
  zollo/homelab-k8s `gitops/apps/certainly/{dev,prod}`.
- `deploy/truenas/`: legacy TrueNAS compose (being retired, see the Zollo Platform plan).

<!-- zollo-platform:begin (managed by zollo/platform tools/bootstrap; edit there) -->
## Zollo Platform

This repo is one of the Zollo Platform apps; shared patterns, workflows and Claude skills live in
[zollo/platform](https://github.com/zollo/platform). Long-form docs are in Notion (Homelab →
Zollo Platform). Write new code in Python unless this repo is already another language.

- **Before opening a PR, run the `zollo-pr-ready` skill**: repo checks → two-axis code review
  (`mattpocock-skills:code-review`, standards + spec, against `origin/main`) plus the built-in
  bug-focused `/code-review` → fix every reasonable finding and re-commit until clean → open the
  PR with a "Review" section listing what was fixed or skipped. Copilot review is not used.
- The `claude-review` check re-runs the review on every PR and posts one comment; address its
  reasonable findings the same way.
- PR titles are Conventional Commits (squash merge; the title drives the release version).
- Dependency updates come from Renovate (`renovate.json` extends the platform preset).
- Files marked "Managed by zollo/platform tools/bootstrap" are regenerated by that script; change
  them in zollo/platform.

## Agent skills

### Issue tracker

GitHub Issues for this repo, through `gh`. See `docs/agents/issue-tracker.md`.

### Triage labels

The five default roles (`needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`,
`wontfix`). See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: `GLOSSARY.md` and `docs/adr/` at the repo root, created when needed. See
`docs/agents/domain.md`.
<!-- zollo-platform:end -->
