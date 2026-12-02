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
python -m certainly.worker                  # Celery worker (needs CERTAINLY_REDIS_URL)
docker compose up --build                   # redis + api + worker
```

`CERTAINLY_USE_INLINE_WORKER=true` runs scans inside the API process (local dev only; no Redis).

## Architecture

**Shared code** comes from the `zollo-platform` package (zollo/platform `python/`, installed
from its GitHub release wheel): JSON logging with request ids + Prometheus `/metrics`
(`install_observability`), the OpenAPI-generated MCP server and the OpenAPI export CLI. Fix
shared behaviour there and bump the wheel version here.

**One package, one image** (`certainly/`, `Dockerfile`): the same image is the API/web process
(`uvicorn certainly.main:app`) or a worker (`python -m certainly.worker`), chosen by the command.
Redis is the Celery broker, the result cache and the share store; there is no database.

- `celery_app.py`: the Celery app (queue `certainly`, JSON, no result backend, no beat) and
  its one task `certainly.scan`, which calls `jobs.execute_job`. Soft/hard time limits come
  from `CERTAINLY_JOB_TIMEOUT_SECONDS` (a timed-out job is marked failed);
  `CERTAINLY_WORKER_CONCURRENCY` is `--concurrency`. Early ack: a job whose worker dies is
  not retried; `jobs.get_job` reports a RUNNING job failed once it is past the timeout + 60 s.
  Compose health: `celery -A certainly.celery_app inspect ping -d celery@$HOSTNAME` (no k8s
  liveness probe by default: a Redis blip would restart every worker mid-scan).
- `main.py`: FastAPI app. `/api/health`, `/api/version`, `/api/config`, `POST /api/scan` (returns
  a job id), `GET /api/jobs/{id}` and `/status`, `GET /api/shares/{id}`; serves the static UI at
  `/` and `/s/{share_id}`. Interactive docs at `/docs`.
- `jobs.py`: job lifecycle. Jobs and shares are JSON in Redis (`certainly:job:`,
  `certainly:share:`), with an in-memory fallback when Redis isn't configured. If Redis is down
  in queue mode (or publishing fails) the API returns 503 (`QueueUnavailableError`) rather than
  scanning inline.
- `cache.py`: per `host:port` result cache in Redis (`CERTAINLY_CACHE_TTL_SECONDS`); a no-op
  without Redis.
- `scanner/`: `analyzer.py` (parse targets, run hosts concurrently), `tls.py` (protocol and
  cipher probes in parallel), `certificate.py`, `revocation.py` (OCSP/CRL, live OCSP status),
  `caa.py` (DNS CAA over DoH), `http_checks.py`, and `scoring.py` (weighted protocol / key
  exchange / cipher components plus caps for weak conditions; the methodology follows the SSL
  Labs rating guide).
- `mcp_server.py`: MCP server at `/mcp`, served by the API process. Tools are **generated from
  `app.openapi()`** by `zollo_platform.mcp` (one per `operationId`, run in-process through the
  real route), so a new route is a new tool: give it an `operation_id` and a docstring (the
  tool description). `EXCLUDED` lists operations that aren't tools, with the reason. It is a
  public server (`resolve_user=None`): the API has no accounts. Tool calls run with the
  internal origin `MCP_INTERNAL_HOST`, so `create_scan` roots their links at
  `CERTAINLY_PUBLIC_BASE_URL` (root-relative when unset); REST callers get their own origin.
  `/metrics` (zollo-platform) answers 404 to proxied requests, since the ingress routes every
  path here; Prometheus scrapes the pod directly.
- `openapi_export.py`: writes `docs/openapi.json` and `docs/mcp-tools.json`, the published
  contract (`python -m certainly.openapi_export docs/openapi.json --mcp-tools
  docs/mcp-tools.json --version 1.0.0`, the package `__version__`); `tests/test_mcp.py` fails
  when they are stale.
- `presenters.py`: outward-facing response/presentation shaping for `main.py`, kept above the
  job/queue and settings layers so those don't depend on web-facing shapes.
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
- Build metadata: the build args `APP_VERSION`, `GIT_COMMIT`, `BUILD_TIME` (the platform images
  workflow's names) are declared late in the Dockerfile so they don't bust the pip layer cache,
  and mapped to `CERTAINLY_VERSION`, `_GIT_COMMIT`, `_BUILD_DATE`.

## CI, releases & deployments

`.github/workflows/ci.yml` is assembled from the zollo/platform reusable workflows (`@main`):
backend (`python-ci`: ruff, pytest incl. the `docs/` drift test, pip-audit), smoke
(`compose-smoke`: the compose stack boots; certainly's checks cover the UI, `/openapi.json`,
`/metrics` (200 direct, 404 proxied), a keyless MCP `tools/list`, a Celery ping and a scan run
end to end), chart-lint and security (gitleaks, CodeQL; a release needs it green). **Only on
push to `main`:** `version` (`release`) computes the next semver and creates the GitHub release;
`api-spec` attaches the versioned OpenAPI spec and MCP tool list; `images` builds
`ghcr.io/zollo/certainly` (amd64 + arm64), scans it with Grype, signs it with cosign, attests
provenance and attaches the SBOM (build args `APP_VERSION`/`GIT_COMMIT`/`BUILD_TIME`, mapped to
`CERTAINLY_*` in the Dockerfile); `chart` (`chart-publish`) publishes the Helm chart. PR titles
must be Conventional Commits (`pr-title.yml`); squash merge. Change shared CI behaviour in
zollo/platform, not here.

- `charts/certainly/`: Helm chart (API with `/mcp`, Celery workers with HPA, Redis). Names,
  labels, Services (`<fullname>-api`), PodDisruptionBudgets, the worker Deployment and the
  optional `metrics.serviceMonitor` come from the `zollo-app` library chart (zollo/platform
  `charts/zollo-app`); Redis uses `stablePodLabels`, so a release doesn't restart it. Run
  `helm dependency build charts/certainly` before `helm lint` or `helm template`. Deployed by
  Argo CD from zollo/homelab-k8s `gitops/apps/certainly/{dev,prod}`.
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
