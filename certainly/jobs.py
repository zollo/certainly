"""Job queue and job lifecycle management.

A submitted scan becomes a *job* with a unique id. Jobs are executed either:

* on a Celery worker (default, production) — the API publishes the
  ``certainly.scan`` task and returns immediately with a job id; or
* inline / synchronously (``CERTAINLY_USE_INLINE_WORKER=true``) — handy for
  local development and tests without a separate worker process.

Job records (status + results) are persisted in Redis as JSON so any API
process can read them. When Redis is unavailable (inline dev mode) an
in-process dictionary is used instead.
"""
from __future__ import annotations

import secrets
import time
import uuid
from datetime import UTC, datetime, timedelta

from .cache import ResultCache
from .config import Settings, get_settings
from .models import JobResult, JobStatus
from .scanner import analyze_targets, parse_target, simulate_host

_JOB_PREFIX = "certainly:job:"
_SHARE_PREFIX = "certainly:share:"

# In-process fallback stores (used when Redis is not configured/available).
_MEMORY_JOBS: dict[str, str] = {}
# Shares map id -> (expiry_epoch_seconds, payload_json).
_MEMORY_SHARES: dict[str, tuple[float, str]] = {}


class QueueUnavailableError(RuntimeError):
    """Raised when a scan cannot be queued because Redis is unreachable.

    This is deliberately surfaced (as HTTP 503) rather than silently running
    the scan inline: doing heavy synchronous work inside the API process would
    risk request timeouts and tie up web workers. Set
    ``CERTAINLY_USE_INLINE_WORKER=true`` to run scans in-process on purpose.
    """


class InvalidScanRequest(ValueError):
    """A scan request failed validation (empty or too many targets).

    Surfaced as HTTP 422 by the API layer.
    """


class SharingDisabledError(ValueError):
    """A scan asked to be shared while public sharing is turned off.

    A permanent, caller-fault condition (not a transient runtime failure), so
    it derives from ``ValueError`` rather than ``RuntimeError``. Surfaced as
    HTTP 403 by the API layer.
    """


# --------------------------------------------------------------------------- #
# Redis / queue plumbing
# --------------------------------------------------------------------------- #
def get_redis(settings: Settings):
    """Return a Redis client, or ``None`` if it cannot be reached."""
    try:
        import redis  # imported lazily so the package works without redis installed
    except ImportError:  # pragma: no cover
        return None
    try:
        client = redis.Redis.from_url(settings.redis_url, decode_responses=True)
        client.ping()
        return client
    except Exception:
        return None


# --------------------------------------------------------------------------- #
# Job persistence
# --------------------------------------------------------------------------- #
class JobStore:
    def __init__(self, redis_client, ttl_seconds: int):
        self._redis = redis_client
        self._ttl = ttl_seconds

    @staticmethod
    def _key(job_id: str) -> str:
        return f"{_JOB_PREFIX}{job_id}"

    def save(self, job: JobResult) -> None:
        payload = job.model_dump_json()
        if self._redis is not None:
            try:
                self._redis.set(self._key(job.job_id), payload, ex=self._ttl)
                return
            except Exception:
                pass
        _MEMORY_JOBS[job.job_id] = payload

    def get(self, job_id: str) -> JobResult | None:
        payload = None
        if self._redis is not None:
            try:
                payload = self._redis.get(self._key(job_id))
            except Exception:
                payload = None
        if payload is None:
            payload = _MEMORY_JOBS.get(job_id)
        if payload is None:
            return None
        try:
            return JobResult.model_validate_json(payload)
        except Exception:
            return None


def _store_for(settings: Settings) -> JobStore:
    return JobStore(get_redis(settings), settings.job_result_ttl_seconds)


class ShareStore:
    """Persistence for publicly shared results.

    A share is a finished :class:`JobResult` stored under an unguessable token
    with a TTL, so it disappears automatically after it expires. Uses Redis
    when available, with an in-process fallback (with manual expiry) otherwise.
    """

    def __init__(self, redis_client, ttl_seconds: int):
        self._redis = redis_client
        self._ttl = ttl_seconds

    @staticmethod
    def _key(share_id: str) -> str:
        return f"{_SHARE_PREFIX}{share_id}"

    def save(self, share_id: str, job: JobResult) -> None:
        payload = job.model_dump_json()
        if self._redis is not None:
            try:
                self._redis.set(self._key(share_id), payload, ex=self._ttl)
                return
            except Exception:
                pass
        _MEMORY_SHARES[share_id] = (time.time() + self._ttl, payload)

    def get(self, share_id: str) -> JobResult | None:
        payload = None
        if self._redis is not None:
            try:
                payload = self._redis.get(self._key(share_id))
            except Exception:
                payload = None
        if payload is None:
            entry = _MEMORY_SHARES.get(share_id)
            if entry is not None:
                expiry, stored = entry
                if time.time() >= expiry:
                    _MEMORY_SHARES.pop(share_id, None)  # lazily evict expired
                else:
                    payload = stored
        if payload is None:
            return None
        try:
            return JobResult.model_validate_json(payload)
        except Exception:
            return None


def _share_store_for(settings: Settings) -> ShareStore:
    return ShareStore(get_redis(settings), settings.share_ttl_seconds)


# --------------------------------------------------------------------------- #
# Public API used by the web layer
# --------------------------------------------------------------------------- #
def _submit_scan(targets: list[str], bypass_cache: bool, share: bool = False,
                 simulate_clients: bool = False,
                 settings: Settings | None = None) -> JobResult:
    """Mint a job for ``targets`` and enqueue (or run) it.

    Internal primitive behind :func:`submit_scan_request`, which is the public,
    validated entry point. Callers should go through ``submit_scan_request``.

    Returns the initial :class:`JobResult` (status ``queued``). The heavy work
    happens later on a worker unless inline mode is enabled. When ``share`` is
    requested (and sharing is enabled), a share token is minted now and the
    finished result is persisted publicly when the job completes.
    """
    settings = settings or get_settings()
    store = _store_for(settings)

    job = JobResult(
        job_id=uuid.uuid4().hex,
        status=JobStatus.QUEUED,
        submitted_at=datetime.now(UTC),
        targets=targets,
    )
    if share and settings.enable_sharing:
        job.share_id = secrets.token_urlsafe(16)
        job.share_expires_at = (
            datetime.now(UTC) + timedelta(seconds=settings.share_ttl_seconds)
        )
    store.save(job)

    if settings.use_inline_worker:
        execute_job(job.job_id, targets, bypass_cache, simulate_clients)
        refreshed = store.get(job.job_id)
        return refreshed or job

    redis_client = get_redis(settings)
    if redis_client is None:
        # Fail fast rather than silently running a heavy scan synchronously in
        # the API process. Inline execution is opt-in via USE_INLINE_WORKER.
        raise QueueUnavailableError(
            "Job queue is unavailable (cannot reach Redis). Ensure Redis is "
            "running, or set CERTAINLY_USE_INLINE_WORKER=true to run scans "
            "in-process."
        )

    from .celery_app import scan

    try:
        # retry=False: a dead broker should answer 503 now, not hang the request.
        # Attach simulate_clients only when it is on, so an ordinary scan still
        # matches the 3-argument task a worker on the previous build runs and the
        # default path keeps working across a rolling upgrade. A simulate=true
        # scan reaching a not-yet-upgraded worker fails and can be retried — the
        # feature is opt-in, so that window affects nobody using it by default.
        extra = {"simulate_clients": True} if simulate_clients else {}
        scan.apply_async(
            (job.job_id, targets, bypass_cache),
            kwargs=extra or None, retry=False,
        )
    except Exception as exc:
        job.status = JobStatus.FAILED
        job.error = "Job queue is unavailable."
        job.finished_at = datetime.now(UTC)
        store.save(job)
        raise QueueUnavailableError(
            "Job queue is unavailable (cannot publish to Redis)."
        ) from exc
    return job


def submit_scan_request(
    targets: list[str],
    *,
    bypass_cache: bool = False,
    share: bool = False,
    simulate_clients: bool = False,
    settings: Settings | None = None,
) -> JobResult:
    """Validate a scan request and enqueue it.

    The single entry point for ``POST /api/scan`` (the MCP ``scan`` tool runs
    that route). Raises :class:`InvalidScanRequest`, :class:`SharingDisabledError`,
    or :class:`QueueUnavailableError`, which the route maps to 422, 403 and 503.
    """
    settings = settings or get_settings()
    cleaned = [t.strip() for t in targets if t and t.strip()]
    if not cleaned:
        raise InvalidScanRequest("No valid targets provided.")

    limit = settings.max_targets_per_request
    if len(cleaned) > limit:
        raise InvalidScanRequest(
            f"Too many targets: {len(cleaned)} provided, maximum is {limit}."
        )

    if share and not settings.enable_sharing:
        raise SharingDisabledError("Public sharing is disabled on this server.")

    return _submit_scan(
        cleaned, bypass_cache=bypass_cache, share=share,
        simulate_clients=simulate_clients, settings=settings,
    )


def get_share(share_id: str, settings: Settings | None = None) -> JobResult | None:
    """Return a publicly shared result by token, or ``None`` if expired/absent."""
    settings = settings or get_settings()
    return _share_store_for(settings).get(share_id)


# How long past the job timeout a RUNNING job is reported failed: past the Celery
# hard limit, so its worker was killed or lost and nothing will update it.
_STALE_GRACE_SECONDS = 60


def get_job(job_id: str, settings: Settings | None = None) -> JobResult | None:
    settings = settings or get_settings()
    store = _store_for(settings)
    job = store.get(job_id)
    if job is not None and job.status == JobStatus.RUNNING and job.started_at is not None:
        deadline = job.started_at + timedelta(
            seconds=settings.job_timeout_seconds + _STALE_GRACE_SECONDS
        )
        now = datetime.now(UTC)
        if now > deadline:
            job.status = JobStatus.FAILED
            job.error = "The scan did not finish in time (timed out, or its worker stopped)."
            job.finished_at = deadline
            store.save(job)
    return job


def execute_job(job_id: str, targets: list[str], bypass_cache: bool,
                simulate_clients: bool = False) -> None:
    """Run a scan job. This is what the Celery worker runs.

    It reconstructs its dependencies from configuration so it is safe to call
    in a fresh worker process.
    """
    settings = get_settings()
    store = _store_for(settings)
    cache = ResultCache(get_redis(settings), settings.cache_ttl_seconds)

    job = store.get(job_id) or JobResult(
        job_id=job_id, status=JobStatus.QUEUED,
        submitted_at=datetime.now(UTC), targets=targets,
    )
    job.status = JobStatus.RUNNING
    job.started_at = datetime.now(UTC)
    store.save(job)

    try:
        results = _scan_with_cache(targets, bypass_cache, settings, cache,
                                   simulate_clients)
        job.results = results
        job.status = JobStatus.FINISHED
    except Exception as exc:  # includes Celery's SoftTimeLimitExceeded
        job.status = JobStatus.FAILED
        job.error = str(exc) or type(exc).__name__
    finally:
        job.finished_at = datetime.now(UTC)
        store.save(job)

    # Publish the shareable copy once the scan has finished successfully.
    if job.status == JobStatus.FINISHED and job.share_id and settings.enable_sharing:
        _share_store_for(settings).save(job.share_id, job)


def _scan_with_cache(targets: list[str], bypass_cache: bool,
                     settings: Settings, cache: ResultCache,
                     simulate_clients: bool = False):
    """Return results for ``targets``, using the cache where possible."""
    results_by_index: dict[int, object] = {}
    to_scan: list[tuple[int, str]] = []

    for index, raw in enumerate(targets):
        if bypass_cache or not cache.enabled:
            to_scan.append((index, raw))
            continue
        try:
            parsed = parse_target(raw, settings.default_port)
        except ValueError:
            to_scan.append((index, raw))
            continue
        cached = cache.get(parsed.hostname, parsed.port)
        if cached is not None:
            results_by_index[index] = cached
        else:
            to_scan.append((index, raw))

    if to_scan:
        scanned = analyze_targets(
            [raw for _i, raw in to_scan],
            default_port=settings.default_port,
            timeout=settings.connect_timeout,
            concurrency=settings.scan_concurrency,
            probe_workers=settings.probe_concurrency,
            check_caa=settings.check_caa,
            doh_url=settings.caa_doh_url,
            check_revocation=settings.check_revocation,
        )
        for (index, _raw), result in zip(to_scan, scanned, strict=True):
            if result.reachable:
                cache.set(result)
            results_by_index[index] = result

    final = [results_by_index[i] for i in range(len(targets))]

    # Client handshake simulation is a pure function of each host's measured
    # capabilities, so it is layered on here (after caching) rather than baked
    # into the scan: the cache stays simulation-independent, and the result is
    # the same whether a host was freshly scanned or served from cache.
    if simulate_clients:
        for result in final:
            if result.reachable:
                result.client_simulations = simulate_host(result)
                result.client_sim_checked = True

    return final
