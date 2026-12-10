"""The Celery queue path: publishing, a dead broker, and job failures."""
from datetime import UTC, datetime, timedelta

import pytest
from celery.exceptions import SoftTimeLimitExceeded

from certainly import celery_app, jobs
from certainly.config import Settings
from certainly.models import JobResult, JobStatus


@pytest.fixture
def queued(monkeypatch):
    """Queue mode with a reachable (fake) Redis; captures published tasks."""
    sent: list[tuple] = []
    monkeypatch.setattr(jobs, "get_redis", lambda settings: None)
    monkeypatch.setattr(
        celery_app.scan, "apply_async",
        lambda args, **kwargs: sent.append((args, kwargs)),
    )
    return sent


def _settings(**overrides) -> Settings:
    return Settings(use_inline_worker=False, **overrides)


def test_scan_is_published_to_celery(queued, monkeypatch):
    monkeypatch.setattr(jobs, "get_redis", lambda settings: object())
    job = jobs.submit_scan_request(["example.com"], settings=_settings())

    assert job.status == JobStatus.QUEUED
    # Default scan: no extra kwarg, so an old 3-argument worker still accepts it.
    assert queued == [((job.job_id, ["example.com"], False), {"kwargs": None, "retry": False})]


def test_simulate_clients_published_as_task_kwarg(queued, monkeypatch):
    monkeypatch.setattr(jobs, "get_redis", lambda settings: object())
    job = jobs.submit_scan_request(
        ["example.com"], simulate_clients=True, settings=_settings())
    assert queued == [(
        (job.job_id, ["example.com"], False),
        {"kwargs": {"simulate_clients": True}, "retry": False},
    )]


def test_no_redis_is_queue_unavailable(queued):
    with pytest.raises(jobs.QueueUnavailableError):
        jobs.submit_scan_request(["example.com"], settings=_settings())
    assert queued == []


def test_publish_failure_is_queue_unavailable(monkeypatch):
    monkeypatch.setattr(jobs, "get_redis", lambda settings: object())

    def broker_down(args, **kwargs):
        raise ConnectionRefusedError("broker down")

    monkeypatch.setattr(celery_app.scan, "apply_async", broker_down)
    with pytest.raises(jobs.QueueUnavailableError):
        jobs.submit_scan_request(["example.com"], settings=_settings())


def test_task_runs_execute_job(monkeypatch):
    calls = []
    monkeypatch.setattr(jobs, "execute_job", lambda *args: calls.append(args))
    celery_app.scan.run("abc", ["example.com"], True)
    # execute_job also receives simulate_clients (defaults off).
    assert calls == [("abc", ["example.com"], True, False)]


def test_timed_out_job_is_marked_failed(monkeypatch):
    def too_slow(*args, **kwargs):
        raise SoftTimeLimitExceeded()

    monkeypatch.setattr(jobs, "analyze_targets", too_slow)
    monkeypatch.setattr(jobs, "get_redis", lambda settings: None)
    jobs.JobStore(None, 60).save(JobResult(
        job_id="slow", status=JobStatus.QUEUED,
        submitted_at=datetime.now(UTC), targets=["example.com"],
    ))

    jobs.execute_job("slow", ["example.com"], bypass_cache=True)

    job = jobs.get_job("slow")
    assert job.status == JobStatus.FAILED
    assert job.error
    assert job.finished_at is not None


def test_task_limits_follow_job_timeout():
    timeout = celery_app._settings.job_timeout_seconds
    assert celery_app.celery_app.conf.task_soft_time_limit == timeout
    assert celery_app.celery_app.conf.task_time_limit == timeout + 30


def test_publish_failure_marks_the_job_failed(monkeypatch):
    monkeypatch.setattr(jobs, "get_redis", lambda settings: object())
    saved: list[JobResult] = []
    monkeypatch.setattr(jobs.JobStore, "save", lambda self, job: saved.append(job.model_copy()))

    def broker_down(args, **kwargs):
        raise ConnectionRefusedError("broker down")

    monkeypatch.setattr(celery_app.scan, "apply_async", broker_down)
    with pytest.raises(jobs.QueueUnavailableError):
        jobs.submit_scan_request(["example.com"], settings=_settings())
    assert saved[-1].status == JobStatus.FAILED


def _running(job_id: str, started_seconds_ago: int) -> None:
    now = datetime.now(UTC)
    jobs.JobStore(None, 60).save(JobResult(
        job_id=job_id, status=JobStatus.RUNNING, submitted_at=now,
        started_at=now - timedelta(seconds=started_seconds_ago), targets=["example.com"],
    ))


def test_job_lost_past_the_timeout_reads_as_failed(monkeypatch):
    monkeypatch.setattr(jobs, "get_redis", lambda settings: None)
    settings = _settings(job_timeout_seconds=60)
    _running("lost", started_seconds_ago=60 + jobs._STALE_GRACE_SECONDS + 5)
    _running("busy", started_seconds_ago=30)

    lost = jobs.get_job("lost", settings=settings)
    assert lost.status == JobStatus.FAILED
    assert lost.error and lost.finished_at is not None
    assert jobs.get_job("busy", settings=settings).status == JobStatus.RUNNING
    # Saved, so every reader (and a later status poll) sees the same answer.
    assert jobs.JobStore(None, 60).get("lost").status == JobStatus.FAILED
