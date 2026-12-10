"""Celery application: the scan queue.

The API publishes :func:`scan` to the ``certainly`` queue on Redis and a worker
(``python -m certainly.worker``) runs it. There is no result backend: job
status and results live in the job store (:mod:`certainly.jobs`), and there is
no beat, because nothing is scheduled.
"""
from __future__ import annotations

import logging

from celery import Celery
from celery.signals import setup_logging
from zollo_platform.observability import configure_logging

from .config import get_settings

QUEUE = "certainly"

_settings = get_settings()

celery_app = Celery("certainly", broker=_settings.redis_url)
celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    task_ignore_result=True,
    task_default_queue=QUEUE,
    timezone="UTC",
    enable_utc=True,
    # Fail fast when the API publishes and Redis is down (jobs.py turns it into a 503).
    broker_connection_timeout=3,
    broker_connection_retry_on_startup=True,
    # Scans are long; don't let one worker process hoard several.
    worker_prefetch_multiplier=1,
    # A scan over its budget raises SoftTimeLimitExceeded inside execute_job, which
    # marks the job failed; the hard limit kills a process stuck in C code.
    task_soft_time_limit=_settings.job_timeout_seconds,
    task_time_limit=_settings.job_timeout_seconds + 30,
)


@setup_logging.connect
def _json_logs(loglevel: int | str | None = None, **_: object) -> None:
    """Log JSON lines to stdout like the API, at the worker's --loglevel."""
    if isinstance(loglevel, int):
        loglevel = logging.getLevelName(loglevel)
    configure_logging("certainly-worker", level=loglevel or "INFO")


@celery_app.task(name="certainly.scan")
def scan(job_id: str, targets: list[str], bypass_cache: bool,
         simulate_clients: bool = False) -> None:
    """Run one scan job (see :func:`certainly.jobs.execute_job`).

    ``simulate_clients`` defaults off so a worker on this build still accepts a
    scan published without it by an API on the previous build (the default,
    overwhelmingly common path stays compatible across a rolling upgrade).
    """
    from .jobs import execute_job

    execute_job(job_id, targets, bypass_cache, simulate_clients)
