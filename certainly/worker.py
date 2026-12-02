"""Celery worker entrypoint.

Run with ``python -m certainly.worker``. The worker consumes scan jobs from the
``certainly`` queue and runs them via :func:`certainly.jobs.execute_job`, up to
``CERTAINLY_WORKER_CONCURRENCY`` at a time. Health check:
``celery -A certainly.celery_app inspect ping -d celery@$HOSTNAME``.
"""
from __future__ import annotations

import sys

from .celery_app import QUEUE, celery_app
from .config import get_settings


def main() -> int:
    settings = get_settings()
    celery_app.worker_main([
        "worker",
        f"--queues={QUEUE}",
        f"--concurrency={settings.worker_concurrency}",
        "--loglevel=INFO",
    ])
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
