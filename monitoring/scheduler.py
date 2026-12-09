"""Single-instance background scheduler with reloader guard, lock file, and graceful shutdown."""

from __future__ import annotations

import atexit
import logging
import os
import threading
from pathlib import Path
from typing import Any

from core.target_policy import ScanRateLimiter
from monitoring.engine import run_due_schedules

logger = logging.getLogger("quantumaudit.monitoring.scheduler")


class _ProcessLock:
    """Cross-platform advisory non-blocking file lock preventing duplicate scheduler instances."""

    def __init__(self, lock_path: Path) -> None:
        self.lock_path = lock_path
        self._fh = None

    def acquire(self) -> bool:
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        fh = self.lock_path.open("a+", encoding="utf-8")
        try:
            if os.name == "nt":
                import msvcrt

                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
            else:  # pragma: no cover - POSIX branch
                import fcntl

                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            fh.seek(0)
            fh.truncate()
            fh.write(str(os.getpid()))
            fh.flush()
            self._fh = fh
            return True
        except OSError:
            fh.close()
            return False

    def release(self) -> None:
        if self._fh is None:
            return
        try:
            if os.name == "nt":
                import msvcrt

                self._fh.seek(0)
                msvcrt.locking(self._fh.fileno(), msvcrt.LK_UNLCK, 1)
            else:  # pragma: no cover - POSIX branch
                import fcntl

                fcntl.flock(self._fh.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        finally:
            self._fh.close()
            self._fh = None


class MonitoringSchedulerService:
    """Single-instance in-process background monitoring scheduler."""

    def __init__(
        self,
        app_config: dict[str, Any],
        *,
        rate_limiter: ScanRateLimiter | None = None,
        lock_dir: Path | None = None,
    ) -> None:
        self.app_config = dict(app_config)
        self.poll_seconds = max(1.0, float(self.app_config.get("SCHEDULER_POLL_SECONDS", 30.0)))
        self.rate_limiter = rate_limiter
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._proc_lock = _ProcessLock((lock_dir or Path(self.app_config["INSTANCE_DIR"])) / ".scheduler.lock")
        self.is_running = False

    def start(self, *, run_immediately_on_start: bool = True) -> bool:
        """Start the single background scheduler thread if not already running or locked elsewhere."""
        with self._lock:
            if self.is_running:
                return False
            if not self._proc_lock.acquire():
                logger.warning(
                    "Scheduler lock is already held by another process; skipping duplicate scheduler startup."
                )
                return False

            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._run_loop,
                args=(run_immediately_on_start,),
                name="quantumaudit-monitoring-scheduler",
                daemon=True,
            )
            self.is_running = True
            self._thread.start()
            atexit.register(self.stop)
            logger.info("Started single-instance monitoring scheduler (poll=%ss).", self.poll_seconds)
            return True

    def _run_loop(self, run_immediately_on_start: bool) -> None:
        if run_immediately_on_start and not self._stop_event.is_set():
            self._safe_tick()

        while not self._stop_event.wait(self.poll_seconds):
            self._safe_tick()

    def _safe_tick(self) -> None:
        try:
            run_due_schedules(self.app_config, rate_limiter=self.rate_limiter)
        except Exception:  # pragma: no cover - defensive loop protection
            logger.exception("Unhandled error in monitoring scheduler tick.")

    def stop(self, timeout: float = 5.0) -> bool:
        """Signal the scheduler thread to exit gracefully; release lock only once thread exits."""
        with self._lock:
            if not self.is_running and (self._thread is None or not self._thread.is_alive()):
                self._proc_lock.release()
                return True
            self._stop_event.set()
            thread = self._thread

        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)

        if thread is not None and thread.is_alive():
            logger.warning(
                "Monitoring scheduler thread did not exit within %.1fs; keeping process lock held to prevent duplicate runners.",
                timeout,
            )
            return False

        with self._lock:
            self.is_running = False
            self._thread = None
        self._proc_lock.release()
        logger.info("Monitoring scheduler stopped cleanly.")
        return True
