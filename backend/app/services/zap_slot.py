"""One ZAP at a time on this computer: an operating-system lock on one file in the ZAP work folder.

It works across threads and processes, needs no database table, and the system releases it by itself if the process dies.
"""
import asyncio
import os
import sys
import time
from pathlib import Path

from app.core.config import settings


class ZapSlot:
    def __init__(self, path: Path | None = None):
        self.path = Path(path) if path else Path(settings.zap_work_dir) / "zap.slot"
        self._fd = None

    def try_acquire(self) -> bool:
        if self._fd is not None:
            return True
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            if sys.platform == "win32":
                import msvcrt
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(fd)
            return False
        self._fd = fd
        return True

    async def acquire(self, wait_seconds: float, guard=None, *, pause: float = 1.0) -> bool:
        """Wait (never longer than `wait_seconds`, and stopping with the scan guard) for the slot."""
        end = time.monotonic() + wait_seconds
        while True:
            if guard is not None:
                guard.check()
            if self.try_acquire():
                return True
            if time.monotonic() >= end:
                return False
            await asyncio.sleep(pause)

    def release(self) -> None:
        if self._fd is None:
            return
        try:
            if sys.platform == "win32":
                import msvcrt
                os.lseek(self._fd, 0, os.SEEK_SET)
                msvcrt.locking(self._fd, msvcrt.LK_UNLCK, 1)
        except OSError:
            pass
        finally:
            os.close(self._fd)      # closing also releases the lock
            self._fd = None
