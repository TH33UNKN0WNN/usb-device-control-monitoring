
import hashlib
import time
from collections import deque
from pathlib import Path

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

from logger import log_event


LARGE_TRANSFER_COUNT = 10
LARGE_TRANSFER_WINDOW = 30

observers = {}


def sha256_of(path):
    """Calculate the SHA-256 hash of a file."""

    try:
        hasher = hashlib.sha256()

        with open(path, "rb") as file:
            for chunk in iter(lambda: file.read(8192), b""):
                hasher.update(chunk)

        return hasher.hexdigest()

    except OSError:
        return None


class USBHandler(FileSystemEventHandler):

    def __init__(self):
        super().__init__()
        self.recent_events = deque()
        self.last_seen = {}
        self.alerted = False

    def _record(self, action, path):
        now = time.time()
        key = (action, path)

        # Avoid duplicate notifications for the same event.
        if now - self.last_seen.get(key, 0) < 1:
            return

        self.last_seen[key] = now

        # Prevent the deduplication dictionary from growing indefinitely.
        if len(self.last_seen) > 1000:
            self.last_seen = {
                item: timestamp
                for item, timestamp in self.last_seen.items()
                if now - timestamp < 60
            }

        self.recent_events.append(now)

        # Remove events outside the monitoring window.
        while (
            self.recent_events
            and now - self.recent_events[0] > LARGE_TRANSFER_WINDOW
        ):
            self.recent_events.popleft()

        file_hash = None

        if action in ("COPIED_OR_CREATED", "MODIFIED"):
            file_hash = sha256_of(path)

        log_event(
            "FILE_" + action,
            f"{path} | sha256={file_hash}",
            "INFO"
        )

        # Detect a burst of file activity.
        if len(self.recent_events) >= LARGE_TRANSFER_COUNT:
            if not self.alerted:
                log_event(
                    "LARGE_TRANSFER",
                    f"{len(self.recent_events)} file events "
                    f"within {LARGE_TRANSFER_WINDOW} seconds",
                    "WARNING"
                )
                self.alerted = True

        # Reset alert state after activity drops below the threshold.
        elif len(self.recent_events) < LARGE_TRANSFER_COUNT:
            self.alerted = False

    def on_created(self, event):
        if not event.is_directory:
            self._record("COPIED_OR_CREATED", event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self._record("MODIFIED", event.src_path)

    def on_deleted(self, event):
        if not event.is_directory:
            self._record("DELETED", event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self._record(
                "MOVED",
                f"{event.src_path} -> {event.dest_path}"
            )


def start_watch(drive):
    """Start watching a mounted USB storage drive."""

    if drive in observers:
        return

    if not Path(drive).is_dir():
        log_event(
            "AUDIT_START_FAILED",
            f"Drive is unavailable: {drive}",
            "WARNING"
        )
        return

    try:
        observer = Observer()
        observer.schedule(
            USBHandler(),
            drive,
            recursive=True
        )
        observer.start()

        observers[drive] = observer

        log_event(
            "AUDIT_STARTED",
            f"watching {drive}",
            "INFO"
        )

    except (OSError, RuntimeError) as error:
        log_event(
            "AUDIT_START_FAILED",
            f"{drive}: {error}",
            "WARNING"
        )


def stop_watch(drive):
    """Stop watching a drive."""

    observer = observers.pop(drive, None)

    if observer:
        observer.stop()
        observer.join(timeout=5)

        log_event(
            "AUDIT_STOPPED",
            f"stopped watching {drive}",
            "INFO"
        )
