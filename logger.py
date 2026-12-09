import json
from datetime import datetime
from pathlib import Path

LOG_FILE = Path("usb_log.jsonl")


def log_event(event_type, details, severity="INFO"):
    """Write a structured event to the JSONL log."""

    entry = {
        "time": datetime.now().astimezone().isoformat(timespec="seconds"),
        "type": event_type,
        "severity": str(severity).upper(),
        "details": str(details)
    }

    try:
        with LOG_FILE.open("a", encoding="utf-8") as file:
            file.write(json.dumps(entry, ensure_ascii=False) + "\n")

        print(
            f"[{entry['severity']}] "
            f"{entry['type']}: {entry['details']}"
        )

    except OSError as error:
        print(f"[LOGGER ERROR] Could not write event: {error}")
