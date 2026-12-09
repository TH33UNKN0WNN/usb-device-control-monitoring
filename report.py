import json
from collections import Counter
from datetime import datetime
from pathlib import Path


LOG_FILE = Path("usb_log.jsonl")
REPORT_FILE = Path("usb_report.txt")


def load_events(path=LOG_FILE):
    """Load valid JSON events from the log file."""

    events = []
    path = Path(path)

    if not path.exists():
        return events

    with path.open("r", encoding="utf-8") as file:
        for line in file:
            try:
                entry = json.loads(line)

                if isinstance(entry, dict):
                    events.append(entry)

            except json.JSONDecodeError:
                continue

    return events


def build_report():
    events = load_events()

    event_counts = Counter(
        event.get("type", "UNKNOWN")
        for event in events
    )

    blocked = [
        event for event in events
        if event.get("type") == "DEVICE_BLOCKED"
    ]

    allowed = [
        event for event in events
        if event.get("type") == "DEVICE_ALLOWED"
    ]

    spoof_alerts = [
        event for event in events
        if event.get("type") == "SPOOF_SUSPECTED"
    ]

    serial_notes = [
        event for event in events
        if event.get("type") == "SERIAL_NOTE"
    ]

    transfer_warnings = [
        event for event in events
        if event.get("type") == "LARGE_TRANSFER"
    ]

    file_counts = {
        "Created or appeared": event_counts["FILE_COPIED_OR_CREATED"],
        "Modified": event_counts["FILE_MODIFIED"],
        "Deleted": event_counts["FILE_DELETED"],
        "Moved": event_counts["FILE_MOVED"]
    }

    lines = [
        "=" * 60,
        "             USB SECURITY AUDIT REPORT",
        "=" * 60,
        f"Generated: {datetime.now().astimezone():%Y-%m-%d %H:%M:%S %z}",
        f"Total events: {len(events)}",
        "",
        "1. EVENT SUMMARY",
        "-" * 60
    ]

    if event_counts:
        for event_type, count in sorted(event_counts.items()):
            lines.append(f"{event_type}: {count}")
    else:
        lines.append("No events recorded.")

    def add_section(title, section_events, empty_message):
        lines.extend(["", title, "-" * 60])

        if section_events:
            for event in section_events:
                lines.append(
                    f"[{event.get('time', 'Unknown time')}] "
                    f"{event.get('details', 'No details')}"
                )
        else:
            lines.append(empty_message)

    add_section(
        "2. ALLOWED DEVICES",
        allowed,
        "No allowed-device events."
    )

    add_section(
        "3. BLOCKED DEVICE DECISIONS",
        blocked,
        "No blocked-device decisions."
    )

    add_section(
        "4. SUSPECTED SERIAL DUPLICATES",
        spoof_alerts,
        "No suspected duplicate serials."
    )

    add_section(
        "5. SERIAL INFORMATION NOTES",
        serial_notes,
        "No serial information notes."
    )

    add_section(
        "6. LARGE TRANSFER WARNINGS",
        transfer_warnings,
        "No large-transfer warnings."
    )

    lines.extend([
        "",
        "7. FILE ACTIVITY SUMMARY",
        "-" * 60
    ])

    for label, count in file_counts.items():
        lines.append(f"{label}: {count}")

    lines.extend([
        "",
        "NOTE: File creation events do not prove that a file was copied.",
        "NOTE: Device block decisions are recorded in dry-run mode.",
        "",
        "=" * 60,
        "                  END OF REPORT",
        "=" * 60
    ])

    report = "\n".join(lines)

    with REPORT_FILE.open("w", encoding="utf-8") as file:
        file.write(report)

    print(report)
    print(f"\nReport saved to: {REPORT_FILE.resolve()}")


if __name__ == "__main__":
    build_report()