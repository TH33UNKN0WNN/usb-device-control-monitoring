import json

# Stores serial numbers seen during the current program run.
# Format: serial -> (VID, PID)
seen_serials = {}


def load_policy(path="allowlist.json"):
    with open(path, "r", encoding="utf-8") as file:
        return json.load(file)


def check_device(dev, policy):
    """Check a device against the configured allowlist and blocklist."""

    vid = str(dev.get("vid", "")).upper()
    pid = str(dev.get("pid", "")).upper()
    serial = str(dev.get("serial", "")).strip()

    for blocked in policy.get("blocklist", []):
        if (
            blocked.get("vid", "").upper() == vid
            and blocked.get("pid", "").upper() == pid
        ):
            return "BLOCK", "device matches blocklist"

    for approved in policy.get("allowlist", []):
        if (
            approved.get("vid", "").upper() == vid
            and approved.get("pid", "").upper() == pid
            and approved.get("serial", "").strip() == serial
        ):
            return "ALLOW", "device matches allowlist"

    return "BLOCK", "unknown device, not on allowlist"


def serial_quality(serial):
    """Classify the observed serial or device instance identifier."""

    serial = str(serial or "").strip()

    if not serial:
        return "missing"

    # Some Windows device instance identifiers contain '&'.
    # This is a heuristic, not proof that the identifier is fake.
    if "&" in serial:
        return "generated"

    if len(serial) < 8 or set(serial) <= {"0"}:
        return "weak"

    return "real"


def spoof_reason(dev):
    """
    Detect a possible cloned serial.

    A critical alert is returned only when the same apparently real
    serial is observed with different VID/PID values.
    """

    serial = str(dev.get("serial", "")).strip()
    vid = str(dev.get("vid", "")).upper()
    pid = str(dev.get("pid", "")).upper()

    quality = serial_quality(serial)

    if quality == "missing":
        return "INFO", "serial number is missing"

    if quality == "generated":
        return "INFO", "identifier may be Windows-generated"

    if quality == "weak":
        return "WARNING", "weak or placeholder serial number"

    identity = (vid, pid)

    if serial in seen_serials:
        if seen_serials[serial] != identity:
            return (
                "CRITICAL",
                "same serial observed with different VID/PID values"
            )

    else:
        seen_serials[serial] = identity

    return None


def classify(dev):
    """Provide a basic category based on the reported device name."""

    name = str(dev.get("name", "")).lower()

    if any(word in name for word in ("mass storage", "disk", "storage")):
        return "storage"

    if any(word in name for word in ("mouse", "keyboard", "input", "hid")):
        return "input"

    if "hub" in name:
        return "hub"

    if any(word in name for word in ("iphone", "apple mobile", "phone", "mtp")):
        return "phone"

    return "other"