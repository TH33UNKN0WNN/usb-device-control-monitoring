from logger import log_event

DRY_RUN = True


def enforce(dev, decision, reason):
    """Record the policy decision without changing device state."""

    device_class = dev.get("class", "other")

    label = (
        f"{dev.get('name', 'Unknown')} "
        f"VID={dev.get('vid', '')} "
        f"PID={dev.get('pid', '')} "
        f"SERIAL={dev.get('serial', '')} "
        f"CLASS={device_class}"
    )

    if decision == "ALLOW":
        log_event(
            "DEVICE_ALLOWED",
            f"{label} | {reason}",
            "INFO"
        )
        return

    log_event(
        "DEVICE_BLOCKED",
        f"{label} | {reason} | dry_run={DRY_RUN}",
        "WARNING"
    )