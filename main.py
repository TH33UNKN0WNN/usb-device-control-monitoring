import time

from monitor import get_usb_devices, get_usb_drive_letters
from policy import (
    load_policy,
    check_device,
    spoof_reason,
    classify
)
from enforcer import enforce
from auditor import start_watch, stop_watch, observers
from logger import log_event


POLL_INTERVAL = 2


def process_device(dev, policy, event_type="DEVICE_CONNECTED"):
    """Process a USB device using serial checks and security policy."""

    device_class = classify(dev)
    dev["class"] = device_class

    log_event(
        event_type,
        f"{dev['name']} VID={dev['vid']} PID={dev['pid']} "
        f"CLASS={device_class}",
        "INFO"
    )

    serial_result = spoof_reason(dev)

    if serial_result:
        severity, reason = serial_result

        event_name = (
            "SPOOF_SUSPECTED"
            if severity == "CRITICAL"
            else "SERIAL_NOTE"
        )

        log_event(
            event_name,
            f"{dev['name']} | {reason}",
            severity
        )

        # A suspected duplicate real serial overrides an allowlist match.
        if severity == "CRITICAL":
            enforce(
                dev,
                "BLOCK",
                "suspected duplicate device serial"
            )
            return

    decision, reason = check_device(dev, policy)
    enforce(dev, decision, reason)


def main():
    policy = load_policy()

    known = get_usb_devices()

    log_event(
        "MONITOR_STARTED",
        f"{len(known)} USB devices present at startup",
        "INFO"
    )

    print("USB Device Control and Monitoring Framework")
    print("Monitoring started. Press Ctrl+C to stop.\n")

    try:
        # Check devices that were already connected at startup.
        for dev in known.values():
            process_device(dev, policy, "DEVICE_PRESENT")

        while True:
            current = get_usb_devices()

            # Detect newly connected devices.
            for device_id in current.keys() - known.keys():
                process_device(
                    current[device_id],
                    policy,
                    "DEVICE_CONNECTED"
                )

            # Detect disconnected devices.
            for device_id in known.keys() - current.keys():
                dev = known[device_id]

                log_event(
                    "DEVICE_REMOVED",
                    f"{dev['name']} VID={dev['vid']} PID={dev['pid']}",
                    "INFO"
                )

            # Find currently mounted USB storage drives.
            connected_drives = set(get_usb_drive_letters())

            # Start monitoring newly mounted drives.
            for drive in connected_drives:
                if drive not in observers:
                    start_watch(drive)

            # Stop monitoring drives that are no longer mounted.
            for drive in list(observers):
                if drive not in connected_drives:
                    stop_watch(drive)

            known = current
            time.sleep(POLL_INTERVAL)

    except KeyboardInterrupt:
        print("\nStopping monitoring...")

        log_event(
            "MONITOR_STOPPED",
            "monitoring stopped by user",
            "INFO"
        )

    except Exception as error:
        log_event(
            "MONITOR_ERROR",
            str(error),
            "ERROR"
        )
        raise

    finally:
        for drive in list(observers):
            stop_watch(drive)

        print("Monitoring stopped.")


if __name__ == "__main__":
    main()