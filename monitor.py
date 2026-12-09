import re
import wmi

connection = wmi.WMI()


def get_usb_devices():
    """Return connected USB devices with their VID, PID and instance serial."""
    devices = {}

    for device in connection.Win32_PnPEntity():
        device_id = device.DeviceID or ""

        if not device_id.upper().startswith("USB\\VID_"):
            continue

        match = re.match(
            r"USB\\VID_([0-9A-F]{4})&PID_([0-9A-F]{4})\\(.+)",
            device_id,
            re.IGNORECASE
        )

        if not match:
            continue

        vid, pid, serial = match.groups()

        devices[device_id] = {
            "name": device.Name or "Unknown USB Device",
            "vid": vid.upper(),
            "pid": pid.upper(),
            "serial": serial.strip()
        }

    return devices


def get_usb_drive_letters():
    """Return mounted USB storage drive roots, such as E:\\."""
    drives = []

    for disk in connection.Win32_DiskDrive(InterfaceType="USB"):
        for partition in disk.associators(
            "Win32_DiskDriveToDiskPartition"
        ):
            for logical_disk in partition.associators(
                "Win32_LogicalDiskToPartition"
            ):
                drives.append(logical_disk.DeviceID + "\\")

    return drives


if __name__ == "__main__":
    print("Connected USB Devices:")

    devices = get_usb_devices()

    if not devices:
        print("No matching USB devices found.")

    for info in devices.values():
        print(f"Name   : {info['name']}")
        print(f"VID    : {info['vid']}")
        print(f"PID    : {info['pid']}")
        print(f"Serial : {info['serial']}")
        print("-" * 40)

    print("USB Storage Drives:")
    print(get_usb_drive_letters())