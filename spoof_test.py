from policy import (
    check_device,
    spoof_reason,
    classify,
    seen_serials
)


def main():
    seen_serials.clear()

    test_policy = {
        "allowlist": [
            {
                "vid": "AAAA",
                "pid": "0001",
                "serial": "REALSERIAL123456",
                "label": "Synthetic approved device"
            }
        ],
        "blocklist": [
            {
                "vid": "FFFF",
                "pid": "FFFF",
                "label": "Synthetic blocked vendor"
            }
        ]
    }

    devices = [
        {
            "name": "Test Mass Storage Device",
            "vid": "AAAA",
            "pid": "0001",
            "serial": "REALSERIAL123456"
        },
        {
            "name": "Cloned Mass Storage Device",
            "vid": "BBBB",
            "pid": "0002",
            "serial": "REALSERIAL123456"
        },
        {
            "name": "Placeholder Device",
            "vid": "CCCC",
            "pid": "0003",
            "serial": "000000000"
        },
        {
            "name": "Blocked Test Device",
            "vid": "FFFF",
            "pid": "FFFF",
            "serial": "TESTSERIAL123456"
        }
    ]

    print("USB POLICY AND SERIAL TEST")
    print("=" * 55)

    for device in devices:
        device_class = classify(device)
        serial_result = spoof_reason(device)
        decision, reason = check_device(device, test_policy)

        if serial_result and serial_result[0] == "CRITICAL":
            decision = "BLOCK"
            reason = "suspected duplicate serial"

        print(f"\nDevice       : {device['name']}")
        print(f"Classification: {device_class}")
        print(f"Policy result : {decision} - {reason}")
        print(f"Serial result : {serial_result}")

    print("\n" + "=" * 55)
    print("TEST COMPLETED")


if __name__ == "__main__":
    main()