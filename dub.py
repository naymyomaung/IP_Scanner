import json
from collections import defaultdict
from pathlib import Path

from scapy.all import ARP, Ether, srp

DEVICE_NAMES_FILE = Path(__file__).with_name("devices.json")


def load_device_names():
    if not DEVICE_NAMES_FILE.exists():
        return {}

    with DEVICE_NAMES_FILE.open(encoding="utf-8") as file:
        names = json.load(file)

    if not isinstance(names, dict) or not all(
        isinstance(mac, str) and isinstance(name, str)
        for mac, name in names.items()
    ):
        raise ValueError(
            f"{DEVICE_NAMES_FILE} must contain a JSON object of MAC addresses and names."
        )

    return names


def save_device_names(names):
    with DEVICE_NAMES_FILE.open("w", encoding="utf-8") as file:
        json.dump(names, file, indent=2, sort_keys=True)
        file.write("\n")


def assign_device_names(rows, names):
    if not rows:
        return

    headers = ("NO.", "IP ADDRESS", "MAC ADDRESS", "DEVICE NAME")
    table_rows = [
        (str(number), ip, mac, names.get(mac, "Unknown"))
        for number, (ip, mac) in enumerate(rows, start=1)
    ]
    widths = [
        max(len(headers[index]), *(len(row[index]) for row in table_rows))
        for index in range(len(headers))
    ]
    border = "+" + "+".join("-" * (width + 2) for width in widths) + "+"

    def format_row(values):
        return "|" + "|".join(
            f" {value:<{width}} " for value, width in zip(values, widths)
        ) + "|"

    print(f"\n{border}")
    print(
        "|" + " SCAN RESULTS - SELECT A DEVICE BY NUMBER ".center(len(border) - 2) + "|"
    )
    print(border)
    print(format_row(headers))
    print(border)
    for row in table_rows:
        print(format_row(row))
    print(border)

    print("\nEnter a device number to assign or change its name. Press Enter when finished.")
    while True:
        selection = input("Device number: ").strip()
        if not selection:
            break
        try:
            number = int(selection)
        except ValueError:
            print(f"Enter a number from 1 to {len(rows)}.")
            continue
        if not 1 <= number <= len(rows):
            print(f"Enter a number from 1 to {len(rows)}.")
            continue

        ip, mac = rows[number - 1]
        device_name = input(f"Name for {ip} ({mac}): ").strip()
        if not device_name:
            print("Name unchanged.")
            continue

        names[mac] = device_name
        save_device_names(names)
        print(f"Saved name: {device_name}")


def main():
    gateway = input("Enter the gateway IP address (e.g., 10.10.0.1): ")
    network = f"{gateway}/24"

    print(f"\n[*] Scanning: {network}\n")

    packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=network)
    answered, _ = srp(packet, timeout=5, verbose=False)

    devices = defaultdict(set)

    for sent, received in answered:
        devices[received.psrc].add(received.hwsrc.lower())

    rows = [
        (ip, mac)
        for ip in sorted(devices, key=lambda address: tuple(map(int, address.split("."))))
        for mac in sorted(devices[ip])
    ]
    names = load_device_names()
    assign_device_names(rows, names)

    print("\n" + "=" * 95)
    print(
        f"{'NO.':<5} {'IP ADDRESS':<20} {'MAC ADDRESS':<25} "
        f"{'DEVICE NAME':<20} {'STATUS'}"
    )
    print("=" * 95)

    duplicate_found = False

    for number, (ip, mac) in enumerate(rows, start=1):
        is_duplicate = len(devices[ip]) > 1
        status = "DUPLICATE?" if is_duplicate else "Normal"
        duplicate_found = duplicate_found or is_duplicate
        print(
            f"{number:<5} {ip:<20} {mac:<25} "
            f"{names.get(mac, 'Unknown'):<20} {status}"
        )

    print("=" * 95)

    if duplicate_found:
        print("[!] Possible duplicate IP detected!")
    else:
        print("[+] No duplicate IP detected.")

    print(f"\n[*] Total active IPs: {len(devices)}")


if __name__ == "__main__":
    main()