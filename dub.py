from scapy.all import ARP, Ether, srp
from collections import defaultdict

gateway = input("Enter the gateway IP address (e.g., 10.10.0.1): ")
network = f"{gateway}/24"

print(f"\n[*] Scanning: {network}\n")

packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=network)

answered, _ = srp(packet, timeout=5, verbose=False)

devices = defaultdict(set)

# Collect IP and MAC
for sent, received in answered:
    devices[received.psrc].add(received.hwsrc.lower())

print("=" * 65)
print(f"{'IP ADDRESS':<20} {'MAC ADDRESS':<25} {'STATUS'}")
print("=" * 65)

duplicate_found = False

for ip in sorted(devices, key=lambda x: tuple(map(int, x.split(".")))):
    macs = devices[ip]

    for mac in sorted(macs):
        status = "DUPLICATE?" if len(macs) > 1 else "Normal"

        if len(macs) > 1:
            duplicate_found = True

        print(f"{ip:<20} {mac:<25} {status}")

print("=" * 65)

if duplicate_found:
    print("[!] Possible duplicate IP detected!")
else:
    print("[+] No duplicate IP detected.")

print(f"\n[*] Total active IPs: {len(devices)}")