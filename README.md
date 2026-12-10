# Local Network Duplicate IP Checker

This script sends ARP requests across a `/24` network and lists the IP and MAC
addresses that respond. If multiple MAC addresses respond for the same IP, it
flags that IP as a possible duplicate.

Use it only on a network you own or are authorized to inspect. ARP scanning
works only on the local network segment, and this tool's duplicate-IP check is
indicative rather than definitive.

## Requirements

- Python 3
- Scapy (installed from `requirements.txt`)
- Git (to clone the project)
- Permission to send raw network packets
- Windows only: [Npcap](https://npcap.com/) installed

## Clone the project

Replace the example URL with the repository's actual Git URL, then run:

```bash
git clone https://github.com/your-username/your-repository.git
cd your-repository
```

Run the installation commands below from this project directory.

## Install and run on Linux

From the project directory:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
sudo .venv/bin/python dub.py
```

The final command uses `sudo` because sending ARP packets generally requires
elevated privileges. Enter your Linux password if prompted. You can deactivate
the virtual environment afterwards with `deactivate`.

## Install and run on Windows using Git Bash

1. Install Python 3 and Git for Windows.
2. Install Npcap from [npcap.com](https://npcap.com/). Use its default
   installation options.
3. Open **Git Bash as Administrator**, then change to this project directory.
4. Create and activate a virtual environment, install dependencies, and run:

```bash
py -m venv .venv
source .venv/Scripts/activate
python -m pip install -r requirements.txt
python dub.py
```

If `py` is not available in Git Bash, use `python` instead. Scapy needs
Npcap and an elevated terminal to send ARP packets on Windows.

## User guide

1. Run `dub.py` using the instructions above.
2. At the prompt, enter the gateway's IPv4 address, for example `10.10.0.1`.
   Enter only the address, not a CIDR suffix such as `/24`.
3. Wait for the scan to finish. The script scans that address's `/24` subnet
   (for example, `10.10.0.1` scans `10.10.0.0/24`).
4. The script shows a numbered list of responding devices. To label one, enter
   its number and type a name, such as `My Phone`. Enter a blank line at the
   number prompt when you are finished. Names are saved in `devices.json` next
   to the script and matched by MAC address.
5. Review the results:
   - **Normal** means one MAC address was observed for that IP.
   - **DUPLICATE?** means multiple MAC addresses were observed for that IP and
     may indicate an IP conflict.
   - The table includes each device's number and saved name; unlabeled devices
     appear as `Unknown`.
   - The summary reports whether a possible duplicate was found and how many
     active IP addresses responded.

The subnet size is currently fixed at `/24`. A scan with no responses may mean
the address or network is incorrect, the device is not reachable on the local
segment, or the required packet permissions are missing.
Phones using a randomized/private MAC address may need to be named again if
that address changes.
