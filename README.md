# Network Device Finder

Discover the devices connected to your local network. Part of Windows Utility Hub. One small `.exe`, no installer, no administrator rights.

## Features
| Action | Notes |
|---|---|
| Detect network | Finds this PC's active adapter, its address range and the router. Shows "Scanning 192.168.1.1 – 192.168.1.254 (254 addresses)". A drop-down appears if several adapters can be scanned. |
| Scan / Cancel | Progress bar while scanning; Cancel stops within a moment. |
| Results | IP address, name, MAC address, vendor, "This PC" / "Router" labels and response time, sorted by IP number. |
| Refresh | Scan again. |
| Copy list / Save as CSV | Only when you click. The output contains the real addresses and names of your devices, and the app says so. |

## What it sends (read-only, local subnet only)
- ICMP ping (echo) to each address in your own subnet: at most 32 at once, 1 second timeout.
- Reads Windows' own IPv4 neighbour (ARP) table with `GetIpNetTable`. It does not run `arp.exe`.
- Reverse-DNS name lookups (short timeout) for the devices found. These go to the DNS server Windows is set to use, which is usually your router.
- No port scanning, no logins, no traffic outside your subnet, no internet requests, no telemetry, nothing stored.

## Safety limits
- Only private IPv4 ranges: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16. Anything else is refused.
- Never more than a /22 (1,022 addresses). A bigger network is cut down to the /22 around this PC and the app tells you.
- Every address is checked against these rules again just before it is pinged. All of this is unit tested.
- Only scan networks you own or are allowed to check.

## Why some devices are missing or have no name
Some devices do not answer pings (phones that are asleep, devices with a firewall). They can still appear if Windows already knows them from its address table. Names come from reverse DNS, which many home routers do not provide.

## Vendors
A small built-in table of prefixes whose owners are certain (virtual machines, Raspberry Pi, Apple, Cisco, Intel, Dell, Google, Sonos, Ubiquiti, Amazon, Microsoft). Everything else shows "Unknown": it never guesses. Phones and PCs that hide their hardware address show "Private (randomised) address".

## Build and test
```powershell
cd source; dotnet build -c Release            # bin\Release\net48\NetworkDeviceFinder.exe
cd ..\tests; dotnet run -c Release            # unit tests
dotnet run -c Release -- --live               # read-only real-network tests, counts only
```

## Screenshots
`WUH_SAMPLE=1` shows made-up devices (192.168.1.x, fake names, documentation MAC addresses) so a real network is never shown. Without it, the app always scans the real network.

## Download and verify
- Download `NetworkDeviceFinder.exe` and `SHA256.txt` from the [latest release](https://github.com/tt3214/NetworkDeviceFinder/releases/latest).
- Check the file before running it: `(Get-FileHash .\NetworkDeviceFinder.exe -Algorithm SHA256).Hash` must equal the value in `SHA256.txt`.
- Or build it yourself from this source with the .NET SDK: `dotnet build source -c Release`, and run the tests with `dotnet run -c Release --project tests`.
- The exe is not code-signed yet, so Windows SmartScreen may warn on first run.

## Repository layout
- `source/`: the app. `tests/`: dependency-free test runner. `docs/`: testing notes. `assets/`: icon and screenshots.
- `shared/`: the window, theme and button code that every NeatExe tool compiles into its exe (an identical copy is in each tool's repository).

## More free Windows tools
Part of **[NeatExe](https://neatexe.com)**, a collection of free, portable Windows tools. See the [full list of tools](https://github.com/tt3214/windows-utility-hub), each open source with checksummed releases.

Tool page with download and checksum: https://neatexe.com/tools/network-device-finder

## Licence
[MIT](LICENSE).
