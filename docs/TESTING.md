# Network Device Finder: testing record

Only results that were actually observed are recorded here.

## Environment
| | |
|---|---|
| OS | Windows 11 Home 26H2 (build 26300) |
| Date | 2026-12-20 |
| Rights | Standard (not elevated) process |

## Automated tests
`cd tests; dotnet run -c Release -- --live`: 33 passed, 0 failed (28 unit, 5 live). Unit tests alone: 28 passed (also run by `tools/Build-Release.ps1`).
- Address parsing (strict, junk rejected), private-range test at every boundary (172.15/172.16/172.31/172.32, 192.167/192.168/192.169, 169.254, 100.64, loopback, multicast), mask validation.
- Scan limits: a /24 gives .1–.254; /22 is allowed (1022); bigger masks (/16, /21, /8, /1, /0) are cut to the /22 around this PC and stay private; public, link-local, loopback, /31, /32 and broken masks are refused; 6000 random address/mask combinations never produce a plan with a public address or more than 1022 hosts.
- Adapter choice (public/link-local adapters excluded, gateway adapter first).
- MAC formatting/parsing, randomised-address detection, vendor table ("Unknown" for anything not in the table, never a guess), unusable MACs.
- Neighbour (ARP) table parser using made-up buffers: invalid, broadcast, multicast, zero-MAC, duplicate, other-subnet and public rows are dropped; a false row count cannot read past the buffer.
- Merging pings and ARP, labels, numeric sort, summary text, CSV (quoting, formula-injection guard), copy text, sample data.
- The scanner throws before sending anything for a refused plan; concurrency/timeout constants; reverse DNS refuses non-private addresses.
- Live tests (read-only, counts only): reading adapters; reading the ARP table; a full scan of this PC's own /24 (254 addresses, about 10 seconds) that lists this PC, stays inside the range, is sorted and reports full progress; Cancel stops a scan in about 0.3 s; a ping to this PC's own address works. The scan found other devices, some with MAC addresses; reverse-DNS names were rare, as expected. No addresses, MACs or names were printed or saved.

## Manual checks
- [x] Release exe starts on the real network, picks the active adapter and shows "Scanning N.N.N.N – N.N.N.N (N addresses)" (read through UI Automation, digits masked).
- [x] Sample data renders in light and dark mode without clipped text (screenshots taken from the final release exe, 95744 bytes).
- [x] Release exe: Microsoft Defender found no threats.
- No clipboard or file dialogs were used in tests.

## Not tested
- [ ] Clicking Scan, Cancel, Copy list and Save as CSV in the real window (the scanner, cancel, CSV and copy text are unit/live tested; the buttons themselves were not clicked: automated clicking did not reach the window).
- [ ] Several adapters at once (the drop-down), VPN adapters, and a network larger than a /22 (capping tested in unit tests only).
- [ ] Wi-Fi vs. cable differences, IPv6-only networks, guest/isolated networks.
- [ ] Windows 10. High DPI (150 % and above). Keyboard-only use.
- [ ] Very busy networks or slow reverse-DNS servers.
- [ ] Accuracy of the vendor table against a real device list (entries are from memory of well-known prefixes; unverified entries would show a wrong brand, so report any).
