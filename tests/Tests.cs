using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using NetworkDeviceFinder.Core;
using NetworkDeviceFinder.Sys;

namespace NetworkDeviceFinder.Tests
{
    internal static class Program
    {
        private static int _passed;
        private static readonly List<string> Failures = new List<string>();

        private static uint A(string s) { Assert(Ipv4.TryParse(s, out var ip), "bad test address " + s); return ip; }

        private static int Main(string[] args)
        {
            // ---- addresses ----
            Run("IPv4 parse and format round-trip", () =>
            {
                Assert(A("192.168.1.10") == 0xC0A8010A);
                Assert(Ipv4.ToText(0xC0A8010A) == "192.168.1.10");
                Assert(Ipv4.ToText(A("0.0.0.0")) == "0.0.0.0" && Ipv4.ToText(A("255.255.255.255")) == "255.255.255.255");
                Assert(Ipv4.FromBytes(Ipv4.ToBytes(0x0A000001)) == 0x0A000001);
            });
            Run("IPv4 parse rejects junk", () =>
            {
                foreach (var bad in new[] { null, "", "1.2.3", "1.2.3.4.5", "256.1.1.1", "1.2.3.-4", "+1.2.3.4", "1.2.3.4 ", " 1.2.3.4", "a.b.c.d", "1..2.3", "1.2.3.1000", "\u0661.2.3.4", "::1", "1.2.3.4\n" })
                    Assert(!Ipv4.TryParse(bad, out _), "accepted: " + (bad ?? "null"));
            });
            Run("Private ranges are exactly 10/8, 172.16/12, 192.168/16", () =>
            {
                foreach (var ok in new[] { "10.0.0.0", "10.255.255.255", "172.16.0.0", "172.31.255.255", "192.168.0.0", "192.168.255.255" })
                    Assert(Ipv4.IsPrivate(A(ok)), ok + " should be private");
                foreach (var no in new[] { "9.255.255.255", "11.0.0.0", "172.15.255.255", "172.32.0.0", "192.167.255.255", "192.169.0.0",
                                           "8.8.8.8", "1.1.1.1", "169.254.1.1", "127.0.0.1", "100.64.0.1", "224.0.0.251", "255.255.255.255", "0.0.0.0" })
                    Assert(!Ipv4.IsPrivate(A(no)), no + " should NOT be private");
            });
            Run("Masks: valid shapes and prefix lengths", () =>
            {
                Assert(Ipv4.TryPrefixLength(A("255.255.255.0"), out var p) && p == 24);
                Assert(Ipv4.TryPrefixLength(A("255.255.252.0"), out p) && p == 22);
                Assert(Ipv4.TryPrefixLength(A("255.0.0.0"), out p) && p == 8);
                Assert(Ipv4.TryPrefixLength(A("0.0.0.0"), out p) && p == 0);
                Assert(Ipv4.TryPrefixLength(A("255.255.255.255"), out p) && p == 32);
                Assert(!Ipv4.TryPrefixLength(A("255.0.255.0"), out _));
                Assert(!Ipv4.TryPrefixLength(A("0.255.255.255"), out _));
                Assert(Ipv4.MaskFromPrefix(24) == A("255.255.255.0") && Ipv4.MaskFromPrefix(0) == 0 && Ipv4.MaskFromPrefix(32) == 0xFFFFFFFF);
            });

            // ---- scan limits ----
            Run("Plan: a normal /24 gives .1 to .254 (254 addresses)", () =>
            {
                var plan = ScanPlan.Create(A("192.168.1.24"), A("255.255.255.0"));
                Assert(plan.Allowed && !plan.Capped && plan.Count == 254);
                Assert(Ipv4.ToText(plan.First) == "192.168.1.1" && Ipv4.ToText(plan.Last) == "192.168.1.254");
                Assert(plan.Describe() == "Scanning 192.168.1.1 \u2013 192.168.1.254 (254 addresses)", plan.Describe());
                Assert(plan.Contains(A("192.168.1.1")) && plan.Contains(A("192.168.1.254")));
                Assert(!plan.Contains(A("192.168.1.0")) && !plan.Contains(A("192.168.1.255")) && !plan.Contains(A("192.168.2.5")));
            });
            Run("Plan: /22 is the biggest allowed and is not capped (1022 addresses)", () =>
            {
                var plan = ScanPlan.Create(A("10.1.5.20"), A("255.255.252.0"));
                Assert(plan.Allowed && !plan.Capped && plan.Count == 1022, "count " + plan.Count);
                Assert(Ipv4.ToText(plan.First) == "10.1.4.1" && Ipv4.ToText(plan.Last) == "10.1.7.254");
            });
            Run("Plan: bigger networks are cut down to the /22 around this PC", () =>
            {
                foreach (var m in new[] { "255.255.0.0", "255.255.248.0", "255.0.0.0", "128.0.0.0", "0.0.0.0" })
                {
                    var plan = ScanPlan.Create(A("192.168.77.200"), A(m));
                    Assert(plan.Allowed && plan.Capped && plan.Count <= 1022 && plan.PrefixLength == 22, m + " gave " + plan.Count);
                    Assert(plan.Contains(A("192.168.77.200")), "own address must stay inside");
                    Assert(Ipv4.IsPrivate(plan.First) && Ipv4.IsPrivate(plan.Last));
                }
                var p23 = ScanPlan.Create(A("192.168.5.5"), A("255.255.254.0")); Assert(p23.Allowed && !p23.Capped && p23.Count == 510);
                var big = ScanPlan.Create(A("10.200.9.9"), A("255.0.0.0"));
                Assert(Ipv4.ToText(big.First) == "10.200.8.1" && Ipv4.ToText(big.Last) == "10.200.11.254");
                var edge = ScanPlan.Create(A("172.31.255.250"), A("255.240.0.0"));
                Assert(edge.Allowed && Ipv4.ToText(edge.Last) == "172.31.255.254" && Ipv4.IsPrivate(edge.Last));
            });
            Run("Plan: public, link-local, loopback and other ranges are refused", () =>
            {
                foreach (var ip in new[] { "8.8.8.8", "1.1.1.1", "172.32.0.5", "172.15.0.5", "192.169.1.1", "11.0.0.1", "169.254.10.10", "127.0.0.1", "100.64.1.1", "224.0.0.1", "0.0.0.0", "255.255.255.255" })
                {
                    var plan = ScanPlan.Create(A(ip), A("255.255.255.0"));
                    Assert(!plan.Allowed && !string.IsNullOrEmpty(plan.Refusal) && plan.Count == 0, ip + " was allowed");
                    Assert(!plan.Contains(A(ip)));
                }
                // even a huge mask on a public address stays refused
                Assert(!ScanPlan.Create(A("8.8.8.8"), A("0.0.0.0")).Allowed);
            });
            Run("Plan: tiny and broken masks are refused", () =>
            {
                Assert(!ScanPlan.Create(A("192.168.1.5"), A("255.255.255.255")).Allowed);
                Assert(!ScanPlan.Create(A("192.168.1.5"), A("255.255.255.254")).Allowed);
                Assert(!ScanPlan.Create(A("192.168.1.5"), A("255.0.255.0")).Allowed);
                var p30 = ScanPlan.Create(A("192.168.1.5"), A("255.255.255.252"));
                Assert(p30.Allowed && p30.Count == 2);
            });
            Run("Plan: never covers a public address, for every private network size", () =>
            {
                var rng = new Random(12345);
                for (var i = 0; i < 3000; i++)
                {
                    var ip = (uint)rng.Next() ^ ((uint)rng.Next() << 1);
                    var prefix = rng.Next(0, 33);
                    var plan = ScanPlan.Create(ip, Ipv4.MaskFromPrefix(prefix));
                    if (!Ipv4.IsPrivate(ip)) { Assert(!plan.Allowed); continue; }
                    if (!plan.Allowed) continue;
                    Assert(plan.Count <= 1022 && plan.Count >= 2);
                    Assert(Ipv4.IsPrivate(plan.First) && Ipv4.IsPrivate(plan.Last) && plan.Contains(ip));
                }
                // And random private + random public addresses
                for (var i = 0; i < 3000; i++)
                {
                    var ip = (uint)rng.Next() ^ ((uint)rng.Next() << 1);
                    var plan = ScanPlan.Create(0xC0A80101, Ipv4.MaskFromPrefix(rng.Next(0, 31)));
                    if (plan.Allowed && !Ipv4.IsPrivate(ip)) Assert(!plan.Contains(ip), "public address inside plan");
                }
            });

            // ---- adapters ----
            Run("Adapter choice: only private adapters are usable, gateway adapters first", () =>
            {
                var list = new List<AdapterInfo>
                {
                    new AdapterInfo { Name = "A", Address = A("169.254.3.3"), Mask = A("255.255.0.0") },
                    new AdapterInfo { Name = "B", Address = A("10.0.0.5"), Mask = A("255.255.255.0") },
                    new AdapterInfo { Name = "C", Address = A("192.168.1.5"), Mask = A("255.255.255.0"), Gateway = A("192.168.1.1") },
                    new AdapterInfo { Name = "D", Address = A("203.0.113.9"), Mask = A("255.255.255.0"), Gateway = A("203.0.113.1") },
                };
                var usable = AdapterChoice.Usable(list, out var refused, out var why);
                Assert(usable.Count == 2 && refused == 2 && !string.IsNullOrEmpty(why));
                Assert(usable[0].Name == "C" && usable[1].Name == "B");
            });

            // ---- MAC ----
            Run("MAC format and parse", () =>
            {
                var mac = new byte[] { 0x00, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E };
                Assert(MacAddress.Format(mac) == "00-1A-2B-3C-4D-5E");
                Assert(MacAddress.TryParse("00-1a-2b-3c-4d-5e", out var p) && p.SequenceEqual(mac));
                Assert(MacAddress.TryParse("00:1A:2B:3C:4D:5E", out p) && p.SequenceEqual(mac));
                foreach (var bad in new[] { null, "", "00-1A-2B-3C-4D", "00-1A-2B-3C-4D-5G", "001A2B3C4D5E", "00-1A-2B-3C-4D-5E-6F", "00 1A 2B 3C 4D 5E" })
                    Assert(!MacAddress.TryParse(bad, out _), "accepted " + bad);
                Assert(MacAddress.Format(null) == "" && MacAddress.Format(new byte[5]) == "");
            });
            Run("MAC: randomised (locally administered) addresses are detected", () =>
            {
                Assert(MacAddress.IsRandomised(new byte[] { 0x02, 0, 0, 0, 0, 1 }));
                Assert(MacAddress.IsRandomised(new byte[] { 0xDA, 0xA1, 0x19, 0, 0, 1 }));
                Assert(MacAddress.IsRandomised(new byte[] { 0x7E, 0, 0, 0, 0, 1 }));
                Assert(!MacAddress.IsRandomised(new byte[] { 0x00, 0x50, 0x56, 0, 0, 1 }));
                Assert(!MacAddress.IsRandomised(new byte[] { 0xB8, 0x27, 0xEB, 0, 0, 1 }));
                Assert(MacAddress.Vendor(new byte[] { 0x02, 0, 0x5E, 0, 0x53, 1 }) == MacAddress.Randomised);
            });
            Run("MAC: vendor lookup uses only the built-in table, otherwise Unknown", () =>
            {
                Assert(MacAddress.Vendor(new byte[] { 0x00, 0x50, 0x56, 1, 2, 3 }) == "VMware");
                Assert(MacAddress.Vendor(new byte[] { 0xB8, 0x27, 0xEB, 1, 2, 3 }) == "Raspberry Pi");
                Assert(MacAddress.Vendor(new byte[] { 0x00, 0x15, 0x5D, 1, 2, 3 }) == "Microsoft (Hyper-V)");
                Assert(MacAddress.Vendor(new byte[] { 0x00, 0x00, 0x5E, 0, 0x53, 1 }) == MacAddress.Unknown, "documentation address must be Unknown");
                Assert(MacAddress.Vendor(new byte[] { 0x3C, 0x22, 0xFB, 1, 2, 3 }) == MacAddress.Unknown, "not in table => Unknown, never a guess");
                Assert(MacAddress.Vendor(null) == "" && MacAddress.Vendor(new byte[6]) == "" && MacAddress.Vendor(new byte[] { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF }) == "");
                Assert(MacAddress.VendorTableSize < 40, "table is meant to stay small and certain");
            });
            Run("MAC: zero, broadcast and multicast are not usable", () =>
            {
                Assert(!MacAddress.IsUsable(new byte[6]));
                Assert(!MacAddress.IsUsable(new byte[] { 255, 255, 255, 255, 255, 255 }));
                Assert(!MacAddress.IsUsable(new byte[] { 0x01, 0x00, 0x5E, 0, 0, 0xFB }));
                Assert(MacAddress.IsUsable(new byte[] { 0x00, 0x00, 0x5E, 0, 0x53, 1 }));
            });

            // ---- neighbour table ----
            Run("Neighbour table: parses rows, drops invalid, broadcast, multicast and out-of-range", () =>
            {
                var plan = ScanPlan.Create(A("192.168.1.24"), A("255.255.255.0"));
                var table = Table(
                    Row("192.168.1.1", new byte[] { 0, 0, 0x5E, 0, 0x53, 1 }, 3),
                    Row("192.168.1.9", new byte[] { 0, 0, 0x5E, 0, 0x53, 9 }, 4),   // static
                    Row("192.168.1.50", new byte[] { 0, 0, 0x5E, 0, 0x53, 50 }, 2), // invalid
                    Row("192.168.1.255", new byte[] { 255, 255, 255, 255, 255, 255 }, 3),
                    Row("224.0.0.22", new byte[] { 1, 0, 0x5E, 0, 0, 0x16 }, 4),
                    Row("192.168.2.7", new byte[] { 0, 0, 0x5E, 0, 0x53, 7 }, 3),   // other subnet
                    Row("8.8.8.8", new byte[] { 0, 0, 0x5E, 0, 0x53, 8 }, 3),       // public
                    Row("192.168.1.60", new byte[] { 0, 0, 0, 0, 0, 0 }, 3),         // zero mac
                    Row("192.168.1.1", new byte[] { 0, 0, 0x5E, 0, 0x53, 1 }, 3));  // duplicate
                var rows = NeighbourTable.Parse(table, plan);
                Assert(rows.Count == 2, "rows " + rows.Count);
                Assert(Ipv4.ToText(rows[0].Ip) == "192.168.1.1" && MacAddress.Format(rows[0].Mac) == "00-00-5E-00-53-01");
                Assert(Ipv4.ToText(rows[1].Ip) == "192.168.1.9");
            });
            Run("Neighbour table: bad physical-address length is skipped", () =>
            {
                var plan = ScanPlan.Create(A("192.168.1.24"), A("255.255.255.0"));
                var row = Row("192.168.1.3", new byte[] { 0, 0, 0x5E, 0, 0x53, 3 }, 3);
                BitConverter.GetBytes(8).CopyTo(row, 4);
                Assert(NeighbourTable.Parse(Table(row), plan).Count == 0);
            });
            Run("Neighbour table: false row count, empty and null input are safe", () =>
            {
                var plan = ScanPlan.Create(A("192.168.1.24"), A("255.255.255.0"));
                var good = Table(Row("192.168.1.1", new byte[] { 0, 0, 0x5E, 0, 0x53, 1 }, 3));
                BitConverter.GetBytes(1000000).CopyTo(good, 0);
                Assert(NeighbourTable.Parse(good, plan).Count == 1);
                Assert(NeighbourTable.Parse(new byte[0], plan).Count == 0);
                Assert(NeighbourTable.Parse(null, plan).Count == 0);
                Assert(NeighbourTable.Parse(new byte[] { 1, 0, 0, 0, 9, 9 }, plan).Count == 0);
                Assert(NeighbourTable.Parse(good, ScanPlan.Create(A("8.8.8.8"), A("255.255.255.0"))).Count == 0, "refused plan reads nothing");
            });

            // ---- building the device list ----
            Run("Device list: merges pings and ARP, labels This PC and Router, sorts numerically", () =>
            {
                var plan = ScanPlan.Create(A("192.168.1.24"), A("255.255.255.0"));
                var replies = new Dictionary<uint, long> { { A("192.168.1.10"), 5 }, { A("192.168.1.9"), 0 }, { A("192.168.1.1"), 2 }, { A("192.168.1.24"), 0 }, { A("192.168.9.9"), 1 } };
                var arp = new[] { new Neighbour { Ip = A("192.168.1.100"), Mac = new byte[] { 2, 0, 0x5E, 0, 0, 100 } }, new Neighbour { Ip = A("192.168.1.9"), Mac = new byte[] { 0, 0, 0x5E, 0, 0, 9 } } };
                var list = DeviceList.Build(plan, replies, arp, A("192.168.1.24"), "MY-PC", A("192.168.1.1"));
                Assert(list.Select(d => d.IpText).SequenceEqual(new[] { "192.168.1.1", "192.168.1.9", "192.168.1.10", "192.168.1.24", "192.168.1.100" }), string.Join(",", list.Select(d => d.IpText)));
                Assert(list[0].Label == "Router" && list[3].Label == "This PC" && list[3].Name == "MY-PC");
                Assert(list[4].Pinged == false && list[4].ResponseText == "No reply" && list[4].Vendor == MacAddress.Randomised);
                Assert(list[1].ResponseText == "<1 ms" && list[2].ResponseText == "5 ms" && list[1].Mac != null && list[2].Mac == null);
                Assert(!list.Any(d => d.IpText == "192.168.9.9"), "outside the plan must be dropped");
            });
            Run("Device list: router that is also this PC; router missing from results", () =>
            {
                var plan = ScanPlan.Create(A("10.0.0.1"), A("255.255.255.0"));
                var list = DeviceList.Build(plan, new Dictionary<uint, long>(), new Neighbour[0], A("10.0.0.1"), "X", A("10.0.0.1"));
                Assert(list.Count == 1 && list[0].Label == "This PC, Router");
                list = DeviceList.Build(plan, new Dictionary<uint, long>(), new Neighbour[0], A("10.0.0.5"), "X", A("10.0.0.1"));
                Assert(list.Count == 1 && list[0].Label == "This PC");
            });
            Run("Device list: numeric sort puts .9 before .10 and .100 last", () =>
            {
                var d = new[] { "10.0.0.100", "10.0.0.10", "10.0.0.9", "10.0.0.2" }.Select(s => new Device { Ip = A(s) });
                Assert(DeviceList.Sort(d).Select(x => x.IpText).SequenceEqual(new[] { "10.0.0.2", "10.0.0.9", "10.0.0.10", "10.0.0.100" }));
            });
            Run("Summary text counts answered and ARP-only devices", () =>
            {
                var l = new List<Device> { new Device { Ip = 1, ResponseMs = 3 }, new Device { Ip = 2 } };
                Assert(DeviceList.Summary(l) == "2 devices found (1 answered a ping, 1 found only in Windows' address table)", DeviceList.Summary(l));
                Assert(DeviceList.Summary(new List<Device> { l[0] }).StartsWith("1 device found"));
            });

            // ---- export ----
            Run("CSV: header, quoting, formula-injection guard", () =>
            {
                var d = new Device { Ip = A("192.168.1.5"), Name = "=HYPERLINK(\"x\")", Mac = new byte[] { 0, 0, 0x5E, 0, 0x53, 5 }, ResponseMs = 4 };
                var d2 = new Device { Ip = A("192.168.1.6"), Name = "Tom's, \"TV\"", Mac = new byte[] { 0, 0, 0x5E, 0, 0x53, 6 } };
                var csv = DeviceList.ToCsv(new[] { d, d2 });
                var lines = csv.Split(new[] { "\r\n" }, StringSplitOptions.RemoveEmptyEntries);
                Assert(lines.Length == 3 && lines[0] == "IP address,Name,MAC address,Vendor,Label,Response time", lines[0]);
                Assert(lines[1].StartsWith("192.168.1.5,\"'=HYPERLINK(\"\"x\"\")\",00-00-5E-00-53-05,Unknown,,4 ms"), lines[1]);
                Assert(lines[2].Contains("\"Tom's, \"\"TV\"\"\"") && lines[2].EndsWith("No reply"), lines[2]);
                foreach (var start in new[] { "=1", "+1", "-1", "@x" }) Assert(DeviceList.CsvCell(start).StartsWith("\"'" ) || DeviceList.CsvCell(start).StartsWith("'"), start);
                Assert(DeviceList.CsvCell("plain") == "plain" && DeviceList.CsvCell(null) == "");
            });
            Run("Copy text: tab separated, control characters removed from names", () =>
            {
                var d = new Device { Ip = A("10.0.0.2"), Name = DeviceList.SafeName("a\tb\r\nc\u0007"), ResponseMs = 1 };
                var text = DeviceList.ToText(new[] { d });
                Assert(text.Split(new[] { "\r\n" }, StringSplitOptions.RemoveEmptyEntries).Length == 2, "rows broke: " + text);
                Assert(!d.Name.Any(char.IsControl));
                Assert(DeviceList.SafeName(new string('x', 200)).Length == 63 && DeviceList.SafeName(null) == "");
            });
            Run("Sample data: made-up, private, sorted, and labelled", () =>
            {
                var a = SampleData.Adapter();
                Assert(a.Plan.Allowed && a.Plan.Count == 254);
                var list = SampleData.Devices();
                Assert(list.Count == 8 && list.All(d => a.Plan.Contains(d.Ip)));
                Assert(list.Count(d => d.IsThisPc) == 1 && list.Count(d => d.IsRouter) == 1);
                Assert(list.Select(d => d.Ip).SequenceEqual(list.Select(d => d.Ip).OrderBy(x => x)));
                Assert(list.All(d => MacAddress.Format(d.Mac).StartsWith("00-00-5E-00-53") || MacAddress.Format(d.Mac).StartsWith("02-00-5E-00-53")));
            });

            // ---- scanner safety, without touching the network ----
            Run("Scanner refuses a plan that is not allowed", () =>
            {
                var a = new AdapterInfo { Name = "x", Address = A("8.8.8.8"), Mask = A("255.255.255.0") };
                a.Plan = ScanPlan.Create(a.Address, a.Mask);
                var threw = false;
                try { NetworkScanner.ScanAsync(a, null, CancellationToken.None).GetAwaiter().GetResult(); }
                catch (InvalidOperationException) { threw = true; }
                Assert(threw, "scan of a public range must throw before sending anything");
            });
            Run("Scanner limits: 32 in flight, 1 s ping timeout", () =>
            {
                Assert(NetworkScanner.MaxInFlight <= 32 && NetworkScanner.PingTimeoutMs <= 1000 && NetworkScanner.NameTimeoutMs <= 2000);
            });
            Run("Reverse DNS lookup refuses non-private addresses without asking", () =>
                Assert(NetworkScanner.LookupName(A("8.8.8.8")).GetAwaiter().GetResult() == ""));

            if (args.Contains("--live")) Live();

            Console.WriteLine($"{_passed} passed, {Failures.Count} failed");
            foreach (var f in Failures) Console.WriteLine("FAILED: " + f);
            return Failures.Count == 0 ? 0 : 1;
        }

        // Read-only live checks. They print only counts and yes/no, never addresses, MACs or names.
        private static void Live()
        {
            Console.WriteLine("-- live (read-only; counts only) --");
            Run("LIVE: reading active adapters works", () =>
            {
                var all = Adapters.ReadActive();
                var usable = AdapterChoice.Usable(all, out var refused, out _);
                Console.WriteLine($"       adapters up: {all.Count}, scannable: {usable.Count}, refused: {refused}");
                Assert(usable.All(a => a.Plan.Allowed && Ipv4.IsPrivate(a.Address) && a.Plan.Count <= 1022));
            });
            Run("LIVE: neighbour table can be read and parsed", () =>
            {
                var usable = AdapterChoice.Usable(Adapters.ReadActive(), out _, out _);
                if (usable.Count == 0) { Console.WriteLine("       (no scannable adapter; skipped)"); return; }
                var rows = NeighbourReader.Read(usable[0].Plan);
                Console.WriteLine($"       neighbour entries in range: {rows.Count}");
                Assert(rows.All(r => usable[0].Plan.Contains(r.Ip) && MacAddress.IsUsable(r.Mac)));
            });
            Run("LIVE: full scan of the local subnet completes, finds this PC, honours the limits", () =>
            {
                var usable = AdapterChoice.Usable(Adapters.ReadActive(), out _, out _);
                if (usable.Count == 0) { Console.WriteLine("       (no scannable adapter; skipped)"); return; }
                var a = usable[0];
                var maxProgress = 0;
                var progress = new SyncProgress(p => { if (p.Phase.StartsWith("Looking")) maxProgress = Math.Max(maxProgress, p.Done); });
                var sw = System.Diagnostics.Stopwatch.StartNew();
                var devices = NetworkScanner.ScanAsync(a, progress, CancellationToken.None).GetAwaiter().GetResult();
                sw.Stop();
                var others = devices.Count(d => !d.IsThisPc);
                Console.WriteLine($"       scanned {a.Plan.Count} addresses in {sw.Elapsed.TotalSeconds:0.0} s; devices: {devices.Count}, other than this PC: {others}, " +
                                  $"answered ping: {devices.Count(d => d.Pinged)}, with MAC: {devices.Count(d => d.Mac != null)}, with name: {devices.Count(d => d.Name.Length > 0)}, " +
                                  $"router labelled: {devices.Any(d => d.IsRouter)}");
                Assert(devices.Any(d => d.IsThisPc), "this PC must be listed");
                Assert(devices.All(d => a.Plan.Contains(d.Ip) && Ipv4.IsPrivate(d.Ip)), "result outside the range");
                Assert(devices.Select(d => d.Ip).SequenceEqual(devices.Select(d => d.Ip).OrderBy(x => x)), "not sorted");
                Assert(maxProgress == a.Plan.Count, "progress reached " + maxProgress);
            });
            Run("LIVE: cancel stops a scan quickly", () =>
            {
                var usable = AdapterChoice.Usable(Adapters.ReadActive(), out _, out _);
                if (usable.Count == 0) { Console.WriteLine("       (no scannable adapter; skipped)"); return; }
                using (var cts = new CancellationTokenSource())
                {
                    cts.CancelAfter(300);
                    var sw = System.Diagnostics.Stopwatch.StartNew();
                    var cancelled = false;
                    try { NetworkScanner.ScanAsync(usable[0], null, cts.Token).GetAwaiter().GetResult(); }
                    catch (OperationCanceledException) { cancelled = true; }
                    sw.Stop();
                    Console.WriteLine($"       cancelled: {cancelled}, stopped after {sw.ElapsedMilliseconds} ms");
                    Assert(cancelled && sw.ElapsedMilliseconds < 4000, "did not stop in time");
                }
            });
            Run("LIVE: a ping to this PC's own address is answered (limits/ping path works)", () =>
            {
                var usable = AdapterChoice.Usable(Adapters.ReadActive(), out _, out _);
                if (usable.Count == 0) { Console.WriteLine("       (no scannable adapter; skipped)"); return; }
                using (var p = new System.Net.NetworkInformation.Ping())
                {
                    var r = p.Send(new IPAddress(Ipv4.ToBytes(usable[0].Address)), 1000);
                    Assert(r.Status == System.Net.NetworkInformation.IPStatus.Success);
                }
            });
        }

        private sealed class SyncProgress : IProgress<ScanProgress>
        {
            private readonly Action<ScanProgress> _a;
            public SyncProgress(Action<ScanProgress> a) { _a = a; }
            public void Report(ScanProgress value) { lock (this) _a(value); }
        }

        // ---- helpers ----
        private static byte[] Row(string ip, byte[] mac, int type)
        {
            var b = new byte[Core.NeighbourTable.RowSize];
            BitConverter.GetBytes(11).CopyTo(b, 0);
            BitConverter.GetBytes(6).CopyTo(b, 4);
            mac.CopyTo(b, 8);
            IPAddress.Parse(ip).GetAddressBytes().CopyTo(b, 16);
            BitConverter.GetBytes(type).CopyTo(b, 20);
            return b;
        }

        private static byte[] Table(params byte[][] rows)
        {
            var all = new List<byte>(BitConverter.GetBytes(rows.Length));
            foreach (var r in rows) all.AddRange(r);
            return all.ToArray();
        }

        private static void Run(string name, Action test)
        {
            try { test(); _passed++; Console.WriteLine("  ok   " + name); }
            catch (Exception ex) { Failures.Add(name + ": " + ex.Message); Console.WriteLine("  FAIL " + name + ": " + ex.Message); }
        }

        private static void Assert(bool condition, string message = "assertion failed")
        {
            if (!condition) throw new Exception(message);
        }
    }
}
