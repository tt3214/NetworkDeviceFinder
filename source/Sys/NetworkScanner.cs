using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Threading;
using System.Threading.Tasks;
using NetworkDeviceFinder.Core;

namespace NetworkDeviceFinder.Sys
{
    public sealed class ScanProgress
    {
        public string Phase;
        public int Done;
        public int Total;
    }

    /// <summary>
    /// Gentle, read-only discovery of one private subnet: ICMP echo (ping) with limited concurrency, then Windows' neighbour
    /// table, then reverse-DNS names for the devices found. No ports are probed and nothing is sent outside the plan's range.
    /// </summary>
    public static class NetworkScanner
    {
        public const int MaxInFlight = 32;
        public const int PingTimeoutMs = 1000;
        public const int NameTimeoutMs = 1500;
        public const int MaxNameLookups = 8;

        public static async Task<List<Device>> ScanAsync(AdapterInfo adapter, IProgress<ScanProgress> progress, CancellationToken cancel)
        {
            var plan = adapter.Plan;
            if (plan == null || !plan.Allowed) throw new InvalidOperationException("Range not allowed");

            var replies = new ConcurrentDictionary<uint, long>();
            var total = plan.Count;
            var done = 0;
            progress?.Report(new ScanProgress { Phase = "Looking for devices", Done = 0, Total = total });

            using (var gate = new SemaphoreSlim(MaxInFlight))
            {
                var tasks = new List<Task>(total);
                for (var ip = plan.First; ip <= plan.Last; ip++)
                {
                    cancel.ThrowIfCancellationRequested();
                    await gate.WaitAsync(cancel).ConfigureAwait(false);
                    var target = ip;
                    tasks.Add(Task.Run(async () =>
                    {
                        try
                        {
                            var ms = await PingOne(plan, target).ConfigureAwait(false);
                            if (ms >= 0) replies[target] = ms;
                        }
                        finally
                        {
                            gate.Release();
                            var n = Interlocked.Increment(ref done);
                            if (n % 4 == 0 || n == total) progress?.Report(new ScanProgress { Phase = "Looking for devices", Done = n, Total = total });
                        }
                    }));
                }
                await Task.WhenAll(tasks).ConfigureAwait(false);
            }
            cancel.ThrowIfCancellationRequested();

            var neighbours = NeighbourReader.Read(plan);
            var devices = DeviceList.Build(plan, replies, neighbours, adapter.Address, SafeMachineName(), adapter.Gateway);
            foreach (var d in devices)
                if (d.IsThisPc && d.Mac == null && MacAddress.IsUsable(adapter.Mac)) d.Mac = adapter.Mac; // this PC is not in its own neighbour table

            progress?.Report(new ScanProgress { Phase = "Finding names", Done = 0, Total = devices.Count });
            await ResolveNames(devices, progress, cancel).ConfigureAwait(false);
            return devices;
        }

        private static string SafeMachineName() => DeviceList.SafeName(Environment.MachineName);

        /// <summary>One echo request. The address is checked against the plan again right before sending.</summary>
        private static async Task<long> PingOne(ScanPlan plan, uint ip)
        {
            if (!plan.Contains(ip) || !Ipv4.IsPrivate(ip)) return -1;
            try
            {
                using (var p = new Ping())
                {
                    var reply = await p.SendPingAsync(new IPAddress(Ipv4.ToBytes(ip)), PingTimeoutMs).ConfigureAwait(false);
                    return reply.Status == IPStatus.Success ? reply.RoundtripTime : -1;
                }
            }
            catch (PingException) { return -1; }
            catch (InvalidOperationException) { return -1; }
        }

        private static async Task ResolveNames(List<Device> devices, IProgress<ScanProgress> progress, CancellationToken cancel)
        {
            using (var gate = new SemaphoreSlim(MaxNameLookups))
            {
                var done = 0;
                var tasks = devices.Where(d => string.IsNullOrEmpty(d.Name)).Select(d => Task.Run(async () =>
                {
                    await gate.WaitAsync(cancel).ConfigureAwait(false);
                    try
                    {
                        if (cancel.IsCancellationRequested) return;
                        d.Name = await LookupName(d.Ip).ConfigureAwait(false);
                    }
                    finally
                    {
                        gate.Release();
                        progress?.Report(new ScanProgress { Phase = "Finding names", Done = Interlocked.Increment(ref done), Total = devices.Count });
                    }
                })).ToList();
                await Task.WhenAll(tasks).ConfigureAwait(false);
            }
            cancel.ThrowIfCancellationRequested();
        }

        /// <summary>Reverse DNS with a short timeout. Empty text when there is no name.</summary>
        public static async Task<string> LookupName(uint ip)
        {
            if (!Ipv4.IsPrivate(ip)) return "";
            try
            {
                var lookup = Dns.GetHostEntryAsync(new IPAddress(Ipv4.ToBytes(ip)));
                var finished = await Task.WhenAny(lookup, Task.Delay(NameTimeoutMs)).ConfigureAwait(false);
                if (finished != lookup) { var _ = lookup.ContinueWith(t => { var __ = t.Exception; }, TaskContinuationOptions.OnlyOnFaulted); return ""; }
                var host = lookup.Result.HostName ?? "";
                // A "name" that is just the address again carries no information.
                return host == Ipv4.ToText(ip) ? "" : DeviceList.SafeName(host);
            }
            catch (Exception) { return ""; }
        }
    }
}
