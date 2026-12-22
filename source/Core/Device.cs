using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;

namespace NetworkDeviceFinder.Core
{
    public sealed class Device
    {
        public uint Ip;
        public string Name = "";
        public byte[] Mac;
        /// <summary>Round-trip time in ms when the device answered a ping; -1 when it did not.</summary>
        public long ResponseMs = -1;
        public bool Pinged => ResponseMs >= 0;
        public bool IsThisPc;
        public bool IsRouter;

        public string IpText => Ipv4.ToText(Ip);
        public string MacText => MacAddress.Format(Mac);
        public string Vendor => MacAddress.Vendor(Mac);

        public string Label => IsThisPc && IsRouter ? "This PC, Router" : IsThisPc ? "This PC" : IsRouter ? "Router" : "";

        public string ResponseText => Pinged ? (ResponseMs < 1 ? "<1 ms" : ResponseMs + " ms") : "No reply";
    }

    /// <summary>Combines ping answers, the neighbour table and names into one sorted list, and exports it.</summary>
    public static class DeviceList
    {
        public static List<Device> Build(
            ScanPlan plan, IDictionary<uint, long> pingReplies, IEnumerable<Neighbour> neighbours,
            uint? ownAddress, string ownName, uint? router)
        {
            var map = new Dictionary<uint, Device>();
            Device Get(uint ip)
            {
                if (!map.TryGetValue(ip, out var d)) map[ip] = d = new Device { Ip = ip };
                return d;
            }
            foreach (var kv in pingReplies) if (plan.Contains(kv.Key)) Get(kv.Key).ResponseMs = kv.Value;
            foreach (var n in neighbours) if (plan.Contains(n.Ip)) Get(n.Ip).Mac = n.Mac;
            if (ownAddress.HasValue && plan.Contains(ownAddress.Value))
            {
                var me = Get(ownAddress.Value);
                me.IsThisPc = true;
                if (string.IsNullOrEmpty(me.Name)) me.Name = ownName ?? "";
            }
            if (router.HasValue && plan.Contains(router.Value) && map.TryGetValue(router.Value, out var r)) r.IsRouter = true;
            return Sort(map.Values);
        }

        /// <summary>Numeric order (so .9 comes before .10).</summary>
        public static List<Device> Sort(IEnumerable<Device> devices) => devices.OrderBy(d => d.Ip).ToList();

        public static string Summary(IList<Device> devices)
        {
            var answered = devices.Count(d => d.Pinged);
            return devices.Count + (devices.Count == 1 ? " device found" : " devices found") +
                   " (" + answered + " answered a ping, " + (devices.Count - answered) + " found only in Windows' address table)";
        }

        // ---- export ----

        public static readonly string[] Columns = { "IP address", "Name", "MAC address", "Vendor", "Label", "Response time" };

        /// <summary>CSV text. Cells that a spreadsheet could run as a formula get a leading apostrophe (device names are set by other people).</summary>
        public static string ToCsv(IEnumerable<Device> devices)
        {
            var sb = new StringBuilder();
            sb.Append(string.Join(",", Columns.Select(CsvCell))).Append("\r\n");
            foreach (var d in devices)
                sb.Append(string.Join(",", Row(d).Select(CsvCell))).Append("\r\n");
            return sb.ToString();
        }

        /// <summary>Tab-separated, for pasting into a spreadsheet or chat.</summary>
        public static string ToText(IEnumerable<Device> devices)
        {
            var sb = new StringBuilder();
            sb.Append(string.Join("\t", Columns)).Append("\r\n");
            foreach (var d in devices)
                sb.Append(string.Join("\t", Row(d).Select(c => c.Replace('\t', ' ').Replace('\r', ' ').Replace('\n', ' ')))).Append("\r\n");
            return sb.ToString();
        }

        private static string[] Row(Device d) => new[] { d.IpText, d.Name, d.MacText, d.Vendor, d.Label, d.ResponseText };

        public static string CsvCell(string value)
        {
            value = value ?? "";
            if (value.Length > 0 && "=+-@\t\r".IndexOf(value[0]) >= 0) value = "'" + value;
            if (value.IndexOfAny(new[] { ',', '"', '\r', '\n' }) >= 0 || value.StartsWith("'"))
                return "\"" + value.Replace("\"", "\"\"") + "\"";
            return value;
        }

        public static string SafeName(string name)
        {
            if (string.IsNullOrEmpty(name)) return "";
            var sb = new StringBuilder();
            foreach (var c in name.Trim())
                if (!char.IsControl(c)) sb.Append(c);
            var s = sb.ToString();
            return s.Length > 63 ? s.Substring(0, 63) : s;
        }
    }
}
