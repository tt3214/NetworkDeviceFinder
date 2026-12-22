using System;
using System.Collections.Generic;
using System.Linq;

namespace NetworkDeviceFinder.Core
{
    /// <summary>One active network adapter, as plain data (read from Windows by Sys/Adapters).</summary>
    public sealed class AdapterInfo
    {
        public string Name = "";
        public uint Address;
        public uint Mask;
        public uint? Gateway;
        public byte[] Mac;
        public ScanPlan Plan;
        public override string ToString() => Name + " (" + Ipv4.ToText(Address) + ")";
    }

    public static class AdapterChoice
    {
        /// <summary>
        /// Adapters that can be scanned (private range). Others are left out, with their count reported separately.
        /// The first one is the default: an adapter that has a gateway comes first.
        /// </summary>
        public static List<AdapterInfo> Usable(IEnumerable<AdapterInfo> all, out int refused, out string firstRefusal)
        {
            var list = new List<AdapterInfo>();
            refused = 0;
            firstRefusal = null;
            foreach (var a in all)
            {
                a.Plan = ScanPlan.Create(a.Address, a.Mask);
                if (a.Plan.Allowed) list.Add(a);
                else { refused++; if (firstRefusal == null) firstRefusal = a.Plan.Refusal; }
            }
            return list.OrderByDescending(a => a.Gateway.HasValue).ToList();
        }
    }
}
