using System;

namespace NetworkDeviceFinder.Core
{
    /// <summary>
    /// Which addresses may be scanned. The rules (spec for this tool): private IPv4 ranges only, and never more
    /// than a /22 (1022 usable addresses). A bigger network is cut down to the /22 around this PC's own address.
    /// </summary>
    public sealed class ScanPlan
    {
        public const int MaxPrefixLength = 22;

        public bool Allowed { get; private set; }
        /// <summary>Plain-English reason when <see cref="Allowed"/> is false.</summary>
        public string Refusal { get; private set; }
        /// <summary>True when the real network was bigger than a /22 and the range was cut down.</summary>
        public bool Capped { get; private set; }
        public int PrefixLength { get; private set; }
        public uint Network { get; private set; }
        public uint First { get; private set; }
        public uint Last { get; private set; }
        public int Count => Allowed ? (int)(Last - First + 1) : 0;

        public bool Contains(uint ip) => Allowed && ip >= First && ip <= Last;

        public string Describe() =>
            "Scanning " + Ipv4.ToText(First) + " \u2013 " + Ipv4.ToText(Last) + " (" + Count + " addresses)";

        public static ScanPlan Create(uint ownAddress, uint mask)
        {
            if (!Ipv4.IsPrivate(ownAddress))
                return Refuse("This network does not use a private address range (10.x.x.x, 172.16\u201331.x.x or 192.168.x.x), so it will not be scanned. Only home and office networks are scanned.");
            if (!Ipv4.TryPrefixLength(mask, out var prefix))
                return Refuse("Windows reported a network mask that cannot be used.");
            if (prefix > 30)
                return Refuse("This network is too small to contain other devices.");

            var capped = false;
            if (prefix < MaxPrefixLength)
            {
                prefix = MaxPrefixLength;
                capped = true;
            }
            var m = Ipv4.MaskFromPrefix(prefix);
            var network = ownAddress & m;
            var broadcast = network | ~m;
            var plan = new ScanPlan
            {
                Allowed = true,
                Capped = capped,
                PrefixLength = prefix,
                Network = network,
                First = network + 1,
                Last = broadcast - 1,
            };
            // Defence in depth: both ends of the range must still be private.
            if (!Ipv4.IsPrivate(plan.First) || !Ipv4.IsPrivate(plan.Last))
                return Refuse("That address range is not private, so it will not be scanned.");
            return plan;
        }

        private static ScanPlan Refuse(string why) => new ScanPlan { Allowed = false, Refusal = why };
    }
}
