using System;
using System.Collections.Generic;

namespace NetworkDeviceFinder.Core
{
    public struct Neighbour
    {
        public uint Ip;
        public byte[] Mac;
    }

    /// <summary>Reads the bytes of the Windows IPv4 neighbour (ARP) table, MIB_IPNETTABLE. Pure parsing, no Windows calls.</summary>
    public static class NeighbourTable
    {
        // MIB_IPNETROW: dwIndex(4) dwPhysAddrLen(4) bPhysAddr[8] dwAddr(4) dwType(4) = 24 bytes
        public const int RowSize = 24;
        private const int TypeInvalid = 2;

        /// <summary>
        /// Rows that carry a real 6-byte unicast hardware address, are not "invalid", and lie inside <paramref name="plan"/>.
        /// Addresses outside the plan (multicast, broadcast, other networks) are dropped. A false row count cannot read past the buffer.
        /// </summary>
        public static List<Neighbour> Parse(byte[] table, ScanPlan plan)
        {
            var result = new List<Neighbour>();
            if (table == null || table.Length < 4 || plan == null || !plan.Allowed) return result;
            var declared = BitConverter.ToUInt32(table, 0);
            var fits = (table.Length - 4) / RowSize;
            var count = (int)Math.Min(declared, (uint)fits);
            var seen = new HashSet<uint>();
            for (var i = 0; i < count; i++)
            {
                var o = 4 + i * RowSize;
                var len = BitConverter.ToUInt32(table, o + 4);
                var type = BitConverter.ToUInt32(table, o + 20);
                if (len != 6 || type == TypeInvalid) continue;
                var mac = new byte[6];
                Array.Copy(table, o + 8, mac, 0, 6);
                if (!MacAddress.IsUsable(mac)) continue;
                var ip = Ipv4.FromBytes(new[] { table[o + 16], table[o + 17], table[o + 18], table[o + 19] });
                if (!plan.Contains(ip) || !Ipv4.IsPrivate(ip)) continue;
                if (seen.Add(ip)) result.Add(new Neighbour { Ip = ip, Mac = mac });
            }
            return result;
        }
    }
}
