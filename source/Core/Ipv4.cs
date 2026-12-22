using System;
using System.Globalization;

namespace NetworkDeviceFinder.Core
{
    /// <summary>IPv4 addresses as plain numbers (host byte order, 192.168.1.10 = 0xC0A8010A). No Windows calls.</summary>
    public static class Ipv4
    {
        public static uint FromBytes(byte[] b) => ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];

        public static byte[] ToBytes(uint ip) => new[] { (byte)(ip >> 24), (byte)(ip >> 16), (byte)(ip >> 8), (byte)ip };

        public static string ToText(uint ip) => (ip >> 24) + "." + ((ip >> 16) & 255) + "." + ((ip >> 8) & 255) + "." + (ip & 255);

        /// <summary>Strict dotted-quad parser: exactly four decimal parts 0-255, no signs, spaces or other digit scripts.</summary>
        public static bool TryParse(string text, out uint ip)
        {
            ip = 0;
            if (text == null) return false;
            var parts = text.Split('.');
            if (parts.Length != 4) return false;
            uint value = 0;
            foreach (var p in parts)
            {
                if (p.Length == 0 || p.Length > 3) return false;
                foreach (var c in p) if (c < '0' || c > '9') return false;
                var n = int.Parse(p, CultureInfo.InvariantCulture);
                if (n > 255) return false;
                value = (value << 8) | (uint)n;
            }
            ip = value;
            return true;
        }

        /// <summary>True only for 10.0.0.0/8, 172.16.0.0/12 and 192.168.0.0/16.</summary>
        public static bool IsPrivate(uint ip) =>
            (ip >> 24) == 10 || (ip >> 20) == 0xAC1 /* 172.16-31 */ || (ip >> 16) == 0xC0A8;

        /// <summary>A mask is valid when it is some ones followed only by zeros (for example 255.255.255.0).</summary>
        public static bool TryPrefixLength(uint mask, out int prefix)
        {
            prefix = 0;
            var seenZero = false;
            for (var bit = 31; bit >= 0; bit--)
            {
                var one = ((mask >> bit) & 1) == 1;
                if (one && seenZero) return false;
                if (one) prefix++; else seenZero = true;
            }
            return true;
        }

        public static uint MaskFromPrefix(int prefix) => prefix <= 0 ? 0u : prefix >= 32 ? 0xFFFFFFFFu : 0xFFFFFFFFu << (32 - prefix);
    }
}
