using System;
using System.Collections.Generic;
using System.Text;

namespace NetworkDeviceFinder.Core
{
    /// <summary>MAC address text, randomised-address detection and a deliberately tiny vendor table.</summary>
    public static class MacAddress
    {
        public const string Unknown = "Unknown";
        public const string Randomised = "Private (randomised) address";

        public static string Format(byte[] mac)
        {
            if (mac == null || mac.Length != 6) return "";
            var sb = new StringBuilder(17);
            for (var i = 0; i < 6; i++)
            {
                if (i > 0) sb.Append('-');
                sb.Append(mac[i].ToString("X2"));
            }
            return sb.ToString();
        }

        /// <summary>Accepts "AA-BB-CC-DD-EE-FF" or "AA:BB:CC:DD:EE:FF" (any case).</summary>
        public static bool TryParse(string text, out byte[] mac)
        {
            mac = null;
            if (text == null || text.Length != 17) return false;
            var result = new byte[6];
            for (var i = 0; i < 6; i++)
            {
                var o = i * 3;
                if (i < 5 && text[o + 2] != '-' && text[o + 2] != ':') return false;
                var hi = Hex(text[o]);
                var lo = Hex(text[o + 1]);
                if (hi < 0 || lo < 0) return false;
                result[i] = (byte)(hi * 16 + lo);
            }
            mac = result;
            return true;
        }

        private static int Hex(char c) => c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;

        /// <summary>"Locally administered" bit (0x02 of the first byte): set by phones and PCs that hide their real hardware address.</summary>
        public static bool IsRandomised(byte[] mac) => mac != null && mac.Length == 6 && (mac[0] & 0x02) != 0;

        public static bool IsUsable(byte[] mac)
        {
            if (mac == null || mac.Length != 6) return false;
            var allZero = true;
            var allFf = true;
            foreach (var b in mac) { if (b != 0) allZero = false; if (b != 0xFF) allFf = false; }
            return !allZero && !allFf && (mac[0] & 0x01) == 0; // not multicast
        }

        // Only prefixes whose owner is certain. Anything else is shown as "Unknown": a wrong brand is worse than none.
        private static readonly Dictionary<string, string> Oui = new Dictionary<string, string>
        {
            { "000C29", "VMware" }, { "005056", "VMware" }, { "000569", "VMware" }, { "001C14", "VMware" },
            { "080027", "VirtualBox (Oracle)" },
            { "00155D", "Microsoft (Hyper-V)" },
            { "0050F2", "Microsoft" },
            { "B827EB", "Raspberry Pi" }, { "DCA632", "Raspberry Pi" }, { "E45F01", "Raspberry Pi" },
            { "00000C", "Cisco" },
            { "000393", "Apple" }, { "000A27", "Apple" }, { "000A95", "Apple" }, { "001CB3", "Apple" },
            { "0002B3", "Intel" }, { "000347", "Intel" },
            { "001422", "Dell" }, { "00065B", "Dell" },
            { "001A11", "Google" },
            { "000E58", "Sonos" },
            { "002722", "Ubiquiti" },
            { "44650D", "Amazon" },
        };

        public static int VendorTableSize => Oui.Count;

        /// <summary>Vendor name, "Private (randomised) address", or "Unknown". Never a guess.</summary>
        public static string Vendor(byte[] mac)
        {
            if (!IsUsable(mac)) return "";
            if (IsRandomised(mac)) return Randomised;
            var key = mac[0].ToString("X2") + mac[1].ToString("X2") + mac[2].ToString("X2");
            return Oui.TryGetValue(key, out var name) ? name : Unknown;
        }
    }
}
