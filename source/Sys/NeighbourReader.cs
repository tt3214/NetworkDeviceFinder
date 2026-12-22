using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using NetworkDeviceFinder.Core;

namespace NetworkDeviceFinder.Sys
{
    /// <summary>Reads Windows' own IPv4 neighbour (ARP) table with GetIpNetTable. Read-only; arp.exe is not used.</summary>
    public static class NeighbourReader
    {
        private const int ERROR_INSUFFICIENT_BUFFER = 122;

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern int GetIpNetTable(IntPtr table, ref int size, bool order);

        public static List<Neighbour> Read(ScanPlan plan) => NeighbourTable.Parse(ReadRaw(), plan);

        private static byte[] ReadRaw()
        {
            var size = 0;
            GetIpNetTable(IntPtr.Zero, ref size, false);
            for (var attempt = 0; attempt < 8; attempt++)
            {
                size += 4096;
                var buffer = Marshal.AllocHGlobal(size);
                try
                {
                    var r = GetIpNetTable(buffer, ref size, false);
                    if (r == 0)
                    {
                        var bytes = new byte[size];
                        Marshal.Copy(buffer, bytes, 0, size);
                        return bytes;
                    }
                    if (r == 232 /* ERROR_NO_DATA */) return new byte[4];
                    if (r != ERROR_INSUFFICIENT_BUFFER) throw new System.ComponentModel.Win32Exception(r);
                }
                finally { Marshal.FreeHGlobal(buffer); }
            }
            throw new System.ComponentModel.Win32Exception(ERROR_INSUFFICIENT_BUFFER);
        }
    }
}
