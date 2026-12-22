using System;
using System.Collections.Generic;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using NetworkDeviceFinder.Core;

namespace NetworkDeviceFinder.Sys
{
    /// <summary>Lists this PC's active IPv4 adapters (read-only; nothing is sent).</summary>
    public static class Adapters
    {
        public static List<AdapterInfo> ReadActive()
        {
            var result = new List<AdapterInfo>();
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback || nic.NetworkInterfaceType == NetworkInterfaceType.Tunnel) continue;
                IPInterfaceProperties props;
                try { props = nic.GetIPProperties(); } catch (NetworkInformationException) { continue; }
                uint? gateway = null;
                foreach (var g in props.GatewayAddresses)
                    if (g.Address.AddressFamily == AddressFamily.InterNetwork && !g.Address.Equals(System.Net.IPAddress.Any))
                    { gateway = Ipv4.FromBytes(g.Address.GetAddressBytes()); break; }
                foreach (var u in props.UnicastAddresses)
                {
                    if (u.Address.AddressFamily != AddressFamily.InterNetwork || u.IPv4Mask == null) continue;
                    result.Add(new AdapterInfo
                    {
                        Name = nic.Name,
                        Address = Ipv4.FromBytes(u.Address.GetAddressBytes()),
                        Mask = Ipv4.FromBytes(u.IPv4Mask.GetAddressBytes()),
                        Gateway = gateway,
                        Mac = nic.GetPhysicalAddress().GetAddressBytes(),
                    });
                    break;
                }
            }
            return result;
        }
    }
}
