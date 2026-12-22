using System.Collections.Generic;

namespace NetworkDeviceFinder.Core
{
    /// <summary>Made-up devices for screenshots (WUH_SAMPLE=1), so a real network is never shown. Documentation-style values only.</summary>
    public static class SampleData
    {
        public static AdapterInfo Adapter()
        {
            Ipv4.TryParse("192.168.1.24", out var ip);
            Ipv4.TryParse("255.255.255.0", out var mask);
            Ipv4.TryParse("192.168.1.1", out var gw);
            var a = new AdapterInfo { Name = "Wi-Fi", Address = ip, Mask = mask, Gateway = gw };
            a.Plan = ScanPlan.Create(ip, mask);
            return a;
        }

        public static List<Device> Devices()
        {
            Device D(string ip, string name, string mac, long ms, bool me = false, bool router = false)
            {
                Ipv4.TryParse(ip, out var addr);
                MacAddress.TryParse(mac, out var m);
                return new Device { Ip = addr, Name = name, Mac = m, ResponseMs = ms, IsThisPc = me, IsRouter = router };
            }
            return DeviceList.Sort(new List<Device>
            {
                D("192.168.1.1", "router.example", "00-00-5E-00-53-01", 2, false, true),
                D("192.168.1.9", "Living-room-TV", "00-00-5E-00-53-09", 18),
                D("192.168.1.10", "Office-printer", "00-00-5E-00-53-0A", 6),
                D("192.168.1.24", "SAMPLE-LAPTOP", "00-00-5E-00-53-18", 0, true),
                D("192.168.1.31", "Kitchen-speaker", "00-00-5E-00-53-1F", 41),
                D("192.168.1.57", "", "02-00-5E-00-53-39", -1),
                D("192.168.1.102", "Guest-phone", "02-00-5E-00-53-66", -1),
                D("192.168.1.130", "Garage-camera", "00-00-5E-00-53-82", 12),
            });
        }
    }
}
