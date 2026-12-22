using System;
using NetworkDeviceFinder.UI;
using WUH.Shared;

namespace NetworkDeviceFinder
{
    internal static class Program
    {
        [STAThread]
        private static void Main(string[] args) => UtilityForm.RunApp("Network Device Finder", () => new MainForm());
    }
}
