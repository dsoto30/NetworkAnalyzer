using PacketDotNet;
using PacketDotNet.Utils;
using SharpPcap;
using SharpPcap.LibPcap;

namespace NetworkAnalyzer.Services
{

    public class NetTrafficAnalyzer
    {

        private readonly IConfiguration _configuration;


        public NetTrafficAnalyzer(IConfiguration configuration)
        {
            _configuration = configuration;
        }


        public void ListDevices(LibPcapLiveDeviceList devices)
        {
            foreach (var dev in devices)
            {
                Console.WriteLine($"{dev.ToString()}");
            }

        }




        public async Task StartAsync(CancellationToken token)
        {
            var ver = Pcap.SharpPcapVersion;
            Console.WriteLine($"SharpPcap Version: {ver}");

            var devices = LibPcapLiveDeviceList.Instance;

            if (devices.Count < 1)
            {
                Console.WriteLine("No devices found");
                return;

            }

            var deviceHint = _configuration["NetworkMonitor:DeviceDescriptionHint"] ?? "Realtek PCIe GbE Family Controller";

            ListDevices(devices);


            var device = devices.FirstOrDefault(dev => !string.IsNullOrEmpty(dev.Description) && dev.Description.Contains(deviceHint, StringComparison.OrdinalIgnoreCase));

            if (device is null)
            {
                Console.WriteLine($"No device found containing '{deviceHint}'.");
            }
            else
            {
                Console.WriteLine($"Using device: {device.Description} ({device.Name})");
            }




            try
            {
                    while (!token.IsCancellationRequested)
                    {

                        await Task.Delay(1000, token);
                    }
                }
                finally
                {
                    Console.WriteLine("Packet capture stopped.");
                }



        }
    }

}