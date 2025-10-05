using Microsoft.Identity.Client;
using SharpPcap;
using SharpPcap.LibPcap;

namespace NetworkAnalyzer.Services
{

    public class NetTrafficAnalyzer
    {
        public void ListDevices()
        {
            var devices = LibPcapLiveDeviceList.Instance;

            if (devices.Count < 1)
            {
                Console.WriteLine("No devices were found on this machine.");
                return;
            }


            Console.WriteLine("\nAvailable network interfaces:");
            Console.WriteLine("------------------------------------------------------");

            foreach (var dev in devices)
            {
                Console.WriteLine($"Name: {dev.Name}");
                Console.WriteLine($"Description: {dev.Description}");

                // Display addresses (IP, MAC, etc.)
                foreach (var addr in dev.Addresses)
                {
                    if (addr.Addr != null)
                        Console.WriteLine($"  Address: {addr.Addr}");
                    if (addr.Netmask != null)
                        Console.WriteLine($"  Netmask: {addr.Netmask}");
                    if (addr.Broadaddr != null)
                        Console.WriteLine($"  Broadcast: {addr.Broadaddr}");
                }

                Console.WriteLine();
            }
        }

        private void Device_OnPacketArrival(object s, PacketCapture e)
        {
            var time = e.Header.Timeval.Date;
            var len = e.Data.Length;
            var rawPacket = e.GetPacket();
            Console.WriteLine("{0}:{1}:{2},{3} Len={4}",
                time.Hour, time.Minute, time.Second, time.Millisecond, len);
            Console.WriteLine(rawPacket.ToString());
        }

        public async Task StartAsync(CancellationToken token)
        {
            var ver = Pcap.SharpPcapVersion;
            Console.WriteLine("SharpPcap Version: {0}", ver);

            var devices = LibPcapLiveDeviceList.Instance;

            if (devices.Count < 1)
            {
                Console.WriteLine("No devices found");
                return;

            }


            ListDevices();

            Console.WriteLine("\nThe following devices are available on this machine:");
            Console.WriteLine("----------------------------------------------------\n");


            using var device = LibPcapLiveDeviceList.Instance[0];
            device.Open();
            device.OnPacketArrival += Device_OnPacketArrival;
            device.StartCapture();

            Console.WriteLine("Packet capture started...");


            try
            {
                while (!token.IsCancellationRequested)
                {

                    await Task.Delay(1000, token);
                }
            }
            finally
            {
                device.StopCapture();
                device.Close();
                Console.WriteLine("Packet capture stopped.");
            }



        }
    }

}