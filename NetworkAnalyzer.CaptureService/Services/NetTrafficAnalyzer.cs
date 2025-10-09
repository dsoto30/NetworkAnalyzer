using Microsoft.Identity.Client;
using SharpPcap;
using SharpPcap.LibPcap;
using PacketDotNet;

namespace NetworkAnalyzer.Services
{

    public class NetTrafficAnalyzer
    {
        public void ListDevices(LibPcapLiveDeviceList? devices)
        {
            if (devices == null)
            {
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
            var rawPacket = e.GetPacket();
            var packet = Packet.ParsePacket(rawPacket.LinkLayerType, rawPacket.Data);
            
            var ipPacket = packet.Extract<IPPacket>();

            if (ipPacket == null)
            {
                return;
            }


            var logBuilder = new System.Text.StringBuilder();


            logBuilder.AppendLine($"[{rawPacket.Timeval.Date:HH:mm:ss:fff}]");
            logBuilder.AppendLine($"{ipPacket.SourceAddress} -> {ipPacket.DestinationAddress}");


            var tcpPacket = packet.Extract<TcpPacket>();

            if (tcpPacket != null)
            {
                logBuilder.Append($"TCP {tcpPacket.SourcePort} -> {tcpPacket.DestinationPort} ");
                logBuilder.Append($"[{tcpPacket.Flags.ToString()}] ");
            }
            else
            {
                var udpPacket = packet.Extract<UdpPacket>();
                if (udpPacket != null)
                {
                    logBuilder.Append($"UDP {udpPacket.SourcePort} -> {udpPacket.DestinationPort} ");
                }
                else
                {
                    logBuilder.Append($"{ipPacket.Protocol.ToString().ToUpper()} ");
                }
            }

            Console.WriteLine(logBuilder.ToString());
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


            ListDevices(devices);


            using var device = devices.FirstOrDefault(d => d.Description != null && d.Description.Contains("Realtek PCIe GbE Family Controller"));


            if (device == null)
            {
                Console.WriteLine("No matching device found...");
                return;
            }

            device.Open(DeviceModes.Promiscuous);
            device.Filter = "ip and not multicast and not (dst host 255.255.255.255) and not port 53 and not port 123";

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