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


        private void ListDevices(CaptureDeviceList devices)
        {
            foreach (var dev in devices)
            {
                Console.WriteLine($"{dev.ToString()}");
            }

        }



        private void device_OnPacketHandler(object sender, PacketCapture e)
        {
            var rawPacket = e.GetPacket();

            var p = Packet.ParsePacket(rawPacket.LinkLayerType, rawPacket.Data);

            if (p == null)
            {
                Console.WriteLine("Failed to parse packet.");
                return;
            }



            var ethernetPacket = p.Extract<EthernetPacket>();


            if (ethernetPacket != null)
            {
                Console.WriteLine($"Ethernet Packet: {ethernetPacket.SourceHardwareAddress} -> {ethernetPacket.DestinationHardwareAddress}, Type: {ethernetPacket.Type}");
            }
            else
            {
                Console.WriteLine("Non-Ethernet packet captured.");
                return;
            }


            if (ethernetPacket.PayloadPacket is IPPacket ipPacket)
            {
                Console.WriteLine($"IP Packet: {ipPacket.SourceAddress} -> {ipPacket.DestinationAddress}, Protocol: {ipPacket.Protocol}");
                if (ipPacket.PayloadPacket is TcpPacket tcpPacket)
                {
                    Console.WriteLine($"TCP Packet: {tcpPacket.SourcePort} -> {tcpPacket.DestinationPort}, Flags: {tcpPacket.Flags}");
                }
                else if (ipPacket.PayloadPacket is UdpPacket udpPacket)
                {
                    Console.WriteLine($"UDP Packet: {udpPacket.SourcePort} -> {udpPacket.DestinationPort}");
                }
            }
            else if (ethernetPacket.PayloadPacket is ArpPacket arpPacket)
            {
                Console.WriteLine($"ARP Packet: {arpPacket.SenderProtocolAddress} is at {arpPacket.SenderHardwareAddress}");
            }
            else
            {
                Console.WriteLine("Non-IP packet captured.");
            }

            Console.WriteLine();

        }



        public async Task StartAsync(CancellationToken token)
        {
            var ver = Pcap.SharpPcapVersion;
            Console.WriteLine($"SharpPcap Version: {ver}");

            var devices = CaptureDeviceList.Instance;

            if (devices.Count < 1)
            {
                Console.WriteLine("No devices found");
                return;

            }

            var deviceHint = _configuration["NetworkMonitor:DeviceDescriptionHint"] ?? "Realtek PCIe GbE Family Controller";

            ListDevices(devices);


            var device = devices.FirstOrDefault(dev => !string.IsNullOrEmpty(dev.Description) && dev.Description.Contains(deviceHint, StringComparison.OrdinalIgnoreCase));

            if (device == null)
            {
                Console.WriteLine($"No device found containing '{deviceHint}'.");
                return;
            }


            Console.WriteLine($"Using device: {device.Description} ({device.Name})");


            device.OnPacketArrival += new PacketArrivalEventHandler(device_OnPacketHandler);


            device.Open(DeviceModes.Promiscuous);

            device.Filter = "ip and not broadcast and not multicast and not port 53 and not port 123";

            device.StartCapture();
            


            try 
            {
                while (!token.IsCancellationRequested)
                {
                    await Task.Delay(1000, token);
                }
            }
            catch (TaskCanceledException)
            {
                // Expected when the token is canceled
            }
            finally
            {
                device.StopCapture();
                Console.WriteLine(device.Statistics?.ToString());
                device.Close();
                Console.WriteLine("Capture stopped.");
            }



        }
    }

}