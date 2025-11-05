using Microsoft.Extensions.Logging;
using PacketDotNet;
using PacketDotNet.Utils;
using SharpPcap;
using SharpPcap.LibPcap;

namespace NetworkAnalyzer.Services
{

    public class NetTrafficAnalyzer : BackgroundService
    {

        private readonly IConfiguration _configuration;
        private readonly ILogger<NetTrafficAnalyzer> _logger;


        public NetTrafficAnalyzer(IConfiguration configuration, ILogger<NetTrafficAnalyzer> logger)
        {
            _configuration = configuration;
            _logger = logger;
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
                _logger.LogInformation("Failed to parse packet.");
                return;
            }



            var ethernetPacket = p.Extract<EthernetPacket>();


            if (ethernetPacket != null)
            {
                _logger.LogInformation($"Ethernet Packet: {ethernetPacket.SourceHardwareAddress} -> {ethernetPacket.DestinationHardwareAddress}, Type: {ethernetPacket.Type}");
            }
            else
            {
                _logger.LogInformation("Non-Ethernet packet captured.");
                return;
            }


            if (ethernetPacket.PayloadPacket is IPPacket ipPacket)
            {
                _logger.LogInformation($"IP Packet: {ipPacket.SourceAddress} -> {ipPacket.DestinationAddress}, Protocol: {ipPacket.Protocol}");
                if (ipPacket.PayloadPacket is TcpPacket tcpPacket)
                {
                    _logger.LogInformation($"TCP Packet: {tcpPacket.SourcePort} -> {tcpPacket.DestinationPort}, Flags: {tcpPacket.Flags}");
                }
                else if (ipPacket.PayloadPacket is UdpPacket udpPacket)
                {
                    _logger.LogInformation($"UDP Packet: {udpPacket.SourcePort} -> {udpPacket.DestinationPort}");
                }
            }
            else if (ethernetPacket.PayloadPacket is ArpPacket arpPacket)
            {
                _logger.LogInformation($"ARP Packet: {arpPacket.SenderProtocolAddress} is at {arpPacket.SenderHardwareAddress}");
            }
            else
            {
                _logger.LogInformation("Non-IP packet captured.");
            }

            

        }



        

        protected override async Task ExecuteAsync(CancellationToken stoppingToken)
        {
            var ver = Pcap.SharpPcapVersion;
            _logger.LogInformation($"SharpPcap Version: {ver}");

            var devices = CaptureDeviceList.Instance;

            if (devices.Count < 1)
            {
                _logger.LogInformation("No devices found");
                return;

            }

            var deviceHint = _configuration["NetworkMonitor:DeviceDescriptionHint"] ?? "Realtek PCIe GbE Family Controller";

            ListDevices(devices);


            var device = devices.FirstOrDefault(dev => !string.IsNullOrEmpty(dev.Description) && dev.Description.Contains(deviceHint, StringComparison.OrdinalIgnoreCase));

            if (device == null)
            {
                _logger.LogInformation($"No device found containing '{deviceHint}'.");
                return;
            }


            _logger.LogInformation($"Using device: {device.Description} ({device.Name})");


            device.OnPacketArrival += new PacketArrivalEventHandler(device_OnPacketHandler);


            device.Open(DeviceModes.Promiscuous);

            device.Filter = "ip and not broadcast and not multicast and not port 53 and not port 123";

            device.StartCapture();



            try
            {
                while (!stoppingToken.IsCancellationRequested)
                {
                    await Task.Delay(1000, stoppingToken);
                }
            }
            catch (TaskCanceledException)
            {
                // Expected when the token is canceled
            }
            finally
            {
                device.StopCapture();
                _logger.LogInformation(device.Statistics?.ToString());
                device.Close();
                _logger.LogInformation("Capture stopped.");
            }
        }
    }

}