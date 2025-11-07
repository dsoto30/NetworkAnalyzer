using PacketDotNet;
using SharpPcap;
using SharpPcap.LibPcap;
using System.Net;

namespace NetworkAnalyzer.CaptureService.Services
{ 

    public class NetTrafficAnalyzer : BackgroundService
    {

        private readonly IConfiguration _configuration;
        private readonly ILogger<NetTrafficAnalyzer> _logger;

        private readonly DeviceRepository _deviceRepository;
        private readonly TrafficAggregatorService _trafficAggregator;

        public LibPcapLiveDevice? SharedDevice { get; private set; }


        public NetTrafficAnalyzer(IConfiguration configuration, ILogger<NetTrafficAnalyzer> logger, DeviceRepository deviceRepository, TrafficAggregatorService trafficAggregatorService)
        {
            _configuration = configuration;
            _logger = logger;
            _deviceRepository = deviceRepository;
            _trafficAggregator = trafficAggregatorService;
        }


        private void ListDevices(LibPcapLiveDeviceList devices)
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
                _logger.LogError("Failed to parse packet.");
                return;
            }



            var ethernetPacket = p.Extract<EthernetPacket>();


            if (ethernetPacket != null)
            {
                //_logger.LogInformation($"Ethernet Packet: {ethernetPacket.SourceHardwareAddress} -> {ethernetPacket.DestinationHardwareAddress}, Type: {ethernetPacket.Type}");
            }
            else
            {
                _logger.LogWarning("Non-Ethernet packet captured.");
                return;
            }


            if (ethernetPacket.PayloadPacket is IPPacket ipPacket)
            {
                //_logger.LogInformation($"IP Packet: {ipPacket.SourceAddress} -> {ipPacket.DestinationAddress}, Protocol: {ipPacket.Protocol}");
                _trafficAggregator.AddPacket(ipPacket);


                if (ipPacket.PayloadPacket is TcpPacket tcpPacket)
                {
                    //_logger.LogInformation($"TCP Packet: {tcpPacket.SourcePort} -> {tcpPacket.DestinationPort}, Flags: {tcpPacket.Flags}");
                }
                else if (ipPacket.PayloadPacket is UdpPacket udpPacket)
                {
                    //_logger.LogInformation($"UDP Packet: {udpPacket.SourcePort} -> {udpPacket.DestinationPort}");
                }
            }
            else if (ethernetPacket.PayloadPacket is ArpPacket arpPacket)
            {
                if (arpPacket.Operation == ArpOperation.Response)
                {

                    _ = HandleDiscoveredDeviceAsync(arpPacket);
                }

            }
            else
            {
                _logger.LogWarning("Non-IP packet captured.");
            }

            

        }

        /// <summary>
        /// Performs the slow I/O (DNS lookup) for a discovered device
        /// on a separate thread pool thread, without blocking the capture.
        /// </summary>
        private async Task HandleDiscoveredDeviceAsync(ArpPacket arpPacket)
        {
            // This code runs "in the background"
            try
            {
                string ipAddress = arpPacket.SenderProtocolAddress.ToString();
                string macAddress = arpPacket.SenderHardwareAddress.ToString();
                string hostname = ipAddress; // Default to IP address

                try
                {
                    // We can safely await here!
                    IPHostEntry hostEntry = await Dns.GetHostEntryAsync(ipAddress);
                    hostname = hostEntry.HostName;
                }
                catch (Exception)
                {
                    // Failed to find a name (this is normal)
                }

                // Now, log the complete discovery
                _logger.LogInformation($"[DISCOVERY]: IP={ipAddress}, MAC={macAddress}, Name={hostname}");

                await _deviceRepository.GetOrCreateDeviceAsync(
                    ipAddress: ipAddress,
                    macAddress: macAddress,
                    hostname: hostname,
                    isLocal: true);
            }
            catch (Exception ex)
            {
                // Handle any errors from the new task
                _logger.LogWarning(ex, "Failed to handle discovered device.");
            }
            }




        protected override async Task ExecuteAsync(CancellationToken stoppingToken)
        {
            var ver = Pcap.SharpPcapVersion;
            _logger.LogInformation($"SharpPcap Version: {ver}");

            var devices = LibPcapLiveDeviceList.Instance;

            if (devices.Count < 1)
            {
                _logger.LogError("No devices found");
                return;

            }

            var deviceHint = _configuration["NetworkMonitor:DeviceDescriptionHint"] ?? "Realtek PCIe GbE Family Controller";

            //ListDevices(devices);


            var device = devices.FirstOrDefault(dev => !string.IsNullOrEmpty(dev.Description) && dev.Description.Contains(deviceHint, StringComparison.OrdinalIgnoreCase));

            if (device == null)
            {
                _logger.LogError($"No device found containing '{deviceHint}'.");
                return;
            }


            _logger.LogInformation($"Using device: {device.Description} ({device.Name})");

            this.SharedDevice = device;


            device.OnPacketArrival += device_OnPacketHandler;


            device.Open(DeviceModes.Promiscuous);

            device.Filter = "arp or (ip and not broadcast and not multicast and not port 53 and not port 123)";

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
                this.SharedDevice = null;
                device.StopCapture();
                _logger.LogInformation(device.Statistics?.ToString());
                device.Close();
                _logger.LogInformation("Capture stopped.");
            }
        }
    }

}