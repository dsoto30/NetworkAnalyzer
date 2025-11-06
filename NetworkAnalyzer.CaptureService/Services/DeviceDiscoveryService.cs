using PacketDotNet;
using SharpPcap;
using SharpPcap.LibPcap;
using System.Net;
using System.Net.NetworkInformation;

namespace NetworkAnalyzer.CaptureService.Services
{
    public class DeviceDiscoveryService : BackgroundService
    {
        private readonly ILogger<DeviceDiscoveryService> _logger;
        private readonly NetTrafficAnalyzer _netTrafficAnalyzer;

        public DeviceDiscoveryService(ILogger<DeviceDiscoveryService> logger, NetTrafficAnalyzer netTrafficAnalyzer)
        {
            _logger = logger;
            _netTrafficAnalyzer = netTrafficAnalyzer;
        }
        protected override async Task ExecuteAsync(CancellationToken stoppingToken)
        {
            await Task.Delay(5000, stoppingToken);
            

            while (!stoppingToken.IsCancellationRequested)
            {
                _logger.LogInformation("Discovering network devices...");


                try
                {
                    await ScanNetwork(stoppingToken);
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "Error during device discovery.");
                }


                await Task.Delay(TimeSpan.FromMinutes(5), stoppingToken);

            }
        }



        private async Task ScanNetwork(CancellationToken cancellationToken)
        {
            
            await Task.Delay(2000, cancellationToken);
            var device = _netTrafficAnalyzer.SharedDevice;


            if (device == null)
            {
                return;
            }

            var ipProperties = device.Addresses.FirstOrDefault(addr => addr.Addr?.type == Sockaddr.AddressTypes.AF_INET_AF_INET6 && addr.Addr.ipAddress != null);



            if (ipProperties == null || ipProperties.Addr?.ipAddress == null || ipProperties.Netmask?.ipAddress == null)
            {
                _logger.LogError("Scanner: Could not find an IPv4 address and subnet mask for the device.");
                return;
            }


            var selfIp = ipProperties.Addr.ipAddress;
            var subnetMask = ipProperties.Netmask.ipAddress;
            var macAddress = device.MacAddress;


            // 1. Calculate the prefix length (e.g., 24) from the subnet mask IP
            int prefixLength = SubnetMaskToPrefixLength(subnetMask);

            // 2. Calculate the base network address (e.g., 192.168.0.0)
            IPAddress networkAddress = GetNetworkAddress(selfIp, subnetMask);

            // 3. Now, create the IPNetwork object correctly
            var network = new IPNetwork(networkAddress, prefixLength);
            _logger.LogInformation($"Scanning {network.BaseAddress}/{network.PrefixLength}...");

            // 4. --- NEW LOOP LOGIC to scan all IPs in the range ---

            // Helper to convert IPAddress to a 32-bit unsigned integer
            uint ipToUint(IPAddress ip)
            {
                byte[] bytes = ip.GetAddressBytes();
                if (BitConverter.IsLittleEndian) Array.Reverse(bytes);
                return BitConverter.ToUInt32(bytes, 0);
            }

            // Helper to convert a 32-bit unsigned integer back to IPAddress
            IPAddress uintToIp(uint val)
            {
                byte[] bytes = BitConverter.GetBytes(val);
                if (BitConverter.IsLittleEndian) Array.Reverse(bytes);
                return new IPAddress(bytes);
            }

            uint firstIpUint = ipToUint(network.BaseAddress);
            // Calculate the number of addresses in the subnet: 2^(32 - prefixLength)
            uint addressCount = (uint)Math.Pow(2, 32 - prefixLength);
            // Calculate the last address (broadcast address)
            uint lastIpUint = firstIpUint + addressCount - 1;


            for (uint i = firstIpUint + 1; i < lastIpUint; i++)
            {
                if (cancellationToken.IsCancellationRequested) break;

                IPAddress targetIp = uintToIp(i);

                // Don't ARP scan ourselves
                if (targetIp.Equals(selfIp)) continue;

                // Build the ARP packet
                var arpPacket = new ArpPacket(ArpOperation.Request,
                    PhysicalAddress.Parse("00-00-00-00-00-00"), // Target MAC (unknown)
                    targetIp,                                 // Target IP
                    macAddress,                                  // Sender MAC
                    selfIp);                                  // Sender IP

                // Build the Ethernet packet
                var ethernetPacket = new EthernetPacket(
                    macAddress,                                  // Sender MAC
                    PhysicalAddress.Parse("FF-FF-FF-FF-FF-FF"), // Broadcast MAC
                    EthernetType.Arp);                        // Type is ARP

                ethernetPacket.PayloadPacket = arpPacket;

                // Send the packet
                try
                {
                    device.SendPacket(ethernetPacket);
                }
                catch (Exception ex)
                {
                    _logger.LogWarning($"Error sending packet to {targetIp}: {ex.Message}");
                }
            }

            _logger.LogInformation("ARP scan finished.");
            // --- END: CORRECTED LOGIC ---

        }



        /// <summary>
        /// Calculates the base network address (e.g., 192.168.0.0)
        /// by performing a bitwise AND on the IP and its subnet mask.
        /// </summary>
        private IPAddress GetNetworkAddress(IPAddress ipAddress, IPAddress subnetMask)
        {
            byte[] ipBytes = ipAddress.GetAddressBytes();
            byte[] maskBytes = subnetMask.GetAddressBytes();
            byte[] networkBytes = new byte[ipBytes.Length];

            for (int i = 0; i < ipBytes.Length; i++)
            {
                networkBytes[i] = (byte)(ipBytes[i] & maskBytes[i]);
            }
            return new IPAddress(networkBytes);
        }

        /// <summary>
        /// Converts a subnet mask IPAddress (e.g., 255.255.255.0)
        /// into a prefix length (e.g., 24) by counting the set '1' bits.
        /// </summary>
        private int SubnetMaskToPrefixLength(IPAddress subnetMask)
        {
            byte[] maskBytes = subnetMask.GetAddressBytes();
            int prefixLength = 0;
            foreach (byte b in maskBytes)
            {
                // Count the '1' bits in each byte
                // (Brian Kernighan's bit-counting algorithm)
                int temp = b;
                while (temp != 0)
                {
                    temp = temp & (temp - 1);
                    prefixLength++;
                }
            }
            return prefixLength;
        }

    }

}
