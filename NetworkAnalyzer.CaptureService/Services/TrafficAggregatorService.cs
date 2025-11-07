using NetworkAnalyzer.Data;
using PacketDotNet;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace NetworkAnalyzer.CaptureService.Services
{
    // A thread-safe, in-memory counter for traffic
    class TrafficCounter
    {
        public long PacketCount;
        public long TotalBytes;
    }

    // The key for our dictionary. Represents a unique "flow"
    readonly record struct TrafficKey(string SourceIp, string DestIp, int DestPort, int Protocol);

    public class TrafficAggregatorService : BackgroundService
    {
        private readonly ILogger<TrafficAggregatorService> _logger;
        private readonly IServiceProvider _serviceProvider;
        private readonly DeviceRepository _deviceRepository;

        // This is our active, in-memory store. It's thread-safe.
        private ConcurrentDictionary<TrafficKey, TrafficCounter> _activeData;

        // Timer for flushing data to the DB
        private readonly Timer _flushTimer;
        private const int FLUSH_INTERVAL_SECONDS = 60;

        public TrafficAggregatorService(ILogger<TrafficAggregatorService> logger, IServiceProvider serviceProvider, DeviceRepository deviceRepository)
        {
            _logger = logger;
            _serviceProvider = serviceProvider;
            _deviceRepository = deviceRepository;
            _activeData = new ConcurrentDictionary<TrafficKey, TrafficCounter>();

            // Set up the timer but don't start it yet
            _flushTimer = new Timer(
                callback: FlushDataToDatabase,
                state: null,
                dueTime: Timeout.Infinite,
                period: Timeout.Infinite);
        }

        /// <summary>
        /// This is the fast, public method called by NetTrafficAnalyzer
        /// for EVERY IP packet. It must be extremely quick.
        /// </summary>
        public void AddPacket(IPPacket ipPacket)
        {
            if (ipPacket.SourceAddress == null || ipPacket.DestinationAddress == null)
                return;

            string sourceIp = ipPacket.SourceAddress.ToString();
            string destIp = ipPacket.DestinationAddress.ToString();
            int destPort = 0;
            int protocol = (int)ipPacket.Protocol;

            if (ipPacket.PayloadPacket is UdpPacket udp)
            {
                destPort = udp.DestinationPort;


                if (destPort == 137 || destPort == 5353)
                {
                    return;
                }

            }
            else if (ipPacket.PayloadPacket is TcpPacket tcp)
            {
                destPort = tcp.DestinationPort;

                if (destPort == 7680)
                {
                    return;
                }
            }

            var key = new TrafficKey(sourceIp, destIp, destPort, protocol);
            long packetLength = ipPacket.TotalLength;

            _activeData.AddOrUpdate(
                key,
                // Add new
                (k) => new TrafficCounter { PacketCount = 1, TotalBytes = packetLength },
                // Update existing
                (k, counter) =>
                {
                    Interlocked.Increment(ref counter.PacketCount);
                    Interlocked.Add(ref counter.TotalBytes, packetLength);
                    return counter;
                });
        }

        protected override Task ExecuteAsync(CancellationToken stoppingToken)
        {
            _logger.LogInformation("Traffic Aggregator started. Flushing data every {seconds}s", FLUSH_INTERVAL_SECONDS);
            // Start the timer
            _flushTimer.Change(TimeSpan.FromSeconds(FLUSH_INTERVAL_SECONDS), TimeSpan.FromSeconds(FLUSH_INTERVAL_SECONDS));

            // Wait for shutdown signal
            return Task.CompletedTask;
        }

        public override Task StopAsync(CancellationToken cancellationToken)
        {
            _logger.LogInformation("Traffic Aggregator stopping. Flushing final data...");
            _flushTimer.Change(Timeout.Infinite, Timeout.Infinite); // Stop the timer
            FlushDataToDatabase(null); // Flush one last time
            return base.StopAsync(cancellationToken);
        }

        /// <summary>
        /// This method is called by the timer. It swaps the active
        /// dictionary and writes the old one to the database.
        /// </summary>
        private async void FlushDataToDatabase(object? state)
        {
            var windowStart = DateTime.UtcNow;

            // 1. Atomically swap the active dictionary with a new empty one
            var dataToFlush = Interlocked.Exchange(ref _activeData, new ConcurrentDictionary<TrafficKey, TrafficCounter>());

            if (dataToFlush.IsEmpty)
            {
                //_logger.LogInformation("No traffic to flush.");
                return;
            }

            _logger.LogInformation("Flushing {count} traffic flows to database...", dataToFlush.Count);

            try
            {
                // 2. Create a new DB context for this batch
                using var scope = _serviceProvider.CreateScope();
                var dbContext = scope.ServiceProvider.GetRequiredService<AppDbContext>();

                var summaries = new List<TrafficSummary>();

                foreach (var item in dataToFlush)
                {
                    // 3. Get or Create the Device IDs
                    // This will create entries for external IPs (IsLocal = false)
                    var sourceDevice = await _deviceRepository.GetOrCreateDeviceAsync(item.Key.SourceIp);
                    var destDevice = await _deviceRepository.GetOrCreateDeviceAsync(item.Key.DestIp);

                    summaries.Add(new TrafficSummary
                    {
                        WindowStart = windowStart,
                        SourceDeviceId = sourceDevice.Id,
                        DestinationDeviceId = destDevice.Id,
                        DestinationPort = item.Key.DestPort,
                        ProtocolType = item.Key.Protocol,
                        PacketCount = item.Value.PacketCount,
                        TotalBytes = item.Value.TotalBytes
                    });
                }

                // 4. Perform a single batch-write
                await dbContext.TrafficSummaries.AddRangeAsync(summaries);
                await dbContext.SaveChangesAsync();

                _logger.LogInformation("Successfully flushed {count} records.", summaries.Count);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to flush traffic data to database.");
                // TODO: Add retry logic or re-queue the data in `dataToFlush`
            }
        }
    }
}
