using Microsoft.EntityFrameworkCore;
using NetworkAnalyzer.Data;

namespace NetworkAnalyzer.CaptureService.Services
{
    public class DeviceRepository
    {

        private readonly IServiceProvider _serviceProvider;
        private readonly ILogger<DeviceRepository> _logger;


        private static readonly SemaphoreSlim _dbLock = new (1, 1);



        public DeviceRepository(IServiceProvider serviceProvider, ILogger<DeviceRepository> logger)
        {
            _serviceProvider = serviceProvider;
            _logger = logger;
        }



        /// <summary>
        /// The main method for finding or creating a device.
        /// It's thread-safe and can be called from any service.
        /// </summary>
        public async Task<NetworkDevice> GetOrCreateDeviceAsync(
            string ipAddress,
            string? macAddress = null,
            string? hostname = null,
            bool isLocal = false)
        {
            // We use a DbContext per-operation because this repository
            // is a Singleton, but the DbContext should be short-lived.
            using var scope = _serviceProvider.CreateScope();
            var dbContext = scope.ServiceProvider.GetRequiredService<AppDbContext>();

            // Wait to acquire the lock. This ensures only one thread
            // can be checking-and-creating a device at a time.
            await _dbLock.WaitAsync();

            try
            {
                var now = DateTime.UtcNow;

                // 1. Try to find the device by IP
                var device = await dbContext.Devices
                    .FirstOrDefaultAsync(d => d.IpAddress == ipAddress);

                if (device != null)
                {
                    // 2. DEVICE EXISTS: Update it
                    bool needsUpdate = false;

                    if (macAddress != null && device.MacAddress == null)
                    {
                        device.MacAddress = macAddress;
                        needsUpdate = true;
                    }

                    if (hostname != null && device.Hostname == null)
                    {
                        device.Hostname = hostname;
                        needsUpdate = true;
                    }

                    if (device.IsLocal == false && isLocal == true)
                    {
                        device.IsLocal = true;
                        needsUpdate = true;
                    }

                    device.LastSeen = now;

                    if (needsUpdate)
                    {
                        await dbContext.SaveChangesAsync();
                    }
                }
                else
                {
                    // 3. DEVICE DOES NOT EXIST: Create it
                    _logger.LogInformation($"New device found: {ipAddress} (Local: {isLocal})");
                    device = new NetworkDevice
                    {
                        IpAddress = ipAddress,
                        MacAddress = macAddress,
                        Hostname = hostname,
                        IsLocal = isLocal,
                        FirstSeen = now,
                        LastSeen = now
                    };

                    await dbContext.Devices.AddAsync(device);
                    await dbContext.SaveChangesAsync();
                }

                return device;
            }
            finally
            {
                // ALWAYS release the lock
                _dbLock.Release();
            }
        }


    }
}
