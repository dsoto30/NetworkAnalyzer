using System.Threading.Tasks;
using Microsoft.EntityFrameworkCore;
using NetworkAnalyzer.CaptureService.Services;
using NetworkAnalyzer.Data;

namespace NetworkAnalyzer.CaptureService
{
    public class Program
    {
        public static async Task Main(string[] args)
        {
            IHost host = Host.CreateDefaultBuilder(args).ConfigureServices(services =>
            {
                string commonDataPath = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);

                string appDataPath = Path.Combine(commonDataPath, "NetworkAnalyzer");

                Directory.CreateDirectory(appDataPath);
                string dbPath = Path.Combine(appDataPath, "network_data.db");

                services.AddDbContext<AppDbContext>(options =>
                    options.UseSqlite($"Data Source={dbPath}"));

                // Register both services as Singletons
                services.AddSingleton<NetTrafficAnalyzer>();
                services.AddSingleton<DeviceDiscoveryService>();

                services.AddSingleton<DeviceRepository>();
                services.AddSingleton<TrafficAggregatorService>();

                // Tell the Host to run the Singleton instances as services
                services.AddHostedService(provider => provider.GetRequiredService<NetTrafficAnalyzer>());
                services.AddHostedService(provider => provider.GetRequiredService<DeviceDiscoveryService>());
                services.AddHostedService(provider => provider.GetRequiredService<TrafficAggregatorService>());


            }).Build();


            using (var scope = host.Services.CreateScope())
            {
                var dbContext = scope.ServiceProvider.GetRequiredService<AppDbContext>();
                await dbContext.Database.MigrateAsync();
            }

            await host.RunAsync();
        }
    }
}