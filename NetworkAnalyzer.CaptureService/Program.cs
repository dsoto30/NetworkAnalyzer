using System.Threading.Tasks;
using NetworkAnalyzer.CaptureService.Services;

namespace NetworkAnalyzer.CaptureService
{
    public class Program
    {
        public static async Task Main(string[] args)
        {
            IHost host = Host.CreateDefaultBuilder(args).ConfigureServices(services =>
            {


                // Register both services as Singletons
                services.AddSingleton<NetTrafficAnalyzer>();
                services.AddSingleton<DeviceDiscoveryService>();

                // Tell the Host to run the Singleton instances as services
                services.AddHostedService(provider => provider.GetRequiredService<NetTrafficAnalyzer>());
                services.AddHostedService(provider => provider.GetRequiredService<DeviceDiscoveryService>());

            }).Build();

            await host.RunAsync();
        }
    }
}