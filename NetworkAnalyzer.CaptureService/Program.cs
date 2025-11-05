using System.Threading.Tasks;
using NetworkAnalyzer.Services;

namespace NetworkAnalyzer.CaptureService
{
    public class Program
    {
        public static async Task Main(string[] args)
        {
            IHost host = Host.CreateDefaultBuilder(args).ConfigureServices(services =>
            {

                services.AddHostedService<Worker>();
                services.AddSingleton<NetTrafficAnalyzer>();
                // add database service here later

            }).Build();

            await host.RunAsync();
        }
    }
}