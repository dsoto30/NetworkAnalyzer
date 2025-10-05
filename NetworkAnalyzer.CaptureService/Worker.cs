using NetworkAnalyzer.Services;

namespace NetworkAnalyzer.CaptureService
{
    public class Worker : BackgroundService
    {
        private readonly ILogger<Worker> _logger;
        private readonly NetTrafficAnalyzer _analyzer;

        public Worker(ILogger<Worker> logger, NetTrafficAnalyzer analyzer)
        {
            _logger = logger;
            _analyzer = analyzer;
        }

        protected override async Task ExecuteAsync(CancellationToken stoppingToken)
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                if (_logger.IsEnabled(LogLevel.Information))
                {
                    _logger.LogInformation("Network Analyzer Service Starting...");
                }
                await _analyzer.StartAsync(stoppingToken);
            }
        }
    }
}
