using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;


namespace NetworkAnalyzer.Data
{
    public class AppDbContext : DbContext
    {
        public DbSet<NetworkDevice> Devices { get; set; }

        public DbSet<TrafficSummary> TrafficSummaries { get; set; }


        public AppDbContext(DbContextOptions<AppDbContext> options) : base(options)
        {
        }
    }




    public class NetworkDevice
    {
        public int Id { get; set; }

        public required string IpAddress { get; set; }
        public string? MacAddress { get; set; }

        public string? Hostname { get; set; }

        public bool IsLocal { get; set; }

        public DateTime FirstSeen { get; set; }

        public DateTime LastSeen { get; set; }

    }



    public class TrafficSummary
    { 
        public int Id { get; set; }

        public DateTime WindowStart { get; set; }

        public int SourceDeviceId { get; set; }

        public int DestinationDeviceId { get; set; }

        public int DestinationPort { get; set; }

        public int ProtocolType { get; set; }

        public long PacketCount { get; set; }

        public long TotalBytes { get; set; }




    }


}
