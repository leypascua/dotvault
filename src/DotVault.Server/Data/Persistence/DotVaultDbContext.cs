using DotVault.Server.Data.Persistence.Entities;
using Microsoft.EntityFrameworkCore;

namespace DotVault.Server.Data.Persistence;

public class DotVaultDbContext : DbContext
{
    public DotVaultDbContext(DbContextOptions<DotVaultDbContext> options) : base(options) { }

    protected DotVaultDbContext(DbContextOptions options) : base(options) { }

    public DbSet<VaultContext> Contexts => Set<VaultContext>();
    public DbSet<ContextClient> ContextClients => Set<ContextClient>();
    public DbSet<AdminClient> AdminClients => Set<AdminClient>();
    public DbSet<Secret> Secrets => Set<Secret>();
    public DbSet<SecretVersion> SecretVersions => Set<SecretVersion>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        ConfigureContext(modelBuilder);
        ConfigureContextClient(modelBuilder);
        ConfigureAdminClient(modelBuilder);
        ConfigureSecret(modelBuilder);
        ConfigureSecretVersion(modelBuilder);
    }

    private static void ConfigureContext(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<VaultContext>(entity =>
        {
            entity.ToTable("Contexts");
            entity.HasKey(x => x.Id);
            entity.Property(x => x.Name).HasMaxLength(128).IsRequired();
            entity.Property(x => x.NormalizedName).HasMaxLength(128).IsRequired();
            entity.Property(x => x.Description).HasMaxLength(512);
            entity.HasIndex(x => x.NormalizedName).IsUnique();
        });
    }

    private static void ConfigureContextClient(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<ContextClient>(entity =>
        {
            entity.ToTable("ContextClients");
            entity.HasKey(x => x.Id);
            entity.Property(x => x.OAuthClientId).HasMaxLength(256).IsRequired();
            entity.Property(x => x.AllowedIpRanges).HasMaxLength(2000).IsRequired();
            entity.Property(x => x.TokenId).HasMaxLength(32);
            entity.Property(x => x.TokenHash).HasMaxLength(64);
            entity.Property(x => x.PreviousTokenId).HasMaxLength(32);
            entity.Property(x => x.PreviousTokenHash).HasMaxLength(64);
            entity.HasIndex(x => new { x.ContextId, x.OAuthClientId }).IsUnique();
            entity.HasIndex(x => x.TokenId).IsUnique();
            entity.HasIndex(x => x.PreviousTokenId).IsUnique();
            entity.HasOne(x => x.Context)
                .WithMany(x => x.Clients)
                .HasForeignKey(x => x.ContextId)
                .OnDelete(DeleteBehavior.Cascade);
        });
    }

    private static void ConfigureAdminClient(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<AdminClient>(entity =>
        {
            entity.ToTable("AdminClients");
            entity.HasKey(x => x.Id);
            entity.Property(x => x.OAuthClientId).HasMaxLength(256).IsRequired();
            entity.Property(x => x.AllowedIpRanges).HasMaxLength(2000).IsRequired();
            entity.Property(x => x.Description).HasMaxLength(512);
            entity.Property(x => x.TokenId).HasMaxLength(32);
            entity.Property(x => x.TokenHash).HasMaxLength(64);
            entity.Property(x => x.PreviousTokenId).HasMaxLength(32);
            entity.Property(x => x.PreviousTokenHash).HasMaxLength(64);
            entity.HasIndex(x => x.OAuthClientId).IsUnique();
            entity.HasIndex(x => x.TokenId).IsUnique();
            entity.HasIndex(x => x.PreviousTokenId).IsUnique();
        });
    }

    private static void ConfigureSecret(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<Secret>(entity =>
        {
            entity.ToTable("Secrets");
            entity.HasKey(x => x.Id);
            entity.Property(x => x.Environment).HasMaxLength(64).IsRequired();
            entity.Property(x => x.NormalizedEnvironment).HasMaxLength(64).IsRequired();
            entity.Property(x => x.Path).HasMaxLength(512).IsRequired();
            entity.Property(x => x.Key).HasMaxLength(256).IsRequired();
            entity.HasIndex(x => new { x.ContextId, x.NormalizedEnvironment, x.Path, x.Key }).IsUnique();
            entity.HasIndex(x => new { x.ContextId, x.NormalizedEnvironment, x.Path, x.DeletedAtUtc });
            entity.HasOne(x => x.Context)
                .WithMany(x => x.Secrets)
                .HasForeignKey(x => x.ContextId)
                .OnDelete(DeleteBehavior.Cascade);
        });
    }

    private static void ConfigureSecretVersion(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<SecretVersion>(entity =>
        {
            entity.ToTable("SecretVersions");
            entity.HasKey(x => x.Id);
            entity.Property(x => x.KekId).HasMaxLength(64).IsRequired();
            entity.Property(x => x.WrappedDek).IsRequired();
            entity.Property(x => x.Ciphertext).IsRequired();
            entity.HasIndex(x => new { x.SecretId, x.Version }).IsUnique();
            entity.HasOne(x => x.Secret)
                .WithMany(x => x.Versions)
                .HasForeignKey(x => x.SecretId)
                .OnDelete(DeleteBehavior.Cascade);
        });
    }
}
