using AS_project.Models;
using Microsoft.EntityFrameworkCore;

namespace AS_project.Data;

public class AppDbContext : DbContext
{
    public AppDbContext(DbContextOptions<AppDbContext> options) : base(options)
    {
    }

    public DbSet<Member> Members => Set<Member>();
    public DbSet<AuditLog> AuditLogs => Set<AuditLog>();
    public DbSet<PasswordHistory> PasswordHistories => Set<PasswordHistory>();
    public DbSet<PasswordResetToken> PasswordResetTokens => Set<PasswordResetToken>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        modelBuilder.Entity<Member>()
            .HasIndex(m => m.Email)
            .IsUnique();

        modelBuilder.Entity<AuditLog>()
            .HasIndex(a => a.MemberId);

        modelBuilder.Entity<PasswordHistory>()
            .HasIndex(h => h.MemberId);

        modelBuilder.Entity<PasswordResetToken>()
            .HasIndex(t => t.MemberId);
    }
}
