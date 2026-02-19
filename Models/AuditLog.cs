using System;
using System.ComponentModel.DataAnnotations;

namespace AS_project.Models;

public class AuditLog
{
    public int Id { get; set; }

    public int MemberId { get; set; }

    [Required]
    [StringLength(200)]
    public string Action { get; set; } = string.Empty;

    [StringLength(45)]
    public string? IpAddress { get; set; }

    [StringLength(300)]
    public string? UserAgent { get; set; }

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;

    public Member? Member { get; set; }
}
