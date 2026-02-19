using System;
using System.ComponentModel.DataAnnotations;

namespace AS_project.Models;

public class PasswordResetToken
{
    public int Id { get; set; }

    public int MemberId { get; set; }

    [Required]
    [StringLength(200)]
    public string TokenHash { get; set; } = string.Empty;

    public DateTimeOffset ExpiresAt { get; set; }

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;

    public Member? Member { get; set; }
}
