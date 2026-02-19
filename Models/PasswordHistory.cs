using System;
using System.ComponentModel.DataAnnotations;

namespace AS_project.Models;

public class PasswordHistory
{
    public int Id { get; set; }

    public int MemberId { get; set; }

    [Required]
    public string PasswordHash { get; set; } = string.Empty;

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;

    public Member? Member { get; set; }
}
