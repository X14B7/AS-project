using System;
using System.ComponentModel.DataAnnotations;

namespace AS_project.Models;

public class Member
{
    public int Id { get; set; }

    [Required]
    [StringLength(100)]
    public string FirstName { get; set; } = string.Empty;

    [Required]
    [StringLength(100)]
    public string LastName { get; set; } = string.Empty;

    [Required]
    public string CreditCardEncrypted { get; set; } = string.Empty;

    [Required]
    [StringLength(30)]
    public string MobileNo { get; set; } = string.Empty;

    [Required]
    [StringLength(250)]
    public string BillingAddress { get; set; } = string.Empty;

    [Required]
    [StringLength(250)]
    public string ShippingAddress { get; set; } = string.Empty;

    [Required]
    [EmailAddress]
    [StringLength(200)]
    public string Email { get; set; } = string.Empty;

    [Required]
    public string PasswordHash { get; set; } = string.Empty;

    [StringLength(260)]
    public string? PhotoPath { get; set; }

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;

    public int FailedLoginCount { get; set; }

    public DateTimeOffset? LockedUntil { get; set; }

    [StringLength(100)]
    public string? CurrentSessionId { get; set; }

    public DateTimeOffset? LastLoginAt { get; set; }

    public DateTimeOffset PasswordChangedAt { get; set; } = DateTimeOffset.UtcNow;

    public bool TwoFactorEnabled { get; set; } = true;

    [StringLength(200)]
    public string? TwoFactorCodeHash { get; set; }

    public DateTimeOffset? TwoFactorExpiresAt { get; set; }
}
