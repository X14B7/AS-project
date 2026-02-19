using System.ComponentModel.DataAnnotations;
using System.Security.Claims;
using AS_project.Data;
using AS_project.Models;
using AS_project.Security;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace AS_project.Pages.Account;

[Authorize]
public class ChangePasswordModel : PageModel
{
    private static readonly TimeSpan MinPasswordAge = TimeSpan.FromMinutes(1);
    private readonly AppDbContext _dbContext;
    private readonly IPasswordHasher<Member> _passwordHasher;
    private readonly RecaptchaService _recaptchaService;
    private readonly RecaptchaOptions _recaptchaOptions;

    public ChangePasswordModel(
        AppDbContext dbContext,
        IPasswordHasher<Member> passwordHasher,
        RecaptchaService recaptchaService,
        IOptions<RecaptchaOptions> recaptchaOptions)
    {
        _dbContext = dbContext;
        _passwordHasher = passwordHasher;
        _recaptchaService = recaptchaService;
        _recaptchaOptions = recaptchaOptions.Value;
    }

    [BindProperty]
    public InputModel Input { get; set; } = new();

    public string RecaptchaSiteKey => _recaptchaOptions.SiteKey;

    public void OnGet()
    {
    }

    public async Task<IActionResult> OnPostAsync()
    {
        if (!ModelState.IsValid)
        {
            return Page();
        }

        if (!await _recaptchaService.VerifyAsync(Input.RecaptchaToken, HttpContext.Connection.RemoteIpAddress?.ToString()))
        {
            ModelState.AddModelError(string.Empty, "reCAPTCHA verification failed.");
            return Page();
        }

        var memberIdValue = User.FindFirstValue(ClaimTypes.NameIdentifier);
        if (!int.TryParse(memberIdValue, out var memberId))
        {
            return RedirectToPage("/Account/Login");
        }

        var member = await _dbContext.Members.FirstOrDefaultAsync(m => m.Id == memberId);
        if (member == null)
        {
            return RedirectToPage("/Account/Login");
        }

        var age = DateTimeOffset.UtcNow - member.PasswordChangedAt;
        if (age < MinPasswordAge)
        {
            ModelState.AddModelError(string.Empty, "Password was changed recently. Please try again later.");
            return Page();
        }

        var verification = _passwordHasher.VerifyHashedPassword(member, member.PasswordHash, Input.CurrentPassword);
        if (verification == PasswordVerificationResult.Failed)
        {
            ModelState.AddModelError("Input.CurrentPassword", "Current password is invalid.");
            return Page();
        }

        if (!PasswordPolicy.IsStrongPassword(Input.NewPassword, out var strengthMessage))
        {
            ModelState.AddModelError("Input.NewPassword", strengthMessage);
            return Page();
        }

        var historyHashes = (await _dbContext.PasswordHistories
            .Where(h => h.MemberId == member.Id)
            .ToListAsync())
            .OrderByDescending(h => h.CreatedAt)
            .Take(2)
            .ToList();

        foreach (var history in historyHashes)
        {
            if (_passwordHasher.VerifyHashedPassword(member, history.PasswordHash, Input.NewPassword) != PasswordVerificationResult.Failed)
            {
                ModelState.AddModelError("Input.NewPassword", "You cannot reuse your last two passwords.");
                return Page();
            }
        }

        member.PasswordHash = _passwordHasher.HashPassword(member, Input.NewPassword);
        member.PasswordChangedAt = DateTimeOffset.UtcNow;

        _dbContext.PasswordHistories.Add(new PasswordHistory
        {
            MemberId = member.Id,
            PasswordHash = member.PasswordHash
        });

        var extraHistory = (await _dbContext.PasswordHistories
            .Where(h => h.MemberId == member.Id)
            .ToListAsync())
            .OrderByDescending(h => h.CreatedAt)
            .Skip(2)
            .ToList();

        if (extraHistory.Count > 0)
        {
            _dbContext.PasswordHistories.RemoveRange(extraHistory);
        }

        _dbContext.AuditLogs.Add(new AuditLog
        {
            MemberId = member.Id,
            Action = "Password changed",
            IpAddress = HttpContext.Connection.RemoteIpAddress?.ToString(),
            UserAgent = HttpContext.Request.Headers.UserAgent.ToString()
        });

        await _dbContext.SaveChangesAsync();
        return RedirectToPage("/Index");
    }

    public class InputModel
    {
        [Required]
        [DataType(DataType.Password)]
        public string CurrentPassword { get; set; } = string.Empty;

        [Required]
        [DataType(DataType.Password)]
        [StringLength(128, MinimumLength = 12)]
        [RegularExpression(@"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{12,}$", ErrorMessage = "Password must be at least 12 characters and include uppercase, lowercase, number, and special character.")]
        public string NewPassword { get; set; } = string.Empty;

        [Required]
        [DataType(DataType.Password)]
        [Compare(nameof(NewPassword), ErrorMessage = "Passwords do not match.")]
        public string ConfirmPassword { get; set; } = string.Empty;

        [Required]
        public string RecaptchaToken { get; set; } = string.Empty;
    }
}
