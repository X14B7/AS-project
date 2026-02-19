using System.ComponentModel.DataAnnotations;
using AS_project.Data;
using AS_project.Models;
using AS_project.Security;
using AS_project.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace AS_project.Pages.Account;

[Authorize]
public class ResetPasswordRequestModel : PageModel
{
    private readonly AppDbContext _dbContext;
    private readonly RecaptchaService _recaptchaService;
    private readonly RecaptchaOptions _recaptchaOptions;
    private readonly EmailService _emailService;

    public ResetPasswordRequestModel(
        AppDbContext dbContext,
        RecaptchaService recaptchaService,
        IOptions<RecaptchaOptions> recaptchaOptions,
        EmailService emailService)
    {
        _dbContext = dbContext;
        _recaptchaService = recaptchaService;
        _recaptchaOptions = recaptchaOptions.Value;
        _emailService = emailService;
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

        var email = Input.Email.Trim().ToLowerInvariant();
        var member = await _dbContext.Members.FirstOrDefaultAsync(m => m.Email == email);
        if (member != null)
        {
            var token = Guid.NewGuid().ToString("N");
            var tokenHash = PasswordPolicy.HashToken(token);

            _dbContext.PasswordResetTokens.Add(new PasswordResetToken
            {
                MemberId = member.Id,
                TokenHash = tokenHash,
                ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(15)
            });

            _dbContext.AuditLogs.Add(new AuditLog
            {
                MemberId = member.Id,
                Action = "Password reset requested",
                IpAddress = HttpContext.Connection.RemoteIpAddress?.ToString(),
                UserAgent = HttpContext.Request.Headers.UserAgent.ToString()
            });

            await _dbContext.SaveChangesAsync();
            var resetLink = Url.Page("/Account/ResetPassword", null, new { token }, Request.Scheme) ?? string.Empty;
            var body = $"<p>We received a request to reset your password.</p><p><a href=\"{resetLink}\">Reset your password</a></p><p>If you did not request this, you can ignore this email.</p>";
            await _emailService.SendAsync(member.Email, "Reset your Bookworms Online password", body);
        }

        return RedirectToPage();
    }

    public class InputModel
    {
        [Required]
        [EmailAddress]
        public string Email { get; set; } = string.Empty;

        [Required]
        public string RecaptchaToken { get; set; } = string.Empty;
    }
}
