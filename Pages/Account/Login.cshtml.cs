using System.ComponentModel.DataAnnotations;
using System.Security.Claims;
using AS_project.Data;
using AS_project.Models;
using AS_project.Security;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace AS_project.Pages.Account;

public class LoginModel : PageModel
{
    private readonly AppDbContext _dbContext;
    private readonly IPasswordHasher<Member> _passwordHasher;
    private readonly RecaptchaService _recaptchaService;
    private readonly RecaptchaOptions _recaptchaOptions;

    public LoginModel(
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

        var email = Input.Email.Trim().ToLowerInvariant();
        var member = await _dbContext.Members.FirstOrDefaultAsync(m => m.Email == email);

        if (member == null)
        {
            await AddAuditLogAsync(0, "Login failed - unknown email");
            ModelState.AddModelError(string.Empty, "Invalid email or password.");
            return Page();
        }

        if (member.LockedUntil.HasValue && member.LockedUntil > DateTimeOffset.UtcNow)
        {
            ModelState.AddModelError(string.Empty, "Account is locked. Please try again later.");
            return Page();
        }

        var lockoutWindow = TimeSpan.FromMinutes(20);
        if (!string.IsNullOrWhiteSpace(member.CurrentSessionId)
            && member.LastLoginAt.HasValue
            && DateTimeOffset.UtcNow - member.LastLoginAt.Value < lockoutWindow)
        {
            ModelState.AddModelError(string.Empty, "This account is already signed in on another device.");
            await AddAuditLogAsync(member.Id, "Login blocked - active session");
            return Page();
        }

        var result = _passwordHasher.VerifyHashedPassword(member, member.PasswordHash, Input.Password);
        if (result == PasswordVerificationResult.Failed)
        {
            member.FailedLoginCount++;
            if (member.FailedLoginCount >= 3)
            {
                member.LockedUntil = DateTimeOffset.UtcNow.AddMinutes(5);
                member.FailedLoginCount = 0;
            }

            await _dbContext.SaveChangesAsync();
            await AddAuditLogAsync(member.Id, "Login failed - invalid password");
            ModelState.AddModelError(string.Empty, "Invalid email or password.");
            return Page();
        }

        member.FailedLoginCount = 0;
        member.LockedUntil = null;

        if (member.TwoFactorEnabled)
        {
            var code = Random.Shared.Next(100000, 999999).ToString();
            member.TwoFactorCodeHash = PasswordPolicy.HashToken(code);
            member.TwoFactorExpiresAt = DateTimeOffset.UtcNow.AddMinutes(10);
            await _dbContext.SaveChangesAsync();

            HttpContext.Session.SetInt32("TwoFactorMemberId", member.Id);
            TempData["TwoFactorCode"] = code;
            await AddAuditLogAsync(member.Id, "Login pending 2FA");
            return RedirectToPage("/Account/TwoFactor");
        }

        await SignInMemberAsync(member);
        await AddAuditLogAsync(member.Id, "Login success");
        return RedirectToPage("/Index");
    }

    private async Task AddAuditLogAsync(int memberId, string action)
    {
        var audit = new AuditLog
        {
            MemberId = memberId,
            Action = action,
            IpAddress = HttpContext.Connection.RemoteIpAddress?.ToString(),
            UserAgent = HttpContext.Request.Headers.UserAgent.ToString()
        };

        _dbContext.AuditLogs.Add(audit);
        await _dbContext.SaveChangesAsync();
    }

    private async Task SignInMemberAsync(Member member)
    {
        member.LastLoginAt = DateTimeOffset.UtcNow;
        var sessionId = Guid.NewGuid().ToString("N");
        member.CurrentSessionId = sessionId;
        await _dbContext.SaveChangesAsync();

        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, member.Id.ToString()),
            new(ClaimTypes.Email, member.Email),
            new(ClaimTypes.GivenName, member.FirstName),
            new(ClaimTypes.Surname, member.LastName),
            new("SessionId", sessionId)
        };

        var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
        var principal = new ClaimsPrincipal(identity);

        await HttpContext.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, principal);
        HttpContext.Session.SetString("SessionId", sessionId);
    }

    public class InputModel
    {
        [Required]
        [EmailAddress]
        public string Email { get; set; } = string.Empty;

        [Required]
        [DataType(DataType.Password)]
        public string Password { get; set; } = string.Empty;

        [Required]
        public string RecaptchaToken { get; set; } = string.Empty;
    }
}
