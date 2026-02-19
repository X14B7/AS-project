using System.ComponentModel.DataAnnotations;
using System.Security.Claims;
using AS_project.Data;
using AS_project.Models;
using AS_project.Security;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace AS_project.Pages.Account;

public class TwoFactorModel : PageModel
{
    private readonly AppDbContext _dbContext;
    private readonly RecaptchaService _recaptchaService;
    private readonly RecaptchaOptions _recaptchaOptions;

    public TwoFactorModel(
        AppDbContext dbContext,
        RecaptchaService recaptchaService,
        IOptions<RecaptchaOptions> recaptchaOptions)
    {
        _dbContext = dbContext;
        _recaptchaService = recaptchaService;
        _recaptchaOptions = recaptchaOptions.Value;
    }

    [BindProperty]
    public InputModel Input { get; set; } = new();

    public string RecaptchaSiteKey => _recaptchaOptions.SiteKey;

    public string? DemoCode { get; set; }

    public IActionResult OnGet()
    {
        if (!HttpContext.Session.TryGetValue("TwoFactorMemberId", out _))
        {
            return RedirectToPage("/Account/Login");
        }

        DemoCode = TempData["TwoFactorCode"] as string;
        return Page();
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

        var memberId = HttpContext.Session.GetInt32("TwoFactorMemberId");
        if (memberId == null)
        {
            return RedirectToPage("/Account/Login");
        }

        var member = await _dbContext.Members.FirstOrDefaultAsync(m => m.Id == memberId.Value);
        if (member == null || member.TwoFactorExpiresAt < DateTimeOffset.UtcNow || string.IsNullOrWhiteSpace(member.TwoFactorCodeHash))
        {
            ModelState.AddModelError(string.Empty, "Two-factor code is expired. Please sign in again.");
            return Page();
        }

        var hash = PasswordPolicy.HashToken(Input.Code.Trim());
        if (!string.Equals(hash, member.TwoFactorCodeHash, StringComparison.Ordinal))
        {
            ModelState.AddModelError(string.Empty, "Invalid two-factor code.");
            return Page();
        }

        member.TwoFactorCodeHash = null;
        member.TwoFactorExpiresAt = null;
        await _dbContext.SaveChangesAsync();

        await SignInMemberAsync(member);
        await AddAuditLogAsync(member.Id, "Two-factor verified");
        HttpContext.Session.Remove("TwoFactorMemberId");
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
        [StringLength(6, MinimumLength = 6)]
        [RegularExpression(@"^\d{6}$", ErrorMessage = "Enter the 6-digit code.")]
        public string Code { get; set; } = string.Empty;

        [Required]
        public string RecaptchaToken { get; set; } = string.Empty;
    }
}
