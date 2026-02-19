using System.ComponentModel.DataAnnotations;
using AS_project.Data;
using AS_project.Models;
using AS_project.Security;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using System.Text.Encodings.Web;
using Microsoft.Extensions.Options;

namespace AS_project.Pages.Account;

public class RegisterModel : PageModel
{
    private readonly AppDbContext _dbContext;
    private readonly IDataProtector _protector;
    private readonly IWebHostEnvironment _environment;
    private readonly IPasswordHasher<Member> _passwordHasher;
    private readonly RecaptchaService _recaptchaService;
    private readonly RecaptchaOptions _recaptchaOptions;

    public RegisterModel(
        AppDbContext dbContext,
        IDataProtectionProvider dataProtectionProvider,
        IWebHostEnvironment environment,
        IPasswordHasher<Member> passwordHasher,
        RecaptchaService recaptchaService,
        IOptions<RecaptchaOptions> recaptchaOptions)
    {
        _dbContext = dbContext;
        _protector = dataProtectionProvider.CreateProtector("AS_project.Member.CreditCard");
        _environment = environment;
        _passwordHasher = passwordHasher;
        _recaptchaService = recaptchaService;
        _recaptchaOptions = recaptchaOptions.Value;
    }

    [BindProperty]
    public InputModel Input { get; set; } = new();

    [TempData]
    public string? SuccessMessage { get; set; }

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

        if (!PasswordPolicy.IsStrongPassword(Input.Password, out var strengthMessage))
        {
            ModelState.AddModelError("Input.Password", strengthMessage);
            return Page();
        }

        var email = Input.Email.Trim().ToLowerInvariant();
        if (await _dbContext.Members.AnyAsync(m => m.Email == email))
        {
            ModelState.AddModelError("Input.Email", "Email address is already registered.");
            return Page();
        }

        if (Input.Photo is null || Input.Photo.Length == 0)
        {
            ModelState.AddModelError("Input.Photo", "A .JPG photo is required.");
            return Page();
        }

        var extension = Path.GetExtension(Input.Photo.FileName);
        if (!string.Equals(extension, ".jpg", StringComparison.OrdinalIgnoreCase))
        {
            ModelState.AddModelError("Input.Photo", "Only .JPG files are allowed.");
            return Page();
        }

        var uploadsRoot = Path.Combine(_environment.WebRootPath, "uploads");
        Directory.CreateDirectory(uploadsRoot);

        var fileName = $"{Guid.NewGuid():N}.jpg";
        var filePath = Path.Combine(uploadsRoot, fileName);

        await using (var stream = System.IO.File.Create(filePath))
        {
            await Input.Photo.CopyToAsync(stream);
        }

        var member = new Member
        {
            FirstName = Sanitize(Input.FirstName),
            LastName = Sanitize(Input.LastName),
            CreditCardEncrypted = _protector.Protect(Input.CreditCardNo.Trim()),
            MobileNo = Sanitize(Input.MobileNo),
            BillingAddress = Sanitize(Input.BillingAddress),
            ShippingAddress = Sanitize(Input.ShippingAddress),
            Email = email,
            PhotoPath = $"/uploads/{fileName}"
        };

        member.PasswordHash = _passwordHasher.HashPassword(member, Input.Password);
        member.PasswordChangedAt = DateTimeOffset.UtcNow;
        member.TwoFactorEnabled = true;

        _dbContext.Members.Add(member);
        _dbContext.PasswordHistories.Add(new PasswordHistory
        {
            Member = member,
            PasswordHash = member.PasswordHash
        });
        await _dbContext.SaveChangesAsync();

        SuccessMessage = "Registration successful.";
        return RedirectToPage("/Index");
    }

    private static string Sanitize(string value)
    {
        return HtmlEncoder.Default.Encode(value.Trim());
    }

    public class InputModel
    {
        [Required]
        [StringLength(100)]
        [RegularExpression(@"^[A-Za-z\s'\-]+$", ErrorMessage = "First name can contain letters, spaces, apostrophes, and hyphens only.")]
        public string FirstName { get; set; } = string.Empty;

        [Required]
        [StringLength(100)]
        [RegularExpression(@"^[A-Za-z\s'\-]+$", ErrorMessage = "Last name can contain letters, spaces, apostrophes, and hyphens only.")]
        public string LastName { get; set; } = string.Empty;

        [Required]
        [Display(Name = "Credit Card No")]
        [StringLength(19, MinimumLength = 12)]
        [RegularExpression(@"^[0-9 ]+$", ErrorMessage = "Credit card number must contain digits and spaces only.")]
        public string CreditCardNo { get; set; } = string.Empty;

        [Required]
        [Display(Name = "Mobile No")]
        [StringLength(30)]
        [RegularExpression(@"^[0-9\s+\-]{8,20}$", ErrorMessage = "Mobile number must contain digits, spaces, +, or - only.")]
        public string MobileNo { get; set; } = string.Empty;

        [Required]
        [Display(Name = "Billing Address")]
        [StringLength(250)]
        public string BillingAddress { get; set; } = string.Empty;

        [Required]
        [Display(Name = "Shipping Address")]
        [StringLength(250)]
        public string ShippingAddress { get; set; } = string.Empty;

        [Required]
        [EmailAddress]
        [StringLength(200)]
        public string Email { get; set; } = string.Empty;

        [Required]
        [DataType(DataType.Password)]
        [StringLength(128, MinimumLength = 12)]
        [RegularExpression(@"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{12,}$", ErrorMessage = "Password must be at least 12 characters and include uppercase, lowercase, number, and special character.")]
        public string Password { get; set; } = string.Empty;

        [Required]
        [DataType(DataType.Password)]
        [Display(Name = "Confirm Password")]
        [Compare(nameof(Password), ErrorMessage = "Passwords do not match.")]
        public string ConfirmPassword { get; set; } = string.Empty;

        [Display(Name = "Photo (.JPG only)")]
        public IFormFile? Photo { get; set; }

        [Required]
        public string RecaptchaToken { get; set; } = string.Empty;
    }
}
