using System.Security.Claims;
using AS_project.Data;
using AS_project.Models;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AS_project.Pages.Account;

[Authorize]
public class LogoutModel : PageModel
{
    private readonly AppDbContext _dbContext;

    public LogoutModel(AppDbContext dbContext)
    {
        _dbContext = dbContext;
    }

    public async Task<IActionResult> OnPostAsync()
    {
        var memberIdValue = User.FindFirstValue(ClaimTypes.NameIdentifier);
        if (int.TryParse(memberIdValue, out var memberId))
        {
            var member = await _dbContext.Members.FindAsync(memberId);
            if (member != null)
            {
                member.CurrentSessionId = null;
            }

            var audit = new AuditLog
            {
                MemberId = memberId,
                Action = "Logout",
                IpAddress = HttpContext.Connection.RemoteIpAddress?.ToString(),
                UserAgent = HttpContext.Request.Headers.UserAgent.ToString()
            };
            _dbContext.AuditLogs.Add(audit);
            await _dbContext.SaveChangesAsync();
        }

        await HttpContext.SignOutAsync();
        HttpContext.Session.Clear();
        return RedirectToPage("/Account/Login");
    }
}
