using AS_project.Data;
using AS_project.Models;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using System.Security.Claims;
using Microsoft.EntityFrameworkCore;

namespace AS_project.Pages
{
    public class IndexModel : PageModel
    {
        private readonly ILogger<IndexModel> _logger;
        private readonly AppDbContext _dbContext;

        public IndexModel(ILogger<IndexModel> logger, AppDbContext dbContext)
        {
            _logger = logger;
            _dbContext = dbContext;
        }

        public Member? Member { get; private set; }

        public async Task OnGetAsync()
        {
            if (User.Identity?.IsAuthenticated == true)
            {
                var memberIdValue = User.FindFirstValue(ClaimTypes.NameIdentifier);
                if (int.TryParse(memberIdValue, out var memberId))
                {
                    Member = await _dbContext.Members.FirstOrDefaultAsync(m => m.Id == memberId);
                }
            }
        }
    }
}
