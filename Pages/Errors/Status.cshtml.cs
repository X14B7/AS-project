using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AS_project.Pages.Errors;

public class StatusModel : PageModel
{
    public int StatusCode { get; private set; }

    public string Message { get; private set; } = "An unexpected error occurred.";

    public void OnGet(int statusCode)
    {
        StatusCode = statusCode;
        Message = statusCode switch
        {
            404 => "The page you requested could not be found.",
            403 => "You do not have permission to access this resource.",
            401 => "You must be signed in to access this resource.",
            409 => "Your account is already active in another browser tab. Please close the other tab to continue.",
            _ => "An unexpected error occurred."
        };
    }
}
