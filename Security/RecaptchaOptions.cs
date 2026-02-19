namespace AS_project.Security;

public class RecaptchaOptions
{
    public string SiteKey { get; set; } = string.Empty;
    public string SecretKey { get; set; } = string.Empty;
    public double MinScore { get; set; } = 0.5;
}
