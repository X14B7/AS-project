using System.Text.Json;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Logging;

namespace AS_project.Security;

public class RecaptchaService
{
    private readonly HttpClient _httpClient;
    private readonly RecaptchaOptions _options;
    private readonly ILogger<RecaptchaService> _logger;

    public RecaptchaService(HttpClient httpClient, IOptions<RecaptchaOptions> options, ILogger<RecaptchaService> logger)
    {
        _httpClient = httpClient;
        _options = options.Value;
        _logger = logger;
    }

    public async Task<bool> VerifyAsync(string token, string? remoteIp)
    {
        if (string.IsNullOrWhiteSpace(_options.SecretKey) || string.IsNullOrWhiteSpace(token))
        {
            _logger.LogWarning("reCAPTCHA verification skipped: missing secret or token.");
            return false;
        }

        var content = new FormUrlEncodedContent(new Dictionary<string, string?>
        {
            ["secret"] = _options.SecretKey,
            ["response"] = token,
            ["remoteip"] = remoteIp
        });

        using var response = await _httpClient.PostAsync("https://www.google.com/recaptcha/api/siteverify", content);
        if (!response.IsSuccessStatusCode)
        {
            return false;
        }

        var json = await response.Content.ReadAsStringAsync();
        var payload = JsonSerializer.Deserialize<RecaptchaResponse>(json, new JsonSerializerOptions
        {
            PropertyNameCaseInsensitive = true
        });
        _logger.LogInformation("reCAPTCHA response: {Payload}", json);
        var minScore = _options.MinScore <= 0 ? 0.5 : _options.MinScore;
        if (payload?.Success != true)
        {
            _logger.LogWarning("reCAPTCHA verification failed: success=false. Payload: {Payload}", json);
            return false;
        }

        if (payload.Score < minScore)
        {
            _logger.LogWarning("reCAPTCHA score too low: {Score} < {MinScore}", payload.Score, minScore);
            return false;
        }

        return true;
    }

    private sealed class RecaptchaResponse
    {
        public bool Success { get; set; }
        public double Score { get; set; }
        public string? Action { get; set; }
        public DateTimeOffset ChallengeTs { get; set; }
        public string? Hostname { get; set; }
    }
}
