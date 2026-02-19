using System.Security.Cryptography;
using System.Text;

namespace AS_project.Security;

public static class PasswordPolicy
{
    public static bool IsStrongPassword(string password, out string message)
    {
        message = "Password must be at least 12 characters and include uppercase, lowercase, number, and special character.";
        if (string.IsNullOrWhiteSpace(password) || password.Length < 12)
        {
            return false;
        }

        var hasUpper = password.Any(char.IsUpper);
        var hasLower = password.Any(char.IsLower);
        var hasDigit = password.Any(char.IsDigit);
        var hasSpecial = password.Any(ch => !char.IsLetterOrDigit(ch));

        return hasUpper && hasLower && hasDigit && hasSpecial;
    }

    public static string HashToken(string token)
    {
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(token));
        return Convert.ToHexString(bytes);
    }
}
