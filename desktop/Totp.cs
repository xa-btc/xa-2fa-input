using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.RegularExpressions;

namespace TwoFactorInput;

public sealed record Totp(byte[] Key, string Algorithm, int Digits, int Period)
{
    public static Totp Parse(string input)
    {
        string secret = input.Trim(), algorithm = "SHA1";
        int digits = 6, period = 30;
        if (secret.StartsWith("otpauth:", StringComparison.OrdinalIgnoreCase))
        {
            if (!Uri.TryCreate(secret, UriKind.Absolute, out var uri) || uri.Host != "totp")
                throw new FormatException("Use a time-based (TOTP) authenticator link.");
            var parameters = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var pair in uri.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
            {
                var parts = pair.Split('=', 2);
                var name = Uri.UnescapeDataString(parts[0]);
                if (!parameters.TryAdd(name, parts.Length == 2 ? Uri.UnescapeDataString(parts[1].Replace("+", " ")) : ""))
                    throw new FormatException("The authenticator link contains duplicate parameters.");
            }
            secret = parameters.GetValueOrDefault("secret", "");
            algorithm = parameters.GetValueOrDefault("algorithm", "SHA1").ToUpperInvariant();
            if (!int.TryParse(parameters.GetValueOrDefault("digits", "6"), NumberStyles.None, CultureInfo.InvariantCulture, out digits) || digits is not (6 or 8))
                throw new FormatException("Use 6-digit or 8-digit codes.");
            if (!int.TryParse(parameters.GetValueOrDefault("period", "30"), NumberStyles.None, CultureInfo.InvariantCulture, out period) || period < 1)
                throw new FormatException("The code interval must be a positive whole number.");
        }
        if (algorithm is not ("SHA1" or "SHA256" or "SHA512"))
            throw new FormatException("Use SHA1, SHA256, or SHA512.");
        string encoded = Regex.Replace(secret, @"[\s-]", "").ToUpperInvariant();
        if (!Regex.IsMatch(encoded, "^[A-Z2-7]+={0,6}$"))
            throw new FormatException("Enter a Base32 secret (letters A-Z and digits 2-7) or an otpauth:// link.");
        string raw = encoded.TrimEnd('=');
        if (raw.Length % 8 is not (0 or 2 or 4 or 5 or 7) || (encoded.Contains('=') && encoded.Length % 8 != 0))
            throw new FormatException("The secret is incomplete or has invalid padding.");
        int buffer = 0, bits = 0;
        var bytes = new List<byte>();
        foreach (char c in raw)
        {
            buffer = (buffer << 5) | "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".IndexOf(c);
            bits += 5;
            if (bits >= 8)
            {
                bits -= 8;
                bytes.Add((byte)(buffer >> bits));
                buffer &= (1 << bits) - 1;
            }
        }
        if (buffer != 0 || bytes.Count == 0) throw new FormatException("The secret has invalid trailing bits.");
        return new Totp(bytes.ToArray(), algorithm, digits, period);
    }

    public string Generate(long unixSeconds)
    {
        Span<byte> counter = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(counter, checked((ulong)(unixSeconds / Period)));
        byte[] hash = Algorithm switch
        {
            "SHA1" => HMACSHA1.HashData(Key, counter),
            "SHA256" => HMACSHA256.HashData(Key, counter),
            "SHA512" => HMACSHA512.HashData(Key, counter),
            _ => throw new InvalidOperationException("Unsupported algorithm.")
        };
        int offset = hash[^1] & 15;
        uint value = BinaryPrimitives.ReadUInt32BigEndian(hash.AsSpan(offset, 4)) & 0x7fffffff;
        return (value % (Digits == 8 ? 100000000u : 1000000u)).ToString(new string('0', Digits), CultureInfo.InvariantCulture);
    }
}
