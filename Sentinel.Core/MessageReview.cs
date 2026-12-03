using System.Net;
using System.Text.RegularExpressions;

namespace Sentinel.Core;

public sealed record MessageFinding(string Indicator, string Evidence, string Advice);
public sealed record MessageReviewResult(string Status, IReadOnlyList<MessageFinding> Findings, int LinksExamined);

// Explainable local heuristics, not a trained model, reputation service or verdict.
public static class MessageReview
{
    public const int MaxChars = 16384, MaxLinks = 100;
    private static readonly Regex UrlPattern = new(@"https?://[^\s<>""']+", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);
    private static readonly Regex Secrets = new(@"\b(password|passcode|one[- ]time (?:code|password)|otp|pin|verification code|seed phrase)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);
    private static readonly Regex Request = new(@"\b(send|share|provide|enter|confirm|verify|submit|reply|tell)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);
    private static readonly Regex Pressure = new(@"\b(urgent|immediately|act now|final warning|within (?:24 hours|one hour)|account (?:will be |is )?(?:suspended|blocked|closed))\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);
    private static readonly Regex Payment = new(@"\b(gift cards?|wire transfer|crypto(?:currency)?|bitcoin|advance fee|processing fee|payment)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);
    private static readonly HashSet<string> Shorteners = new(StringComparer.OrdinalIgnoreCase) { "bit.ly", "tinyurl.com", "t.co", "is.gd", "ow.ly" };

    public static MessageReviewResult Analyze(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return new("No message supplied", Array.Empty<MessageFinding>(), 0);
        if (text.Length > MaxChars) return new("Input exceeds local review limit", Array.Empty<MessageFinding>(), 0);
        var findings = new List<MessageFinding>();
        if (Secrets.IsMatch(text) && Request.IsMatch(text))
            findings.Add(new("Possible credential request", "Secret-related words and request verbs occur in the supplied text.", "Never send passwords or one-time codes in response to a message."));
        if (Pressure.IsMatch(text))
            findings.Add(new("Pressure language", "An urgency or account-pressure phrase appears.", "Verify the request using an independent official channel."));
        if (Payment.IsMatch(text) && Request.IsMatch(text))
            findings.Add(new("Possible payment request", "Payment-related words and request verbs occur together.", "Confirm payment details through a known contact before acting."));
        var links = 0; var limited = false;
        foreach (Match match in UrlPattern.Matches(text))
        {
            if (links == MaxLinks) { limited = true; break; }
            links++;
            var value = match.Value.TrimEnd('.', ',', ')', ']', ';', '!');
            if (!Uri.TryCreate(value, UriKind.Absolute, out var uri) ||
                (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps) || string.IsNullOrEmpty(uri.Host))
            {
                findings.Add(new("Unparsed link", "An HTTP(S)-looking link could not be parsed.", "Do not open it just to test it."));
                continue;
            }
            string host;
            try { host = uri.IdnHost; }
            catch (UriFormatException)
            {
                findings.Add(new("Unparsed hostname", "The hostname could not be normalized.", "Check the address independently."));
                continue;
            }
            // Never echo user-info, URL paths or query strings, which can contain secrets.
            if (!string.IsNullOrEmpty(uri.UserInfo))
                findings.Add(new("Link contains user information", host, "The apparent name before @ is not the destination host."));
            if (uri.Scheme == Uri.UriSchemeHttp)
                findings.Add(new("Unencrypted HTTP link", host, "Do not submit personal or payment information over HTTP."));
            if (IPAddress.TryParse(host.Trim('[', ']'), out _))
                findings.Add(new("IP address link", host, "Confirm whether the destination is expected; an IP address is not proof of abuse."));
            if (host.Split('.').Any(label => label.StartsWith("xn--", StringComparison.OrdinalIgnoreCase)))
                findings.Add(new("Internationalized hostname", host, "Compare the domain with the official address. Internationalized names can be legitimate."));
            if (Shorteners.Contains(host))
                findings.Add(new("Shortened link", host, "The final destination is not visible here; Sentinel did not expand it."));
        }
        return new(limited ? "Partial review — link limit reached" : "Review complete — no safety verdict",
            findings.Distinct().ToArray(), links);
    }
}
