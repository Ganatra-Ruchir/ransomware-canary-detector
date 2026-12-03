using System.Net;
using System.Net.Http;
using System.Text.Json;

namespace Sentinel.Core;

public sealed record UpdateNotice(string Status, Version? AvailableVersion);

public static class UpdateDiscovery
{
    public const string ReleasePage = "https://github.com/Ganatra-Ruchir/ransomware-canary-detector/releases";
    private const string Latest = "https://api.github.com/repos/Ganatra-Ruchir/ransomware-canary-detector/releases/latest";
    public const int MaxResponseBytes = 256 * 1024;

    // Strict stable numeric versions, never execute remote content or trust supplied URLs.
    public static UpdateNotice Parse(string json, Version installed)
    {
        if (json.Length > MaxResponseBytes) return new("Release metadata too large", null);
        try
        {
            using var doc = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 16 });
            var root = doc.RootElement;
            if (root.GetProperty("draft").ValueKind != JsonValueKind.False ||
                root.GetProperty("prerelease").ValueKind != JsonValueKind.False)
                return new("No stable release metadata", null);
            var tag = root.GetProperty("tag_name").GetString();
            if (tag is null || tag.Length > 32 || !tag.StartsWith('v') ||
                tag[1..].Split('.').Length != 3 ||
                !Version.TryParse(tag[1..], out var version) || version.Revision != -1 ||
                tag != "v" + version.ToString(3))
                return new("Unsupported release version", null);
            var current = new Version(installed.Major, installed.Minor, Math.Max(0, installed.Build));
            if (version <= current) return new("No newer stable release listed", null);
            return new("Newer release listed; installer trust not established. Automatic installation disabled.", version);
        }
        catch (Exception e) when (e is JsonException or KeyNotFoundException or InvalidOperationException or ArgumentException)
        { return new("Invalid release metadata", null); }
    }

    public static async Task<UpdateNotice> CheckAsync(Version installed, CancellationToken token = default)
    {
        try
        {
            using var handler = new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false };
            using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(15) };
            client.DefaultRequestHeaders.UserAgent.ParseAdd("SentinelPC-UpdateCheck/1.0");
            client.DefaultRequestHeaders.Accept.ParseAdd("application/vnd.github+json");
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
            deadline.CancelAfter(TimeSpan.FromSeconds(15));
            using var response = await client.GetAsync(Latest, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            if (response.StatusCode == HttpStatusCode.NotFound) return new("No accessible stable release", null);
            if (!response.IsSuccessStatusCode) return new("Release check unavailable", null);
            if (response.Content.Headers.ContentLength > MaxResponseBytes) return new("Release metadata too large", null);
            using var input = await response.Content.ReadAsStreamAsync(deadline.Token);
            using var bytes = new MemoryStream();
            var buffer = new byte[8192];
            int n;
            while ((n = await input.ReadAsync(buffer.AsMemory(), deadline.Token)) != 0)
            {
                if (bytes.Length + n > MaxResponseBytes) return new("Release metadata too large", null);
                bytes.Write(buffer, 0, n);
            }
            return Parse(System.Text.Encoding.UTF8.GetString(bytes.ToArray()), installed);
        }
        catch (Exception e) when (e is HttpRequestException or OperationCanceledException or IOException)
        { return new("Release check unavailable or cancelled", null); }
    }
}
