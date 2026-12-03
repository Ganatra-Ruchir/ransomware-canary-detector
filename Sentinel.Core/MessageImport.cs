using System.Text;

namespace Sentinel.Core;

public sealed record ImportedMessage(string Status, string? Text);

public static class MessageImport
{
    public const int MaxBytes = 64 * 1024;
    // Plain text or a deliberately restricted single-part UTF-8/ASCII EML.
    // No MIME attachments, HTML rendering, transfer decoding or link fetching.
    public static ImportedMessage Parse(ReadOnlySpan<byte> bytes, bool email)
    {
        if (bytes.Length == 0 || bytes.Length > MaxBytes) return new("Message file empty or too large", null);
        string text;
        try { text = new UTF8Encoding(false, true).GetString(bytes).TrimStart('\uFEFF'); }
        catch (DecoderFallbackException) { return new("Only valid UTF-8 or ASCII text is supported", null); }
        if (text.Any(c => char.IsControl(c) && c is not '\r' and not '\n' and not '\t'))
            return new("Unsupported control characters", null);
        text = text.Replace("\r\n", "\n");
        if (text.Contains('\r')) return new("Unsupported line endings", null);
        if (!email)
            return text.Length <= MessageReview.MaxChars && !string.IsNullOrWhiteSpace(text)
                ? new("Plain text imported; review explicitly", text)
                : new("Text empty or exceeds review limit", null);
        int separator = text.IndexOf("\n\n", StringComparison.Ordinal);
        if (separator <= 0 || separator > 8192) return new("Missing or oversized email headers", null);
        var headers = new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in text[..separator].Split('\n'))
        {
            int colon = line.IndexOf(':');
            if (colon <= 0 || line[0] is ' ' or '\t') return new("Folded or malformed email headers unsupported", null);
            string name = line[..colon];
            if (!name.All(c => char.IsAsciiLetterOrDigit(c) || c == '-')) return new("Invalid email header", null);
            // Repeated transport headers (Received, etc.) are intentionally ignored.
            if (name.Equals("Content-Type",StringComparison.OrdinalIgnoreCase) ||
                name.Equals("Content-Transfer-Encoding",StringComparison.OrdinalIgnoreCase) ||
                name.Equals("Content-Disposition",StringComparison.OrdinalIgnoreCase))
                if (!headers.TryAdd(name,line[(colon+1)..].Trim())) return new("Ambiguous MIME headers", null);
        }
        if (headers.TryGetValue("Content-Disposition",out var disposition) &&
            !string.Equals(disposition,"inline",StringComparison.OrdinalIgnoreCase))
            return new("Attachments and other dispositions unsupported", null);
        if (headers.TryGetValue("Content-Type",out var type))
        {
            var parts=type.Split(';',StringSplitOptions.TrimEntries);
            if (!parts[0].Equals("text/plain",StringComparison.OrdinalIgnoreCase) || parts.Length>2 ||
                (parts.Length==2 && !new[]{"charset=utf-8","charset=us-ascii","charset=\"utf-8\"","charset=\"us-ascii\""}.Contains(parts[1],StringComparer.OrdinalIgnoreCase)))
                return new("Only single-part plain text email is supported", null);
        }
        if (headers.TryGetValue("Content-Transfer-Encoding",out var encoding) &&
            !encoding.Equals("7bit",StringComparison.OrdinalIgnoreCase) &&
            !encoding.Equals("8bit",StringComparison.OrdinalIgnoreCase))
            return new("Encoded MIME bodies unsupported; paste plain text instead", null);
        var body=text[(separator+2)..];
        return body.Length<=MessageReview.MaxChars && !string.IsNullOrWhiteSpace(body)
            ? new("Plain email body imported; sender and authentication not verified",body)
            : new("Email body empty or exceeds review limit",null);
    }

    public static ImportedMessage ReadSelected(string path)
    {
        if (!OperatingSystem.IsWindows()) return new("Windows file import unavailable",null);
        try
        {
            string ext=Path.GetExtension(path);
            bool email=ext.Equals(".eml",StringComparison.OrdinalIgnoreCase);
            if (!email && !ext.Equals(".txt",StringComparison.OrdinalIgnoreCase)) return new("Choose TXT or simple EML",null);
            var original=FileIntegrity.ReviewSelectedFile(path,MaxBytes);
            if (!original.Success) return new(original.Status,null);
            using var file=new FileStream(Path.GetFullPath(path),FileMode.Open,FileAccess.Read,FileShare.Read);
            var buffer=new byte[MaxBytes+1];
            int total=0,n;
            while (total<buffer.Length && (n=file.Read(buffer,total,buffer.Length-total))>0) total+=n;
            if (total>MaxBytes || total!=original.Bytes ||
                Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(buffer.AsSpan(0,total)))!=original.Sha256)
                return new("Selected file changed during import or exceeds limit",null);
            return Parse(buffer.AsSpan(0,total),email);
        }
        catch(Exception e) when(e is IOException or ArgumentException or UnauthorizedAccessException or NotSupportedException or System.Security.SecurityException)
        { return new("Cannot read selected message file",null); }
    }
}
