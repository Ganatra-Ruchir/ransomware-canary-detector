using System.Net;
using System.Net.Http;
namespace Sentinel.Core;

// Explicit user-selected GitHub raw HTTPS endpoint. No redirects, credentials, cookies or file data.
public static class OnlineHashFeed
{
    public static Uri? Validate(string input)
    {
        if(input.Length is 0 or >512 || !Uri.TryCreate(input,UriKind.Absolute,out var uri) ||
            uri.Scheme!="https" || !uri.Host.Equals("raw.githubusercontent.com",StringComparison.OrdinalIgnoreCase) ||
            !uri.IsDefaultPort || uri.UserInfo.Length!=0 || uri.Query.Length!=0 || uri.Fragment.Length!=0 ||
            input.Contains('%') || input.Contains('\\') || input.Any(char.IsControl))return null;
        var parts=uri.AbsolutePath.Split('/',StringSplitOptions.RemoveEmptyEntries);
        if(parts.Length<4 || parts.Any(p=>p.Length>128 || p is "." or ".." ||
            !p.All(c=>char.IsAsciiLetterOrDigit(c)||c is '-' or '_' or '.')) ||
            !parts[^1].EndsWith(".json",StringComparison.OrdinalIgnoreCase))return null;
        return uri;
    }
    public static async Task<byte[]?> FetchAsync(Uri uri,CancellationToken token=default)
    {
        if(Validate(uri.AbsoluteUri) is null)return null;
        using var handler=new HttpClientHandler{AllowAutoRedirect=false,UseCookies=false,UseDefaultCredentials=false};
        using var client=new HttpClient(handler){Timeout=TimeSpan.FromSeconds(15)};
        return await FetchWithClientAsync(client,uri,token);
    }
    // Transport injection for tests; production always uses the restricted handler above.
    public static async Task<byte[]?> FetchWithClientAsync(HttpClient client,Uri uri,CancellationToken token=default)
    {
        if(Validate(uri.AbsoluteUri) is null)return null;
        try
        {
            using var deadline=CancellationTokenSource.CreateLinkedTokenSource(token);
            deadline.CancelAfter(TimeSpan.FromSeconds(15));
            using var request=new HttpRequestMessage(HttpMethod.Get,uri);
            request.Headers.UserAgent.ParseAdd("SentinelPC-HashFeed/1.0");
            using var response=await client.SendAsync(request,HttpCompletionOption.ResponseHeadersRead,deadline.Token);
            if(response.StatusCode!=HttpStatusCode.OK || response.Content.Headers.ContentLength>MalwareHashPack.MaxBytes)return null;
            using var input=await response.Content.ReadAsStreamAsync(deadline.Token);
            using var output=new MemoryStream();
            var buffer=new byte[8192];
            while(true)
            {
                int n=await input.ReadAsync(buffer.AsMemory(),deadline.Token);
                if(n==0)break;
                if(output.Length+n>MalwareHashPack.MaxBytes)return null;
                output.Write(buffer,0,n);
            }
            return output.Length==0?null:output.ToArray();
        }
        catch(Exception e) when(e is HttpRequestException or IOException or OperationCanceledException or InvalidOperationException){return null;}
    }
}
