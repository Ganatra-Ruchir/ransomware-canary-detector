using System.Net;
using System.Net.Http;
using Sentinel.Core;
internal static class OnlineBenchmarkTests
{
    private sealed class FakeHandler(HttpStatusCode status,byte[] bytes):HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken token)
        {
            if(request.Method!=HttpMethod.Get||request.Headers.Authorization is not null)throw new Exception("Unexpected request");
            return Task.FromResult(new HttpResponseMessage(status){Content=new ByteArrayContent(bytes)});
        }
    }
    public static void Run(Action<bool,string> check)
    {
        var uri=OnlineHashFeed.Validate("https://raw.githubusercontent.com/publisher/repo/main/hashes.json")!;
        check(uri is not null,"valid restricted HTTPS feed");
        foreach(var input in new[]{"http://raw.githubusercontent.com/p/r/main/a.json","https://example.org/p/r/main/a.json","https://raw.githubusercontent.com.evil.org/p/r/main/a.json","https://user@raw.githubusercontent.com/p/r/main/a.json","https://raw.githubusercontent.com/p/r/main/a.json?token=x","https://raw.githubusercontent.com:444/p/r/main/a.json","https://raw.githubusercontent.com/p/r/main/a%2Ejson"})
            check(OnlineHashFeed.Validate(input) is null,"unsafe or unsupported feed rejected");
        byte[]? Fetch(HttpStatusCode code,byte[] bytes){using var c=new HttpClient(new FakeHandler(code,bytes));return OnlineHashFeed.FetchWithClientAsync(c,uri!).GetAwaiter().GetResult();}
        check(Fetch(HttpStatusCode.OK,new byte[]{1,2})?.Length==2,"bounded transport response");
        check(Fetch(HttpStatusCode.Found,new byte[]{1}) is null,"redirect response rejected");
        check(Fetch(HttpStatusCode.OK,new byte[MalwareHashPack.MaxBytes+1]) is null,"oversized network feed refused");
        check(Fetch(HttpStatusCode.OK,Array.Empty<byte>()) is null,"empty feed refused");
        string Csv(string prefix)=>"group,label,entropy,zero,printable,size\n"+string.Join("\n",Enumerable.Range(0,200).Select(i=>prefix+i+","+(i%2==0?"1,0.9,0.05,0.01,0.5":"0,0.1,0.1,0.8,0.1")));
        var model=ExperimentalFileModel.TrainCsv(Csv("train-"))??throw new Exception("fixture model failed");
        check(true,"synthetic model trained");
        check(model.EvaluateExternalCsv(Csv("TRAIN-")) is null,"case-insensitive overlapping groups refused");
        var before=model.Score(new[]{0.9,0.05,0.01,0.5});
        var e=model.EvaluateExternalCsv(Csv("external-"));
        check(e is {Test:200}&&e.TP+e.TN+e.FP+e.FN==200,"external fixture confusion counts");
        check(model.Score(new[]{0.9,0.05,0.01,0.5})==before,"external evaluation never retrains");
    }
}
