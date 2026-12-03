namespace Sentinel.Core;

public sealed record FeatureExample(string Group, bool Malware, double[] Values);
public sealed record ModelEvidence(int Train, int Test, int TP, int TN, int FP, int FN);
public sealed class ExperimentalFileModel
{
    private readonly double[] weights;
    private readonly HashSet<string> seenGroups;
    private ExperimentalFileModel(double[] weights, ModelEvidence evidence, IEnumerable<string> groups) { this.weights = weights; Evidence = evidence; seenGroups=new(groups,StringComparer.OrdinalIgnoreCase); }
    public ModelEvidence Evidence { get; }
    public const int Dimensions = 4, MaxRows = 4096;
    public static double[] Features(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length is 0 or > MalwareScan.MaxBytes) throw new ArgumentException("Unsupported input");
        var counts = new int[256]; int zeros=0, printable=0;
        foreach (byte b in bytes) { counts[b]++; if (b==0) zeros++; if (b is >=32 and <=126) printable++; }
        double entropy=0;
        foreach (int count in counts) if(count>0) { double p=(double)count/bytes.Length; entropy-=p*Math.Log2(p); }
        return new[]{entropy/8, (double)zeros/bytes.Length, (double)printable/bytes.Length, Math.Log2(bytes.Length+1)/24};
    }
    public double Score(double[] x)
    {
        if (!Valid(x)) throw new ArgumentException("Invalid features");
        return Predict(weights,x);
    }
    private static bool Valid(double[] x) => x.Length==Dimensions && x.All(v=>double.IsFinite(v)&&v>=0&&v<=1);
    private static double Predict(double[] w,double[] x)
    {
        double z=w[0];for(int i=0;i<Dimensions;i++) z+=w[i+1]*x[i];
        return 1/(1+Math.Exp(-Math.Clamp(z,-40,40)));
    }
    // Deterministic caller-supplied grouped split; never trains on the held-out groups.
    public static ExperimentalFileModel? Train(IReadOnlyList<FeatureExample> examples)
    {
        if(examples.Count is <40 or >MaxRows || examples.Any(e=>e.Group.Length is 0 or >128 || !Valid(e.Values))) return null;
        var train=new List<FeatureExample>();var test=new List<FeatureExample>();
        foreach(var e in examples)
        {
            var h=System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(e.Group.ToUpperInvariant()));
            (h[0]%5==0?test:train).Add(e);
        }
        bool Balanced(List<FeatureExample> rows)=>rows.Count(e=>e.Malware)>=5 && rows.Count(e=>!e.Malware)>=5;
        if(!Balanced(train)||!Balanced(test)) return null;
        var w=new double[Dimensions+1];
        for(int epoch=0;epoch<200;epoch++)
        {
            var gradient=new double[w.Length];
            foreach(var e in train)
            {
                var error=Predict(w,e.Values)-(e.Malware?1:0);
                gradient[0]+=error;
                for(int i=0;i<Dimensions;i++) gradient[i+1]+=error*e.Values[i];
            }
            for(int i=0;i<w.Length;i++) w[i]-=0.5*(gradient[i]/train.Count+(i==0?0:0.001*w[i]));
        }
        int tp=0,tn=0,fp=0,fn=0;
        foreach(var e in test)
        {
            bool flagged=Predict(w,e.Values)>=0.5;
            if(flagged&&e.Malware)tp++;else if(flagged)fp++;else if(e.Malware)fn++;else tn++;
        }
        return new(w,new(train.Count,test.Count,tp,tn,fp,fn),examples.Select(e=>e.Group));
    }
    // CSV contains only pre-extracted normalized features; no executable samples are loaded or run.
    public static ExperimentalFileModel? TrainCsv(string csv)
    {
        var rows=ParseCsv(csv);return rows is null?null:Train(rows);
    }
    public ModelEvidence? EvaluateExternalCsv(string csv)
    {
        var rows=ParseCsv(csv);
        if(rows is null||rows.Count<40||rows.Count(e=>e.Malware)<5||rows.Count(e=>!e.Malware)<5||rows.Any(e=>seenGroups.Contains(e.Group)))return null;
        int tp=0,tn=0,fp=0,fn=0;
        foreach(var e in rows){if(!Valid(e.Values))return null;bool hit=Score(e.Values)>=0.5;if(hit&&e.Malware)tp++;else if(hit)fp++;else if(e.Malware)fn++;else tn++;}
        return new(Evidence.Train,rows.Count,tp,tn,fp,fn);
    }
    private static List<FeatureExample>? ParseCsv(string csv)
    {
        if(csv.Length>500000) return null;
        var lines=csv.Replace("\r","").Split('\n',StringSplitOptions.RemoveEmptyEntries);
        if(lines.Length<41||lines.Length>MaxRows+1||lines[0]!="group,label,entropy,zero,printable,size") return null;
        var rows=new List<FeatureExample>();
        foreach(var line in lines.Skip(1))
        {
            var fields=line.Split(',');
            if(fields.Length!=6 || fields[1] is not ("0" or "1")) return null;
            var x=new double[Dimensions];
            for(int i=0;i<Dimensions;i++)
                if(!double.TryParse(fields[i+2],System.Globalization.NumberStyles.Float,System.Globalization.CultureInfo.InvariantCulture,out x[i]))return null;
            rows.Add(new(fields[0],fields[1]=="1",x));
        }
        if(rows.Any(e=>e.Group.Length is 0 or >128||!Valid(e.Values)))return null;
        return rows;
    }
}
