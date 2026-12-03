// Reproduce frozen-model external stress check. Requires local UCI and IMC 2025 CSV; no network.
import fs from "node:fs";
function evaluate(model,uci,csv){
  function hash(s){let h=2166136261;for(let i=0;i<s.length;i++)h=Math.imul(h^s.charCodeAt(i),16777619)>>>0;return h;}
  function tokens(s){return (s.match(/[A-Za-z]+|[0-9]+/g)||[]).map(t=>/^[0-9]/.test(t)?"#":t.toLowerCase().slice(0,48));}
  function parse(raw){let rows=[],row=[],field="",quoted=false;for(let i=0;i<raw.length;i++){let c=raw[i];if(quoted){if(c==='"'&&raw[i+1]==='"'){field+='"';i++;}else if(c==='"')quoted=false;else field+=c;}else if(c==='"'&&field==="")quoted=true;else if(c===","){row.push(field);field="";}else if(c==="\n"){row.push(field.replace(/\r$/,""));rows.push(row);row=[];field="";}else field+=c;}return rows;}
  const known=new Set(uci.split(/\r?\n/).filter(Boolean).map(r=>tokens(r.slice(r.indexOf("\t")+1)).join(" ")));
  const weights=model.match(/Weights = new double\[\]\s*\{([\s\S]*?)\};/)[1].match(/-?\d+\.\d+/g).map(Number);
  const bias=Number(model.match(/Bias = (-?\d+\.\d+);/)[1]);if(weights.length!==1024)throw Error("Invalid weights");
  const rows=parse(csv),head=rows.shift();const ix=head.indexOf("text"),li=head.indexOf("language");
  if(ix<0||li<0)throw Error("Unknown schema");
  const seen=new Set();let english=0,overlap=0,duplicate=0,empty=0,abstain=0,flagged=0,missed=0;
  for(const row of rows){if(row.length!==head.length)throw Error("Invalid CSV");if(row[li]!=="English")continue;english++;
    const msg=row[ix],ts=tokens(msg),key=ts.join(" ");if(!key){empty++;continue;}if(known.has(key)){overlap++;continue;}if(seen.has(key)){duplicate++;continue;}seen.add(key);
    const words=(msg.match(/[A-Za-z]+/g)||[]).length;
    if(msg.length>16384||words<2||msg.split("").some(c=>c.charCodeAt(0)>127&&/\p{L}/u.test(c))){abstain++;continue;}
    const score=[...new Set(ts.map(t=>hash(t)%1024))].sort((a,b)=>a-b).reduce((v,i)=>v+weights[i],bias);
    if(score>0)flagged++;else missed++;
  }
  return {completeCsvRows:rows.length,englishRows:english,excludedExactUciOverlap:overlap,excludedDuplicate:duplicate,excludedEmpty:empty,uniqueExternal:seen.size,flagged,missed,abstained:abstain,positiveCaseDetectionRate:flagged/seen.size,scoredCaseRecall:flagged/(flagged+missed),coverage:(flagged+missed)/seen.size};
}
if(process.argv.length!==5) throw Error("Usage: node research/evaluate-external-sms.mjs Sentinel.Core/LocalSpamModel.cs SMSSpamCollection final_dataset_output.csv");
const model=fs.readFileSync(process.argv[2],"utf8"),uci=fs.readFileSync(process.argv[3],"utf8");
const csv=fs.readFileSync(process.argv[4],"utf8").split("\n").slice(0,1501).join("\n");
console.log(JSON.stringify(evaluate(model,uci,csv),null,2));
