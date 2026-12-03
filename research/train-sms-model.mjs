// Reproduce model from a locally supplied pinned UCI SMS corpus. No network, no raw records written.
import fs from "node:fs";
function hash(s){let h=2166136261;for(let i=0;i<s.length;i++){h=Math.imul(h^s.charCodeAt(i),16777619)>>>0;}return h}
function tokens(s){return (s.match(/[A-Za-z]+|[0-9]+/g)||[]).map(t=>/^[0-9]/.test(t)?"#":t.toLowerCase().slice(0,48))}
function features(s){return [...new Set(tokens(s).map(t=>hash(t)%1024))].sort((a,b)=>a-b)}
function train(raw){
  const rows=raw.split(/\r?\n/).filter(Boolean);const groups=new Map();
  for(const row of rows){const tab=row.indexOf("\t"),label=row.slice(0,tab),msg=row.slice(tab+1);if(tab<0||!["spam","ham"].includes(label)||!msg||msg.length>16384)throw Error("Unexpected corpus row");const key=tokens(msg).join(" ");if(!key)continue;const old=groups.get(key);if(old){if(old.label!==label)old.conflict=true;}else groups.set(key,{key,label,msg,conflict:false});}
  const unique=[...groups.values()].filter(x=>!x.conflict),training=unique.filter(x=>hash(x.key)%5!==0),holdout=unique.filter(x=>hash(x.key)%5===0);
  const counts=[Array(1024).fill(1),Array(1024).fill(1)],docs=[0,0],totals=[1024,1024];
  for(const x of training){const k=x.label==="spam"?1:0;docs[k]++;for(const i of features(x.msg)){counts[k][i]++;totals[k]++;}}
  const weights=counts[0].map((v,i)=>Math.round(Math.log((counts[1][i]/totals[1])/(v/totals[0]))*1e6)/1e6);
  const bias=Math.round(Math.log(docs[1]/docs[0])*1e6)/1e6;
  function score(msg){return features(msg).reduce((v,i)=>v+weights[i],bias)}
  let tp=0,tn=0,fp=0,fn=0;
  for(const x of holdout){const actual=x.label==="spam",pred=score(x.msg)>0;if(actual&&pred)tp++;else if(actual)fn++;else if(pred)fp++;else tn++}
  return {weights,bias,metrics:{raw:rows.length,unique:unique.length,conflictingGroups:[...groups.values()].filter(x=>x.conflict).length,train:training.length,trainHam:docs[0],trainSpam:docs[1],holdout:holdout.length,tp,tn,fp,fn,accuracy:(tp+tn)/holdout.length,precision:tp/(tp+fp),recall:tp/(tp+fn),f1:2*tp/(2*tp+fp+fn),falsePositiveRate:fp/(fp+tn)},fixture:{text:"Example: verify 1234 now",features:features("Example: verify 1234 now"),score:score("Example: verify 1234 now")}};
}
if(process.argv.length!==3) throw Error("Usage: node research/train-sms-model.mjs /path/to/SMSSpamCollection");
const raw=fs.readFileSync(process.argv[2],"utf8");
const result=train(raw);
console.log(JSON.stringify(result,null,2));
