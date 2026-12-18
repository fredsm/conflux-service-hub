// Declarative pipeline management. Definitions never contain key material.
class PipelineNumber { constructor(token){this.token=token} }
function pipelineParseExact(source){
 JSON.parse(source);
 let prefix="__conflux_exact_number__";while(source.includes(prefix))prefix+="x";
 // Select a marker absent even from decoded strings (including Unicode escapes).
 const decoded=JSON.parse(source);const strings=JSON.stringify(decoded);
 while(strings.includes(prefix))prefix+="x";
 const marked=source.replace(/"(?:\\.|[^"\\])*"|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/g,t=>t[0]==='"'||(/^-?\d+$/.test(t)&&t!=="-0"&&Number.isSafeInteger(Number(t)))?t:JSON.stringify(prefix+t));
 return JSON.parse(marked,(_,v)=>typeof v==="string"&&v.startsWith(prefix)?new PipelineNumber(v.slice(prefix.length)):v);
}
function pipelineStringify(v,pretty=false,depth=0){
 if(v instanceof PipelineNumber)return v.token;
 if(v===null||typeof v!=="object")return JSON.stringify(v);
 const array=Array.isArray(v),parts=array?v.map(x=>pipelineStringify(x,pretty,depth+1)):Object.entries(v).filter(([,x])=>x!==undefined).map(([k,x])=>JSON.stringify(k)+(pretty?": ":":")+pipelineStringify(x,pretty,depth+1));
 const [a,b]=array?["[","]"]:["{","}"];
 return pretty&&parts.length?a+"\n"+"  ".repeat(depth+1)+parts.join(",\n"+"  ".repeat(depth+1))+"\n"+"  ".repeat(depth)+b:a+parts.join(",")+b;
}
class PipelineJSONBody {constructor(value){this.text=pipelineStringify(value)}}
const pipelineCryptoOps=["encrypt","decrypt","mac","verify-mac","sign","verify-signature"];
function pipelineKeyOps(type){return ({"encryption-key":["encrypt","decrypt"],"mac-key":["mac","verify-mac"],"signing-key":["sign"],"verification-key":["verify-signature"]})[type]||[]}
function pipelineKeyValue(type,value){
 if(!pipelineKeyOps(type).length)return value;
 let raw;try{raw=atob(value)}catch{throw new Error("Enter a canonical Base64 key.")}
 if(btoa(raw)!==value||(type==="mac-key"?raw.length<32||raw.length>64:raw.length!==32))throw new Error(type==="mac-key"?"Enter a Base64 key of 32–64 bytes.":"Enter a Base64 key of exactly 32 bytes.");
 return value;
}
function pipelineAlgorithms(op){return ["encrypt","decrypt"].includes(op)?["aes-256-gcm"]:["mac","verify-mac"].includes(op)?["hmac-sha256","hmac-sha512"]:["ed25519"]}
const pipelineConversions=["base64-encode","base64-decode","hex-encode","hex-decode","url-encode","url-decode","json-to-text","json-to-form","form-to-json","bytes-to-text","text-to-bytes","text-to-json","text-template"];
function pipelineDefaultStep(id,operation){
 const s={id,operation};
 if(operation==="limit-bytes")s.limit_bytes=1048576;
 if(operation==="json-map")s.mapping={mode:"construct",rules:[]};
 if(operation==="json-validate")s.validation={rules:[]};
 if(operation==="convert")s.conversion={encoding:"base64-encode"};
 if(operation==="hash")s.hash={algorithm:"sha256",encoding:"hex"};
 if(pipelineCryptoOps.includes(operation))s.crypto={algorithm:pipelineAlgorithms(operation)[0],key_ref:"",key_version:1};
 return s;
}
function pipelineDefault(){return {apiVersion:"conflux/pipeline/v1alpha1",id:"",name:"",directions:["direct"],input_format:"bytes",output_format:"bytes",limits:{input_bytes:1048576,intermediate_bytes:1048576,output_bytes:1048576,duration_millis:5000},steps:[pipelineDefaultStep("step-1","identity")]}}
function pipelineEditorStep(s){return {...s,...(s.mapping?{mapping:{...s.mapping,rules:pipelineStringify(s.mapping.rules,true)}}:{}),...(s.validation?{validation:{...s.validation,rules:pipelineStringify(s.validation.rules,true)}}:{}),...(s.when?{when:{...s.when,value:s.when.value===undefined?"null":pipelineStringify(s.when.value)}}:{})}}
function pipelineAssemble(d){
 return {...d,limits:Object.fromEntries(Object.entries(d.limits).map(([k,v])=>[k,number(v)])),steps:d.steps.map(s=>{
  const out={...s};
  if(s.limit_bytes!==undefined)out.limit_bytes=number(s.limit_bytes);
  if(s.mapping)out.mapping={...s.mapping,rules:pipelineParseExact(s.mapping.rules)};
  if(s.validation)out.validation={...s.validation,rules:pipelineParseExact(s.validation.rules)};
  if(s.crypto)out.crypto={...s.crypto,key_version:number(s.crypto.key_version)};
  if(s.when){out.when={path:s.when.path,operator:s.when.operator};if(!["exists","not-exists"].includes(s.when.operator))out.when.value=pipelineParseExact(s.when.value)}
  return out;
 })};
}
function pipelineControl(label,value,onChange,choices,extra={}){
 return h("label",null,label,choices?h("select",{"aria-label":label,value,onChange:e=>onChange(e.target.value),...extra},choices.map(x=>h("option",{key:x,value:x},x))):h(extra.multiline?"textarea":"input",{"aria-label":label,value,onChange:e=>onChange(e.target.value),...(extra.multiline?{rows:4}:{type:"text"}),...Object.fromEntries(Object.entries(extra).filter(([k])=>k!=="multiline"))}));
}
function PipelineStepEditor({step:s,index,total,ops,change,move,remove}){
 const set=(k,v)=>change({...s,[k]:v}), nested=(group,k,v)=>set(group,{...s[group],[k]:v});
 const control=(label,k,choices,extra)=>pipelineControl(label,s[k],v=>set(k,v),choices,extra);
 const sub=(group,label,k,choices,extra)=>pipelineControl(label,s[group][k]??"",v=>nested(group,k,v),choices,extra);
 const descriptor=ops.find(o=>o.id===s.operation);
 return h("section",{className:"pipeline-step"},h("div",{className:"heading"},h("strong",null,"Step "+(index+1)),h("div",{className:"actions"},h(Button,{disabled:index===0,onClick:()=>move(-1)},"Move up"),h(Button,{disabled:index===total-1,onClick:()=>move(1)},"Move down"),h(Button,{danger:true,disabled:total===1,onClick:remove},"Remove"))),
 h("div",{className:"pipeline-fields"},control("Step ID","id",null,{maxLength:63}),pipelineControl("Operation",s.operation,v=>change(pipelineEditorStep(pipelineDefaultStep(s.id,v))),[...new Set([...ops.map(o=>o.id),s.operation])]),
 s.limit_bytes!==undefined&&control("Maximum bytes","limit_bytes",null,{type:"number",min:1,max:8388608}),
 s.mapping&&h(React.Fragment,null,sub("mapping","Mapping mode","mode",["construct","preserve"]),sub("mapping","Mapping rules (JSON array)","rules",null,{multiline:true})),
 s.validation&&sub("validation","Validation rules (JSON array)","rules",null,{multiline:true}),
 s.conversion&&h(React.Fragment,null,pipelineControl("Conversion",s.conversion.encoding,v=>set("conversion",v==="text-template"?{encoding:v,template:"",escape:"text"}:{encoding:v}),pipelineConversions),s.conversion.encoding==="text-template"&&h(React.Fragment,null,sub("conversion","Template", "template",null,{multiline:true,maxLength:4096}),sub("conversion","Escaping","escape",["text","url-component","json-string"]))),
 s.hash&&h(React.Fragment,null,sub("hash","Hash algorithm","algorithm",["sha256","sha512"]),sub("hash","Digest encoding","encoding",["raw","hex","base64"])),
 s.crypto&&h(React.Fragment,null,sub("crypto","Cryptographic algorithm","algorithm",pipelineAlgorithms(s.operation)),sub("crypto","Vault key reference","key_ref",null,{placeholder:"vault://payload-key"}),sub("crypto","Key version","key_version",null,{type:"number",min:1}),["encrypt","decrypt"].includes(s.operation)&&sub("crypto","Associated data (not secret)","aad",null,{maxLength:4096})),
 (descriptor?.preserves_format||s.when)&&h("label",{className:"checklabel"},h("input",{type:"checkbox",checked:!!s.when,onChange:e=>{const v={...s};if(e.target.checked)v.when={path:"",operator:"exists",value:"null"};else delete v.when;change(v)}}),"Conditional JSON step"),
 s.when&&h(React.Fragment,null,sub("when","JSON pointer","path"),sub("when","Condition","operator",["exists","not-exists","eq","ne","lt","lte","gt","gte"]),!["exists","not-exists"].includes(s.when.operator)&&sub("when","Comparison value (JSON)","value",null,{multiline:true}))));
}
function PipelineEditor({initial,base,token,ops,api,done}){
 const [d,setD]=useState(()=>({...initial,steps:initial.steps.map(pipelineEditorStep)})),[busy,setBusy]=useState(false),[error,setError]=useState("");
 const set=(k,v)=>setD(old=>({...old,[k]:v})),steps=fn=>setD(old=>({...old,steps:fn(old.steps)}));
 const save=async()=>{setBusy(true);setError("");try{const definition=pipelineAssemble(d);await api("/pipeline-drafts/"+encoded(d.id),"PUT",new PipelineJSONBody({definition,base_revision:base,expected_token:token}),{},true);done()}catch(e){setError(e instanceof SyntaxError?"Enter valid JSON rule arrays or condition values.":e.message)}finally{setBusy(false)}};
 return h(Panel,{title:token?"Edit pipeline draft":base?"New pipeline revision":"New pipeline draft",actions:h(Button,{onClick:done,disabled:busy},"Cancel")},h("p",{className:"muted"},"Steps execute in order on bounded payloads. Directions and output format must match the compiled plan. Only use Vault references for keys."),
 h("div",{className:"pipeline-fields"},pipelineControl("Pipeline ID",d.id,v=>set("id",v),null,{disabled:!!(base||token),maxLength:63}),pipelineControl("Pipeline name",d.name,v=>set("name",v),null,{maxLength:128}),...["request","response","direct"].map(dir=>h("label",{key:dir,className:"checklabel"},h("input",{type:"checkbox",checked:d.directions.includes(dir),onChange:e=>set("directions",e.target.checked?[...d.directions,dir]:d.directions.filter(x=>x!==dir))}),dir+" direction")),pipelineControl("Input format",d.input_format,v=>set("input_format",v),["bytes","text","json"]),pipelineControl("Output format",d.output_format,v=>set("output_format",v),["bytes","text","json"]),...Object.entries(d.limits).map(([key,val])=>h(React.Fragment,{key},pipelineControl(key.replaceAll("_"," "),val,v=>set("limits",{...d.limits,[key]:v}),null,{type:"number",min:1,max:key==="duration_millis"?30000:8388608})))),
 d.steps.map((s,i)=>h(PipelineStepEditor,{key:i,step:s,index:i,total:d.steps.length,ops,change:v=>steps(a=>a.map((x,j)=>j===i?v:x)),move:delta=>steps(a=>{const b=[...a];[b[i],b[i+delta]]=[b[i+delta],b[i]];return b}),remove:()=>steps(a=>a.filter((_,j)=>i!==j))})),
 h("div",{className:"actions"},h(Button,{disabled:d.steps.length>=32,onClick:()=>steps(a=>{let n=1;while(a.some(s=>s.id==="step-"+n))n++;return [...a,pipelineDefaultStep("step-"+n,"identity")]})},"Add step"),h(Button,{primary:true,disabled:busy,onClick:save},"Save pipeline draft")),error&&h("p",{className:"notice error",role:"alert"},error));
}
function PipelineHistory({api,id,open}){
 const list=useList(api,"/pipelines/"+encoded(id)+"/history",0);
 const inspect=async r=>{const path="/pipelines/"+encoded(id)+"/revisions/"+r.revision;try{const [detail,consumers]=await Promise.all([api(path,"GET",undefined,{},true),api(path+"/consumers")]);open({title:"Pipeline "+id+" · r"+r.revision,content:h(React.Fragment,null,h("h3",null,"Definition"),h("pre",{className:"pipeline-json"},pipelineStringify(detail.definition,true)),h("h3",null,"Consumers"+(consumers.possibly_truncated?" (bounded sample)":"")),h("pre",{className:"pipeline-json"},JSON.stringify(consumers.items||[],null,2)))})}catch(e){open({title:"Pipeline unavailable",content:h("p",{className:"notice error"},e.message)})}};
 return h(Listing,{list,keyFor:r=>r.revision,columns:[["Revision",r=>r.revision],["Name",r=>r.definition.name],["Directions",r=>r.definition.directions.join(", ")]],actions:r=>h(Button,{onClick:()=>inspect(r)},"Inspect")});
}
function Pipelines({api,refresh,open,canWrite,notify}){
 const [epoch,setEpoch]=useState(0),[editor,setEditor]=useState(null),[ops,setOps]=useState([]),[catalogError,setCatalogError]=useState("");
 const active=useList(api,"/pipelines",refresh+epoch),drafts=useList(api,"/pipeline-drafts",refresh+epoch);
 useEffect(()=>{let live=true;api("/pipeline-operations").then(r=>{if(live)setOps(r.items||[])}).catch(e=>{if(live)setCatalogError(e.message)});return()=>{live=false}},[api,refresh]);
 const done=()=>{setEditor(null);setEpoch(x=>x+1)};
 const edit=async(r,published)=>{const id=r.definition.id;try{let old;try{old=await api("/pipeline-drafts/"+encoded(id),"GET",undefined,{},true)}catch(e){if(e.status!==404||!published)throw e}
 if(old)setEditor({initial:old.definition,base:old.base_revision,token:old.token});else{const revision=await api("/pipelines/"+encoded(id)+"/revisions/"+r.revision,"GET",undefined,{},true);setEditor({initial:revision.definition,base:revision.revision,token:""})}}catch(e){notify(e.message,"error")}};
 const validate=async r=>{try{const result=await api("/pipeline-drafts/"+encoded(r.definition.id)+"/validate","POST",{token:r.token});open({title:"Pipeline validation",content:h("pre",{className:"pipeline-json"},JSON.stringify(result,null,2))})}catch(e){notify(e.message,"error")}};
 const cols=[["Pipeline",r=>r.definition.name+" · "+r.definition.id],["Directions",r=>r.definition.directions.join(", ")],["Formats",r=>r.definition.input_format+" → "+r.definition.output_format]];
 return h(React.Fragment,null,h(PageHeading,{title:"Pipelines",description:"Reusable request, response and direct processing plans",actions:canWrite&&h(Button,{primary:true,disabled:!!editor||!ops.length,onClick:()=>setEditor({initial:pipelineDefault(),base:0,token:""})},"New pipeline")}),catalogError&&h("p",{className:"notice error"},catalogError),
 editor&&h(PipelineEditor,{key:editor.initial.id+":"+editor.token,...editor,ops,api,done}),
 h(Panel,{title:"Published pipelines"},h(Listing,{list:active,keyFor:r=>r.definition.id,columns:[...cols,["Revision",r=>r.revision]],actions:r=>[h(Button,{key:"history",onClick:()=>open({title:"Pipeline history · "+r.definition.id,content:h(PipelineHistory,{api,id:r.definition.id,open})})},"History"),canWrite&&h(Button,{key:"new",disabled:!!editor,onClick:()=>edit(r,true)},"Edit / new revision")]})),
 h(Panel,{title:"Pipeline drafts"},h(Listing,{list:drafts,keyFor:r=>r.definition.id,columns:[...cols,["Base revision",r=>r.base_revision]],actions:r=>canWrite?[h(Button,{key:"edit",disabled:!!editor,onClick:()=>edit(r,false)},"Edit"),h(Button,{key:"validate",onClick:()=>validate(r)},"Validate"),h(Button,{key:"publish",primary:true,onClick:()=>askConfirm(open,"Publish pipeline","Publish an immutable revision? Existing Flux pins will not change.",()=>api("/pipeline-drafts/"+encoded(r.definition.id)+"/publish","POST",{token:r.token}))},"Publish"),h(Button,{key:"discard",danger:true,onClick:()=>askConfirm(open,"Discard pipeline draft","Discard only this unpublished draft?",()=>api("/pipeline-drafts/"+encoded(r.definition.id),"DELETE",undefined,{"If-Match":r.token}),true)},"Discard")]:h(Button,{onClick:async()=>{try{const d=await api("/pipeline-drafts/"+encoded(r.definition.id),"GET",undefined,{},true);open({title:"Pipeline draft",content:h("pre",{className:"pipeline-json"},pipelineStringify(d.definition,true))})}catch(e){notify(e.message,"error")}}},"Inspect")})));
}
async function pipelineFluxRefs(api,definition){
 const refs=new Set(definition.secretRefs||[]);
 for(const dir of ["request","response"]){
  const id=definition[dir+"Pipeline"];if(!id)continue;
  const r=await api("/pipelines/"+encoded(id)+"/revisions/"+definition[dir+"PipelineRevision"],"GET",undefined,{},true);
  for(const step of r.definition.steps)if(step.crypto)refs.add(step.crypto.key_ref);
 }
 return [...refs].sort();
}
function CryptoGrantDetails({api,refresh,open,record}){
 const path="/vault/"+encoded(record.id)+"/crypto-grants",list=useList(api,path,refresh),ops=pipelineKeyOps(record.type);
 return h(Panel,{title:"Cryptographic operation grants",actions:h(Button,{primary:true,onClick:()=>open({title:"Grant cryptographic operation",description:"An existing normal Flux grant is also required. Grant only the operation needed.",fields:[field("flux","Flux ID"),field("operation","Operation","select",{value:ops[0],options:options(...ops)})],submit:v=>api(path+"/"+encoded(v.flux)+"/"+encoded(v.operation),"PUT")})},"Grant operation")},h(Listing,{list,keyFor:r=>r.flux_id+"/"+r.operation,columns:[["Flux",r=>r.flux_id],["Operation",r=>r.operation]],actions:r=>h(Button,{danger:true,onClick:()=>askConfirm(open,"Revoke operation","Revoke this cryptographic operation immediately?",()=>api(path+"/"+encoded(r.flux_id)+"/"+encoded(r.operation),"DELETE"),true)},"Revoke operation")}));
}
