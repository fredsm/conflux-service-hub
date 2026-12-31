"use strict";
const h=React.createElement, {useState,useEffect,useRef}=React;
const ROOT="/management/v1", roles=["administrator","operator","viewer","security-administrator"];
const fmt=v=>v==null?"—":String(v), date=v=>v?new Date(typeof v==="number"?v*1000:v).toLocaleString():"—";
const encoded=encodeURIComponent, json=v=>JSON.stringify(v,null,2);
const options=(...values)=>values.map(v=>({value:v,label:v}));
const errorText={invalid_worker_group:"Check the group identifier, capacity and resource limits.",update_control_unavailable:"Independent updater control is unavailable or its signing key is not provisioned.",update_conflict:"Another update, stale selection or pending recovery prevents this action.",invalid_update_request:"Check the selected update preferences.",reauthentication_required:"Confirm your password using Re-authenticate, then retry the action.",revision_conflict:"Configuration changed. Refresh before editing again.",conflict:"The record changed or has dependencies. Refresh and check the current state.",flux_not_activatable:"This configuration cannot activate yet. Check its references, runtime and capability availability.",permission_denied:"Your account does not have permission for this action.",authentication_required:"Your session has ended.",csrf_rejected:"The request could not be verified. Refresh and sign in again.",invalid_configuration:"Check the configuration values.",invalid_flux_definition:"Check the Flux identifier, references and fields. Check the typed service settings and references.",invalid_credentials:"Sign-in or password verification failed.",invalid_connectivity_definition:"Check the typed connectivity fields and identifier.",connectivity_conflict:"The revision changed, a bind or route conflicts, or another record still depends on this definition.",invalid_connectivity_reference:"A referenced listener, certificate or trust profile is missing or incompatible.",invalid_tls_material:"TLS material is unavailable or failed certificate, key, trust, usage or hostname validation.",protected_address:"This address overlaps the management or readiness listener.",service_plane_unavailable:"The service plane is not available.",not_a_listener:"Select a listener definition."};
class APIError extends Error{constructor(status,code){super(errorText[code]||"Request failed: "+code+" ("+status+").");this.status=status;this.code=code}}
function Button({children,primary,danger,...props}){return h("button",{type:"button",className:"btn"+(primary?" primary":"")+(danger?" danger":""),...props},children)}
function Pill({children,state}){return h("span",{className:"pill "+(state||"")},children)}
function Panel({title,actions,children}){return h("section",{className:"panel"},h("div",{className:"panelhead"},h("h2",null,title),h("div",{className:"row"},actions)),children)}
function Empty({children="No records."}){return h("div",{className:"empty"},children)}
function Table({columns,rows,actions,keyFor}){return rows.length?h("div",{className:"tablewrap"},h("table",null,h("thead",null,h("tr",null,columns.map(([name])=>h("th",{key:name},name)),actions&&h("th",null,"Actions"))),h("tbody",null,rows.map((row,i)=>h("tr",{key:keyFor?keyFor(row):row.id||i},columns.map(([name,render])=>h("td",{key:name},render(row))),actions&&h("td",null,h("div",{className:"actions"},actions(row)))))))):h(Empty,null)}
function Text({value}){return h("code",null,fmt(value))}
function State({value}){return h(Pill,{state:value==="running"||value==="ready"||value==="Enabled"?"good":value==="failed"||value==="Disabled"||value==="unavailable"?"bad":""},value)}
function PageHeading({title,description,actions}){return h("div",{className:"heading"},h("div",null,h("h1",null,title),description&&h("p",null,description)),h("div",{className:"actions"},actions))}
function field(name,label,type="text",extra={}){return {name,label,type,...extra}}
function FormDialog({spec,close,notify}){
 const start=Object.fromEntries((spec.fields||[]).map(f=>[f.name,f.value??(f.type==="checkbox"?false:"")]));
 const [values,setValues]=useState(start),[busy,setBusy]=useState(false),[error,setError]=useState("");
 const update=(name,v)=>setValues(old=>spec.update?spec.update(old,name,v):({...old,[name]:v}));
 const submit=async e=>{e.preventDefault();setBusy(true);setError("");try{const result=await spec.submit(values);close();if(spec.onResult)spec.onResult(result);else if(result?.token&&spec.onToken)spec.onToken(result.token);else if(result?.activation==="failed")notify("Desired revision saved; runtime activation failed.","error");else if(result?.message)notify(result.message,result.type||"success");else notify(spec.success||"Saved.","success");}catch(e){setError(e.message);}finally{setBusy(false)}};
 return h("div",{className:"overlay"},h("section",{className:"panel modal",role:"dialog","aria-modal":true,"aria-label":spec.title},h("div",{className:"heading"},h("h2",null,spec.title),h(Button,{onClick:close,disabled:busy},"Close")),spec.description&&h("p",{className:"muted"},spec.description),
 spec.content||h("form",{className:"form",onSubmit:submit},(spec.fields||[]).filter(f=>!f.show||f.show(values)).map(f=>f.render?h("div",{key:f.name,className:"form-section"},f.render(values,update)):h("label",{key:f.name,className:f.type==="checkbox"?"checklabel":""},f.type!=="checkbox"&&f.label,f.type==="select"?h("select",{"aria-label":f.label,value:values[f.name],required:f.required!==false,onChange:e=>update(f.name,e.target.value),disabled:f.disabled},(typeof f.options==="function"?f.options(values):f.options).map(o=>h("option",{key:o.value,value:o.value},o.label))):f.type==="textarea"?h("textarea",{"aria-label":f.label,value:values[f.name],required:f.required!==false,maxLength:f.maxLength,placeholder:f.placeholder,onChange:e=>update(f.name,e.target.value),autoComplete:"off",spellCheck:false,disabled:f.disabled}):f.type==="file"?h("input",{"aria-label":f.label,type:"file",required:f.required!==false,accept:f.accept,onChange:e=>update(f.name,e.target.files?.[0]||null),disabled:f.disabled}):h("input",{"aria-label":f.label,type:f.type,value:f.type==="checkbox"?undefined:values[f.name],checked:f.type==="checkbox"?values[f.name]:undefined,required:f.type!=="checkbox"&&f.required!==false,min:f.min,max:f.max,maxLength:f.maxLength,placeholder:f.placeholder,autoComplete:f.type==="password"?"new-password":"off",onChange:e=>update(f.name,f.type==="checkbox"?e.target.checked:e.target.value),disabled:f.disabled}),f.type==="checkbox"&&f.label)),
 error&&h("div",{role:"alert",className:"notice error"},error),h("div",{className:"modalfooter"},h(Button,{onClick:close,disabled:busy},"Cancel"),h(Button,{type:"submit",primary:!spec.danger,danger:spec.danger,disabled:busy},busy?"Working…":spec.confirm||"Save")))));
}
function useList(api,path,refresh,limit=50){
 const [data,setData]=useState({items:[],next:"",loading:true,error:""}), [page,setPage]=useState("");
 useEffect(()=>{let live=true;setPage("");setData({items:[],next:"",loading:true,error:""});api(path+(path.includes("?")?"&":"?")+"limit="+limit).then(r=>{if(live)setData({items:Array.isArray(r)?r:r.items||[],next:r.next_cursor||"",meta:r,loading:false,error:""})}).catch(e=>{if(live)setData({items:[],next:"",loading:false,error:e.message})});return()=>{live=false}},[api,path,refresh,limit]);
 const more=async()=>{const cursor=data.next;if(!cursor||data.loading||cursor===page)return;setPage(cursor);setData(d=>({...d,loading:true}));try{const r=await api(path+(path.includes("?")?"&":"?")+"limit="+limit+"&after="+encoded(cursor));setData(d=>({...d,items:[...d.items,...(r.items||[])],next:r.next_cursor||"",loading:false}))}catch(e){setPage("");setData(d=>({...d,loading:false,error:e.message}))}};
 return {...data,more};
}
function Listing({list,columns,actions,keyFor}){
 return h(React.Fragment,null,list.error&&h("div",{className:"notice error"},list.error),list.loading&&!list.items.length?h(Empty,null,"Loading…"):h(Table,{columns,rows:list.items,actions,keyFor}),list.next&&h(Button,{onClick:list.more,disabled:list.loading},"Load more"));
}
function parseObject(v){let data;try{data=JSON.parse(v)}catch{throw new Error("Enter valid JSON.")}return data}
function parseList(v){return v.split(/[,\n]/).map(v=>v.trim()).filter(Boolean)}
function number(v){const n=Number(v);if(!Number.isSafeInteger(n)||n<0)throw new Error("Enter a valid nonnegative integer.");return n}
function showJSON(open,title,data){open({title,content:h("pre",null,json(data))})}
function askConfirm(open,title,description,submit,danger=false){open({title,description,confirm:"Confirm",danger,submit})}
function Overview({api,refresh}){
 const [data,setData]=useState(null),[error,setError]=useState("");
 useEffect(()=>{let live=true;Promise.all([api("/system"),api("/fluxes"),api("/library"),api("/events")]).then(x=>{if(live)setData(x)}).catch(e=>{if(live)setError(e.message)});return()=>{live=false}},[api,refresh]);
 if(!data)return h("div",{className:"panel"},error||"Loading system status…");
 const [system,fluxes,library,events]=data;
 return h(React.Fragment,null,h(PageHeading,{title:"Overview",description:"Service hub and management status"}),h("div",{className:"grid"},[["Database",system.database,"SQLite and Vault readiness"],["Fluxes",fluxes.length,"Desired configurations"],["Running",fluxes.filter(x=>x.observed.state==="running").length,"Observed runtime state"],["Capabilities",library.filter(x=>x.available).length+" / "+library.length,"Available / catalog"]].map(([name,value,description])=>h("div",{className:"card",key:name},h("div",{className:"muted"},name),h("div",{className:"metric"},fmt(value)),h("div",{className:"small muted"},description)))),h(Panel,{title:"System"},h("dl",{className:"details"},h("dt",null,"Version"),h("dd",null,system.version),h("dt",null,"Management"),h("dd",null,h(State,{value:system.database})),h("dt",null,"Connection"),h("dd",null,system.connection||"Unknown"))),h(Panel,{title:"Recent lifecycle events"},h(Table,{columns:[["Time",r=>date(r.time||r.timestamp||r.occurred_at)],["Component",r=>r.component],["Target",r=>r.fluxId],["Action",r=>r.action],["Result",r=>r.success===undefined?"—":r.success?"Success":"Failed"]],rows:Array.isArray(events)?events.slice(-12).reverse():[]})));
}
function Library({api,refresh,canWrite,open,createDraft}){
 const list=useList(api,"/library",refresh);return h(React.Fragment,null,h(PageHeading,{title:"Flux library",description:"Available and planned service capabilities"}),h("div",{className:"grid"},list.items.map(c=>h("div",{className:"card",key:c.id},h("div",{className:"heading"},h("h3",null,c.name),h(Pill,{state:c.available?"good":""},c.available?"Available":"Planned")),h("p",{className:"muted small"},c.category+" · "+c.id),canWrite&&h("div",{className:"row",style:{marginTop:"12px"}},h(Button,{onClick:()=>createDraft(c.id)},"Create draft"))))),list.error&&h("div",{className:"notice error"},list.error));
}
const httpFluxType=type=>type==="http-proxy"||type==="api-relay";
const directFluxType=type=>type==="direct-handler"||type==="transform";
const directDraftDefaults=type=>type==="transform"?{mode:"process",methods:["POST"]}:{mode:"static",methods:["GET","HEAD"],static_format:"json",static_body:"{\"ok\":true}"};
function httpDraftDefaults(type){
 return {upstream_id:"",methods:type==="api-relay"?"POST":"GET, HEAD",path_mode:type==="api-relay"?"fixed":"preserve",upstream_path:"",query_mode:type==="api-relay"?"none":"preserve",query_allowlist:"",request_header_allowlist:"",response_header_allowlist:"",auth_mode:"none",auth_ref:"",auth_header:"",location_mode:"safe-relative",forwarded_headers:false,streaming:false,max_request_bytes:1048576,max_response_bytes:67108864,connect_timeout_seconds:5,response_header_timeout_seconds:15,request_idle_seconds:30,response_idle_seconds:60,max_duration_seconds:300,max_concurrent_requests:16};
}
function httpDraftValues(d){
 const values={...httpDraftDefaults(d.type),...(d.settings||{})};
 for(const key of ["methods","query_allowlist","request_header_allowlist","response_header_allowlist"])if(Array.isArray(values[key]))values[key]=values[key].join(", ");
 if(!values.upstream_id&&d.resourceRefs?.length===1)values.upstream_id=d.resourceRefs[0];
 return values;
}
const httpNumberFields=[
 ["max_request_bytes","Maximum request bytes",1,1099511627776],["max_response_bytes","Maximum response bytes",1,1099511627776],
 ["connect_timeout_seconds","Connect timeout (seconds)",1,60],["response_header_timeout_seconds","Response header timeout (seconds)",1,300],
 ["request_idle_seconds","Request idle timeout (seconds)",1,600],["response_idle_seconds","Response idle timeout (seconds)",1,600],
 ["max_duration_seconds","Maximum duration (seconds)",1,86400],["max_concurrent_requests","Concurrent requests",1,64]
];
function httpDraftDefinition(v){
 const settings={upstream_id:v.upstream_id.trim(),methods:parseList(v.methods).map(x=>x.toUpperCase()),path_mode:v.path_mode,query_mode:v.query_mode,auth_mode:v.auth_mode,location_mode:v.location_mode,forwarded_headers:!!v.forwarded_headers,streaming:!!v.streaming,request_header_allowlist:parseList(v.request_header_allowlist),response_header_allowlist:parseList(v.response_header_allowlist)};
 if(v.path_mode==="fixed"||v.path_mode==="replace-prefix")settings.upstream_path=v.upstream_path.trim();
 if(v.query_mode==="allowlist")settings.query_allowlist=parseList(v.query_allowlist);
 if(v.auth_mode!=="none")settings.auth_ref=v.auth_ref.trim();
 if(v.auth_mode==="api-key")settings.auth_header=v.auth_header.trim();
 for(const [key,label,min,max] of httpNumberFields){const n=number(v[key]);if(n<min||n>max)throw new Error(label+" must be between "+min+" and "+max+".");settings[key]=n}
 if(!settings.upstream_id||!settings.methods.length||settings.methods.some(m=>!["GET","HEAD","POST","PUT","PATCH","DELETE","OPTIONS"].includes(m))||new Set(settings.methods).size!==settings.methods.length)throw new Error("Select an upstream and unique allowed HTTP methods.");
 if(settings.auth_ref&&!/^vault:\/\/[a-z][a-z0-9-]{0,62}$/.test(settings.auth_ref))throw new Error("Enter a Vault reference such as vault://upstream-key.");
 return {runtime:"embedded",resourceRefs:[settings.upstream_id],secretRefs:settings.auth_ref?[settings.auth_ref]:[],policyRef:"",requestPipeline:"",responsePipeline:"",settings};
}
// CDN drafts use the same typed values and bounded reference lists as the API.
const cdnNumberFields=[
 ["max_response_bytes","Maximum response bytes",1,2**40,64*2**20],
 ["max_concurrent_requests","Maximum concurrent CDN requests",1,64,16],
 ["max_duration_seconds","Maximum delivery duration (seconds)",1,86400,300],
 ["response_idle_seconds","Response idle timeout (seconds)",1,600,60],
 ["connect_timeout_seconds","Origin connect timeout (seconds)",1,60,5],
 ["response_header_timeout_seconds","Origin header timeout (seconds)",1,300,15]
];
const cdnID=/^[a-z][a-z0-9-]{0,62}$/;
const cdnSourceKeys=["kind","resource_id","prefix","auth_mode","auth_ref","auth_header"];
const cdnKey=(i,k)=>"cdn_source_"+i+"_"+k;
function cdnDraftValues(d){
 const s=d.type==="cdn"?(d.settings||{}):{}, sources=Array.isArray(s.sources)?s.sources:[];
 const v={cdn_count:String(sources.length||1),cdn_cache:s.cache_policy_id||"",cdn_ranges:s.range_requests??true};
 for(const [key,,, ,fallback] of cdnNumberFields)v["cdn_"+key]=s[key]??fallback;
 for(let i=0;i<8;i++){const src=sources[i]||{};for(const k of cdnSourceKeys)v[cdnKey(i,k)]=src[k]??(k==="kind"?"local":k==="auth_mode"?"none":"")}
 return v;
}
function cdnDefinition(v){
 const count=number(v.cdn_count);if(count<1||count>8)throw new Error("Select one to eight ordered CDN sources.");
 const sources=[],resources=[],secrets=new Set();
 for(let i=0;i<count;i++){
  const val=k=>String(v[cdnKey(i,k)]||""),kind=val("kind"),resource_id=val("resource_id").trim(),prefix=val("prefix");
  if(!["local","mounted","remote"].includes(kind)||!cdnID.test(resource_id)||resources.includes(resource_id))throw new Error("Source "+(i+1)+": select a unique resource ID.");
  if(prefix&&(prefix.length>1023||prefix.split("/").some(p=>!p||p==="."||p===".."||!/^[A-Za-z0-9._~-]+$/.test(p))))throw new Error("Source "+(i+1)+": enter a canonical relative prefix without leading or trailing slash.");
  const src={kind,resource_id,...(prefix?{prefix}:{})};
  if(kind==="remote"){
   const mode=val("auth_mode");
   if(!["none","basic","bearer","api-key"].includes(mode))throw new Error("Select an origin authentication mode.");
   if(mode!=="none"){
    src.auth_mode=mode;src.auth_ref=val("auth_ref").trim();
    if(!/^vault:\/\/[a-z][a-z0-9-]{0,62}$/.test(src.auth_ref))throw new Error("Source "+(i+1)+": enter a Vault reference (not a secret value).");
    secrets.add(src.auth_ref);
    if(mode==="api-key"){src.auth_header=val("auth_header").trim();if(!src.auth_header)throw new Error("Enter the origin API key header name.")}
   }
  }
  sources.push(src);resources.push(resource_id);
 }
 const settings={sources,fallback_on_not_found:count>1,range_requests:!!v.cdn_ranges};
 const policy=String(v.cdn_cache||"").trim();
 if(policy){if(!cdnID.test(policy)||resources.includes(policy))throw new Error("Select a distinct cache policy ID.");settings.cache_policy_id=policy;resources.push(policy)}
 for(const [key,label,min,max] of cdnNumberFields){const n=number(v["cdn_"+key]);if(n<min||n>max)throw new Error(label+" must be between "+min+" and "+max+".");settings[key]=n}
 return {runtime:"embedded",resourceRefs:resources,secretRefs:[...secrets].sort(),policyRef:"",requestPipeline:"",responsePipeline:"",settings};
}
function cdnFields(d,records,registryOK){
 const v=cdnDraftValues(d),showCDN=x=>x.type==="cdn";
 const selector=(name,label,show,filter,blank)=>field(name,label,registryOK?"select":"text",{value:v[name],show,required:blank!=="No internal cache",...(registryOK?{options:x=>profileOptions(records,def=>filter(def,x),blank,x[name])}:{})});
 const fields=[field("cdn_count","Number of sources (ordered, fallback only on not found)","select",{value:v.cdn_count,options:options(...Array.from({length:8},(_,i)=>String(i+1))),show:showCDN})];
 for(let i=0;i<8;i++){
  const key=k=>cdnKey(i,k),label="Source "+(i+1),visible=x=>showCDN(x)&&Number(x.cdn_count)>i,remote=x=>visible(x)&&x[key("kind")]==="remote",auth=x=>remote(x)&&x[key("auth_mode")]!=="none";
  fields.push(field(key("heading"),label+" · "+(i===0?"Primary":"Fallback"),"section",{show:visible,render:(x,update)=>h("div",{className:"heading"},h("strong",null,label+" · "+(i===0?"Primary":"Fallback")),i>0&&h(Button,{onClick:()=>update("cdn_move",i)},"Move earlier"))}));
  fields.push(field(key("kind"),label+" type","select",{value:v[key("kind")],options:options("local","mounted","remote"),show:visible}),
   selector(key("resource_id"),label+" resource",visible,(def,x)=>x[key("kind")]==="remote"?def.kind==="upstream":def.kind==="storage"&&(def.storage?.backend||"local")===x[key("kind")],"Select resource"),
   field(key("prefix"),label+" relative prefix","text",{value:v[key("prefix")],show:visible,required:false,placeholder:"regional/maps",maxLength:1023}),
   field(key("auth_mode"),label+" origin authentication","select",{value:v[key("auth_mode")],show:remote,options:options("none","basic","bearer","api-key")}),
   field(key("auth_ref"),label+" Vault credential reference","text",{value:v[key("auth_ref")],show:auth,placeholder:"vault://origin-key"}),
   field(key("auth_header"),label+" API key header","text",{value:v[key("auth_header")],show:x=>remote(x)&&x[key("auth_mode")]==="api-key",placeholder:"X-API-Key"}));
 }
 fields.push(selector("cdn_cache","Cache policy",showCDN,def=>def.kind==="cache-policy","No internal cache"),
  field("cdn_ranges","Enable HTTP range requests","checkbox",{value:v.cdn_ranges,show:showCDN}),
  ...cdnNumberFields.map(([key,label,min,max])=>field("cdn_"+key,label,"number",{value:v["cdn_"+key],min,max,show:x=>showCDN(x)&&(!key.startsWith("connect_")&&!key.startsWith("response_header_")||Array.from({length:Number(x.cdn_count)},(_,i)=>x[cdnKey(i,"kind")]).includes("remote"))})));
 return fields;
}
function cdnDraftUpdate(previous,key,value){
 if(key==="cdn_move"){
  const i=Number(value);if(i<1||i>=Number(previous.cdn_count))return previous;
  const next={...previous};for(const k of cdnSourceKeys){next[cdnKey(i-1,k)]=previous[cdnKey(i,k)];next[cdnKey(i,k)]=previous[cdnKey(i-1,k)]}return next;
 }
 if(/^cdn_source_[0-7]_kind$/.test(key)&&previous[key]!==value){const i=Number(key.split("_")[2]);return {...previous,[key]:value,[cdnKey(i,"resource_id")]:"",[cdnKey(i,"auth_mode")]:"none",[cdnKey(i,"auth_ref")]:"",[cdnKey(i,"auth_header")]:""}}
 return {...previous,[key]:value};
}
async function draftSpec(type,old,base,api,open,notify,refresh,catalog){
 const d=old?.definition||{id:"",name:"",type:type||catalog[0]?.id||"http-proxy",enabled:false,runtime:"embedded",secretRefs:[],resourceRefs:[],policyRef:"",requestPipeline:"",responsePipeline:""};
 let workerGroups=[],workerGroupsOK=true;
 try{workerGroups=(await readWorkerGroups(api)).items}catch(e){if(e.status===401)return;workerGroupsOK=false}
 const types=[...new Set([d.type,...catalog.map(x=>x.id)])].map(x=>({value:x,label:catalog.find(c=>c.id===x)?.name||x}));
 const values=httpDraftValues(d);
 const httpOnly=v=>httpFluxType(v.type),directOnly=v=>directFluxType(v.type),other=v=>!httpOnly(v)&&!directOnly(v)&&v.type!=="cdn"&&!fileFluxType(v.type)&&!networkType(v.type);
 // Upstream references are selected from the existing resource registry.
 // Operators need connectivity read, not Vault read/write. Vault IDs remain
 // reference-only text inputs so no extra permissions or secret values leak.
 let upstreams=[],records=[],registryOK=true;
 if(types.some(x=>httpFluxType(x.value)||x.value==="cdn"||fileFluxType(x.value)||networkType(x.value))){
  try{
   let after="";for(let i=0;i<7;i++){const part=await api("/connectivity?limit=100"+(after?"&after="+encoded(after):""));records.push(...part.items);upstreams.push(...part.items.filter(r=>r.definition.kind==="upstream").map(r=>({value:r.definition.id,label:r.definition.name+" · "+r.definition.id})));if(!part.next_cursor)break;if(i===6||part.next_cursor===after)throw new Error("Resource registry changed.");after=part.next_cursor}
  }catch(e){if(e.status===401)return;registryOK=false;notify("Unable to list resources. Enter existing resource IDs directly.","error")}
 }
 if(values.upstream_id&&!upstreams.some(x=>x.value===values.upstream_id))upstreams.push({value:values.upstream_id,label:values.upstream_id+" (unavailable)"});
 let plans=[],plansOK=true;
 try{let after="";for(let i=0;i<7;i++){const part=await api("/pipelines?limit=100"+(after?"&after="+encoded(after):""));plans.push(...(part.items||[]));if(!part.next_cursor)break;if(i===6||part.next_cursor===after)throw new Error("Pipeline registry changed.");after=part.next_cursor}}catch(e){if(e.status===401)return;plansOK=false}
 const planField=(dir,label)=>{const key=dir+"Pipeline",pinned=d[key]||"",list=plans.filter(p=>p.definition.directions.includes(dir)||(dir==="request"&&p.definition.directions.includes("direct"))).map(p=>({value:p.definition.id,label:p.definition.name+" · "+p.definition.id+" (latest r"+p.revision+")"}));if(pinned&&!list.some(o=>o.value===pinned))list.push({value:pinned,label:pinned+" (existing pin)"});return field(key,label,plansOK?"select":"text",{value:pinned,required:false,show:v=>v.type!=="cdn"&&!fileFluxType(v.type)&&!networkType(v.type),...(plansOK?{options:[{value:"",label:"None"},...list]}:{})})};
 const dv={mode:"process",methods:"POST",static_format:"json",static_body:"",max_request_bytes:1048576,max_response_bytes:1048576,max_duration_seconds:30,request_idle_seconds:15,response_idle_seconds:15,max_concurrent_requests:8,...(directFluxType(d.type)?{...directDraftDefaults(d.type),...d.settings}:{})};if(Array.isArray(dv.methods))dv.methods=dv.methods.join(", ");
 const directField=(key,label,kind="text",extra={})=>field("direct_"+key,label,kind,{value:dv[key],show:directOnly,...extra});
 const directNums=[["max_request_bytes","Maximum direct request bytes",8388608],["max_response_bytes","Maximum direct response bytes",8388608],["max_duration_seconds","Direct maximum duration (seconds)",300],["request_idle_seconds","Direct request idle (seconds)",60],["response_idle_seconds","Direct response idle (seconds)",60],["max_concurrent_requests","Direct concurrency",64]];
 const typed=(key,label,kind="text",extra={})=>field(key,label,kind,{value:values[key],show:httpOnly,...extra});
 open({title:old?"Edit Flux draft":"Create Flux draft",description:"Drafts do not start services. CDN sources are tried in order, only falling back on not found. Use registered resources and optional granted Vault references; no filesystem or network probe occurs when saving.",
 update:(previous,key,value)=>{
 if(key==="type"&&value!==previous.type){const defaults=directDraftDefaults(value);return {...previous,...httpDraftDefaults(value),direct_mode:defaults.mode,direct_methods:defaults.methods.join(", "),direct_static_format:defaults.static_format||"json",direct_static_body:defaults.static_body||"",...(networkType(value)||networkType(previous.type)?{runtime:"embedded",workerGroupPin:"",net_listener_id:"",net_endpoint_id:"",net_destination_policy_id:"",net_tls_mode:"plain",net_allow_connect:false,net_allow_socks5:false}:{}),type:value}}
 if(["requestPipeline","responsePipeline"].includes(key)&&value!==previous[key])return {...previous,[key]:value,[key+"Revision"]:plans.find(p=>p.definition.id===value)?.revision||""};
 return cdnDraftUpdate(previous,key,value);
 },
 fields:[
 field("id","Flux ID","text",{value:d.id,disabled:!!d.id,maxLength:63}),field("name","Name","text",{value:d.name,maxLength:128}),field("type","Capability","select",{value:d.type,options:types}),field("enabled","Enable on activation","checkbox",{value:d.enabled}),
 ...cdnFields(d,records,registryOK),
 ...fileDraftFields(d,records,registryOK),
 ...networkDraftFields(d,records,registryOK),
 ...workerPlacementFields(d,workerGroups).map(f=>({...f,show:v=>!networkType(v.type)&&(!f.show||f.show(v))})),
 field("secretRefs","Vault references (comma-separated)","text",{value:(d.secretRefs||[]).join(", "),required:false,placeholder:"vault://upstream-key",show:other}),field("resourceRefs","Resource IDs","text",{value:(d.resourceRefs||[]).join(", "),required:false,show:other}),field("policyRef","Policy ID","text",{value:d.policyRef||"",required:false,show:other}),planField("request","Request or direct pipeline ID"),field("requestPipelineRevision","Request pipeline revision","number",{value:d.requestPipelineRevision||"",min:1,required:false,show:v=>v.type!=="cdn"&&!fileFluxType(v.type)&&!networkType(v.type)&&!!v.requestPipeline}),planField("response","Response pipeline ID"),field("responsePipelineRevision","Response pipeline revision","number",{value:d.responsePipelineRevision||"",min:1,required:false,show:v=>v.type!=="cdn"&&!fileFluxType(v.type)&&!networkType(v.type)&&!!v.responsePipeline}),
 directField("mode","Direct mode","select",{options:options("process","static")}),
 directField("methods","Direct allowed methods (comma-separated)"),
 directField("static_format","Static format","select",{options:options("json","text"),show:v=>directOnly(v)&&v.direct_mode==="static"}),
 directField("static_body","Static response body","textarea",{show:v=>directOnly(v)&&v.direct_mode==="static",maxLength:8192}),
 ...directNums.map(([k,l,max])=>directField(k,l,"number",{min:1,max})),
 typed("upstream_id","Upstream",registryOK?"select":"text",registryOK?{options:[{value:"",label:"Select an upstream resource"},...upstreams]}:{}),
 typed("methods","Allowed methods (comma-separated)","text",{placeholder:"GET, HEAD, POST"}),
 typed("path_mode","Path mapping","select",{options:options("preserve","strip-prefix","replace-prefix","fixed")}),
 typed("upstream_path","Upstream path","text",{placeholder:"/api",show:v=>httpOnly(v)&&["fixed","replace-prefix"].includes(v.path_mode)}),
 typed("query_mode","Query parameters","select",{options:options("preserve","none","allowlist")}),
 typed("query_allowlist","Allowed query names (comma-separated)","text",{show:v=>httpOnly(v)&&v.query_mode==="allowlist"}),
 typed("request_header_allowlist","Request header allowlist (empty = defaults)","text",{required:false}),
 typed("response_header_allowlist","Response header allowlist (empty = defaults)","text",{required:false}),
 typed("auth_mode","Upstream authentication","select",{options:options("none","basic","bearer","api-key")}),
 typed("auth_ref","Vault credential reference","text",{placeholder:"vault://upstream-key",show:v=>httpOnly(v)&&v.auth_mode!=="none"}),
 typed("auth_header","API key header name","text",{placeholder:"X-API-Key",show:v=>httpOnly(v)&&v.auth_mode==="api-key"}),
 typed("location_mode","Redirect Location handling","select",{options:options("safe-relative","strip","rewrite")}),
 typed("forwarded_headers","Send trusted forwarding headers","checkbox"),typed("streaming","Enable large payload streaming","checkbox"),
 ...httpNumberFields.map(([key,label,min,max])=>typed(key,label,"number",{min,max}))
 ],submit:async v=>{
  let definition={apiVersion:"conflux/v1alpha1",id:v.id,name:v.name,type:v.type,enabled:v.enabled};
  if(httpFluxType(v.type))Object.assign(definition,httpDraftDefinition(v));
  else if(directFluxType(v.type)){const settings={mode:v.direct_mode,methods:parseList(v.direct_methods).map(x=>x.toUpperCase())};if(settings.mode==="static"){settings.static_format=v.direct_static_format;settings.static_body=v.direct_static_body}for(const [k,l,max] of directNums){const n=number(v["direct_"+k]);if(n<1||n>max)throw new Error(l+" is out of range.");settings[k]=n}Object.assign(definition,{runtime:"embedded",resourceRefs:[],secretRefs:[],settings})}
  else if(v.type==="cdn")Object.assign(definition,cdnDefinition(v));
  else if(fileFluxType(v.type))Object.assign(definition,fileDraftDefinition(v));
  else if(networkType(v.type))Object.assign(definition,networkDraftDefinition(v,records,registryOK));
  else{Object.assign(definition,{runtime:v.runtime,secretRefs:parseList(v.secretRefs),resourceRefs:parseList(v.resourceRefs),policyRef:v.policyRef,requestPipeline:v.requestPipeline,responsePipeline:v.responsePipeline});if(d.settings&&v.type===d.type)definition.settings=d.settings}
  if(v.type!=="cdn"&&!fileFluxType(v.type)&&!networkType(v.type))for(const prefix of ["request","response"]){
   const idKey=prefix+"Pipeline",revKey=idKey+"Revision",id=(v[idKey]||"").trim();
   definition[idKey]=id;
   if(id&&v[revKey]!==""){const rev=number(v[revKey]);if(rev<1)throw new Error("Enter a positive pipeline revision.");definition[revKey]=rev}
   if(id&&(httpFluxType(v.type)||directFluxType(v.type))&&!definition[revKey])throw new Error("Pin an exact published pipeline revision.");
  }
  if(httpFluxType(v.type)||directFluxType(v.type)){if(definition.settings.streaming&&(definition.requestPipeline||definition.responsePipeline))throw new Error("Disable streaming before attaching pipelines.");definition.secretRefs=await pipelineFluxRefs(api,definition)}
  if(!networkType(v.type))applyWorkerPlacement(definition,v,workerGroups,workerGroupsOK);
  return api("/flux-drafts/"+encoded(v.id),"PUT",{definition,base_revision:base,expected_token:old?.token||""})
 }});
}
function byteCount(n){if(n==null)return "—";let x=Number(n),i=0;while(x>=1024&&i<4){x/=1024;i++}return x.toLocaleString(undefined,{maximumFractionDigits:i?2:0})+" "+["B","KiB","MiB","GiB","TiB"][i]}
function HTTPFluxMetricsContent({api,id,canWrite,open}){
 const [state,setState]=useState({data:null,error:""});
 useEffect(()=>{let live=true,timer;const sample=async()=>{if(!live)return;if(document.visibilityState!=="hidden"){try{const data=await api("/fluxes/"+encoded(id)+"/http-metrics");if(live)setState({data,error:""})}catch(e){if(live)setState(old=>({...old,error:e.message}))}}if(live)timer=setTimeout(sample,5000)};sample();return()=>{live=false;clearTimeout(timer)}},[api,id]);
 const d=state.data,m=d?.metrics,c=m?.counters;
 return h(React.Fragment,null,state.error&&h("div",{className:"notice error",role:"alert"},state.error),!d&&!state.error&&h(Empty,null,"Loading activity…"),d&&h(React.Fragment,null,
 h("p",{className:"muted small"},"Process-local counters reset with a replacement revision or restart. Sampled "+date(m.sampled_at)+"."),
 recordDetail(["Desired revision",fmt(d.desired_revision)],["Observed revision",fmt(m.observed_revision)],["Runtime",h(State,{value:m.state})]),
 m.observed_revision!==d.desired_revision&&h("div",{className:"notice"},"Observed revision differs from desired configuration."),
 !m.available?h(Empty,null,"No observed HTTP instance."):h(React.Fragment,null,
 h("div",{className:"grid http-metrics-grid"},[["Requests",c.requests],["Active / peak",fmt(c.active)+" / "+fmt(c.peak)],["Request body read",byteCount(c.request_bytes)],["Response body written",byteCount(c.response_bytes)]].map(([label,value])=>h("div",{className:"card",key:label},h("div",{className:"small muted"},label),h("div",{className:"metric"},fmt(value))))),
 recordDetail(["Completed",fmt(c.completed)],["Rejected",fmt(c.rejected)],["Aborted",fmt(c.aborted)],["Busy",fmt(c.busy)],["Timeouts",fmt(c.timeouts)],["Upload / download limits",fmt(c.request_limit)+" / "+fmt(c.response_limit)],["Upstream failures",fmt(c.upstream_failures)],["Forwarded 2xx / 3xx",fmt(c.response_2xx)+" / "+fmt(c.response_3xx)],["Forwarded 4xx / 5xx",fmt(c.response_4xx)+" / "+fmt(c.response_5xx)],["Mean completed/rejected/aborted duration",c.completed+c.rejected+c.aborted?Math.round(c.duration_milliseconds/(c.completed+c.rejected+c.aborted))+" ms":"—"],["Started",date(c.started_at)]),d.type==="cdn"&&recordDetail(["Cache hits",fmt(c.cache_hits)],["Cache misses",fmt(c.cache_misses)],["Cache stores",fmt(c.cache_stores)],["Cache bypasses",fmt(c.cache_bypasses)],["Range hits / fills",fmt(c.cache_range_hits)+" / "+fmt(c.cache_range_fills)],["Revalidations",fmt(c.cache_revalidations)],["Entries / pending",fmt(c.cache_entries)+" / "+fmt(c.cache_pending)],["Reserved bytes",byteCount(c.cache_reserved_bytes)],["Evictions / expirations",fmt(c.cache_evictions)+" / "+fmt(c.cache_expirations)],["Purges",fmt(c.cache_purges)],["Local publication invalidations",fmt(c.cache_local_invalidations)]),d.type==="cdn"&&c.cdn_sources?.length>0&&h("section",null,h("h3",null,"Source activity"),...c.cdn_sources.map((s,i)=>h("div",{className:"card",key:i},h("strong",null,s.resource_id+" · r"+s.revision+" · "+s.kind),recordDetail(["Attempts",fmt(s.attempts)],["Not found",fmt(s.misses)],["Completed",fmt(s.completed)],["Failed / rejected",fmt(s.failures)])))),canWrite&&d.type==="cdn"&&c.cache_enabled&&m.observed_revision===d.desired_revision&&h(Button,{danger:true,onClick:()=>askConfirm(open,"Purge CDN cache","Remove cached objects and fence pending fills for this Flux revision? A recent password confirmation is required; other Flux caches are unaffected.",()=>api("/fluxes/"+encoded(id)+"/cache/purge","POST",{expected_revision:d.desired_revision}),true)},"Purge cache"))));
}
function FluxHistoryContent({api,r,canWrite,open}){
 const list=useList(api,"/fluxes/"+encoded(r.id)+"/history",0);
 return h(Listing,{list,keyFor:v=>v.revision,columns:[["Revision",v=>v.revision],["Name",v=>v.definition.name],["Placement",v=>placementLabel(v.definition)],["Enabled",v=>String(v.definition.enabled)]],actions:canWrite?v=>h(Button,{onClick:()=>askConfirm(open,"Rollback Flux","Create a new revision from revision "+v.revision+"?",()=>api("/fluxes/"+encoded(r.id)+"/rollback","POST",{target_revision:v.revision,expected_revision:r.desiredRevision}))},"Restore"):undefined});
}
function Fluxes({api,refresh,canWrite,open,notify,run,catalog}){
 const active=useList(api,"/fluxes",refresh),drafts=useList(api,"/flux-drafts",refresh),workerRegistry=useWorkerGroups(api,refresh);
 const edit=async r=>{try{const d=await api("/flux-drafts/"+encoded(r.id));draftSpec(d.definition.type,d,d.base_revision,api,open,notify,refresh,catalog)}catch(e){if(e.status!==404){notify(e.message,"error");return}try{const rec=await api("/fluxes/"+encoded(r.id));draftSpec(rec.definition.type,{definition:rec.definition},rec.revision,api,open,notify,refresh,catalog)}catch(e){notify(e.message,"error")}}};
 const history=r=>open({title:"Revision history · "+r.id,content:h(FluxHistoryContent,{api,r,canWrite,open})});
 return h(React.Fragment,null,h(PageHeading,{title:"Fluxes",description:"Desired revisions, observed lifecycle and configuration drafts",actions:canWrite&&h(Button,{primary:true,onClick:()=>draftSpec("",null,0,api,open,notify,refresh,catalog)},"New draft")}),h(Panel,{title:"Desired services"},h(Listing,{list:active,columns:[["Flux",r=>h(React.Fragment,null,h("strong",null,r.name),h("div",{className:"muted small"},r.id))],["Type",r=>r.type],["Placement",r=>placementLabel(r)],["Desired",r=>"r"+r.desiredRevision+" · "+(r.enabled?"Enabled":"Disabled")],["Observed",r=>h(React.Fragment,null,h(State,{value:r.observed.state}),h("div",{className:"small muted"},"r"+r.observed.revision+(r.reconcileFailed?" · Failed to reconcile":"")))]],actions:r=>[h(Button,{key:"history",onClick:()=>history(r)},"History"),(httpFluxType(r.type)||directFluxType(r.type)||r.type==="cdn")&&h(Button,{key:"metrics",onClick:()=>open({title:"HTTP activity · "+r.id,content:h(HTTPFluxMetricsContent,{api,id:r.id,canWrite,open})})},"HTTP activity"),canWrite&&h(Button,{key:"edit",onClick:()=>edit(r)},"Edit draft"),canWrite&&h(Button,{key:"enable",onClick:()=>askConfirm(open,r.enabled?"Disable Flux":"Enable Flux","This creates a new desired revision.",()=>api("/fluxes/"+encoded(r.id)+"/enabled","POST",{enabled:!r.enabled,expected_revision:r.desiredRevision}))},r.enabled?"Disable":"Enable"),canWrite&&r.reconcileFailed&&h(Button,{key:"retry",onClick:()=>askConfirm(open,"Retry reconciliation","Reapply desired state as a new revision?",()=>api("/fluxes/"+encoded(r.id)+"/enabled","POST",{enabled:r.enabled,expected_revision:r.desiredRevision}))},"Retry")]})),h(Panel,{title:"Drafts"},h(Listing,{list:drafts,keyFor:r=>r.definition.id,columns:[["Flux",r=>r.definition.name],["ID",r=>r.definition.id],["Capability",r=>r.definition.type],["Placement",r=>h("div",null,placementLabel(r.definition),workerMode(r.definition.runtime)&&workerActivationReason(r.definition,workerRegistry.data)&&h("div",{className:"small muted"},workerActivationReason(r.definition,workerRegistry.data)))],["Base revision",r=>r.base_revision]],actions:canWrite?r=>{const path="/flux-drafts/"+encoded(r.definition.id);return [h(Button,{key:"edit",onClick:()=>draftSpec(r.definition.type,r,r.base_revision,api,open,notify,refresh,catalog)},"Edit"),h(Button,{key:"validate",onClick:()=>run(async()=>{const v=await api(path+"/validate","POST",{token:r.token});if(networkType(r.definition.type)){showNetworkValidation(open,r.definition,v);return}if(workerMode(r.definition.runtime)){showWorkerValidation(open,r.definition,v);return}if(r.definition.type==="cdn"){open({title:"CDN validation · "+r.definition.id,content:h(React.Fragment,null,h(Pill,{state:v.activatable?"good":"bad"},v.activatable?"Configuration is activatable.":v.configuration_valid?"Runtime activation unavailable":"Invalid configuration"),recordDetail(["Configuration valid",v.configuration_valid?"Yes":"No"],["Storage tested","No · use Resources → Check storage"],["Network tested","No · origin is not contacted"],["Cache policy revision",v.cache_revision||"None"]),Object.entries(v.source_revisions||{}).length>0&&recordDetail(...Object.entries(v.source_revisions).map(([id,rev])=>[id,"r"+rev]))) });return}if(fileFluxType(r.definition.type)){open({title:"File service validation · "+r.definition.id,content:h(React.Fragment,null,h(Pill,{state:v.activatable?"good":"bad"},v.activatable?"Configuration is activatable.":v.configuration_valid?"Runtime activation unavailable":"Invalid configuration"),recordDetail(["Configuration valid",v.configuration_valid?"Yes":"No"],["Share revision",v.share_revision||"—"],["Storage revision",v.storage_revision||"—"],["Storage tested","No · check file share status"],["Network tested","No · deployment approval and live bind are separate"]))});return}notify(v.valid?"Configuration is activatable.":v.configuration_valid?"Configuration valid; runtime activation is unavailable.":errorText.flux_not_activatable,v.valid||v.configuration_valid?"success":"error")},false)},"Validate"),h(Button,{key:"rebase",onClick:()=>run(async()=>{let latest=0;try{latest=(await api("/fluxes/"+encoded(r.definition.id))).revision}catch(e){if(e.status!==404)throw e}if(latest===r.base_revision){notify("Draft is already based on the latest revision.");return}draftSpec(r.definition.type,r,latest,api,open,notify,refresh,catalog)},false)},"Rebase"),h(Button,{key:"activate",primary:true,disabled:!!workerActivationReason(r.definition,workerRegistry.data),onClick:()=>{const confirm=()=>askConfirm(open,"Activate draft","Apply the saved draft to the current desired revision?",()=>api(path+"/activate","POST",{token:r.token}));if(workerMode(r.definition.runtime)||(networkType(r.definition.type)&&r.definition.enabled))run(async()=>{const v=await api(path+"/validate","POST",{token:r.token});if(!v.activatable){if(networkType(r.definition.type))showNetworkValidation(open,r.definition,v);else showWorkerValidation(open,r.definition,v);return}confirm()},false);else confirm()}},"Activate"),h(Button,{key:"delete",danger:true,onClick:()=>askConfirm(open,"Discard draft","Discard this draft without changing desired state?",()=>api(path,"DELETE",undefined,{"If-Match":r.token}),true)},"Discard")]}:undefined})));
}
function Users({api,refresh,open,role,notify}){
 const list=useList(api,"/users",refresh),roleList=useList(api,"/roles",refresh);
 const roleOptions=options(...(role==="administrator"?roles:["operator","viewer"]));
 const edit=r=>open({title:"Edit user · "+r.username,fields:[field("username","Username","text",{value:r.username}),...(role==="administrator"?[field("role","Role","select",{value:r.role,options:roleOptions})]:[]),field("enabled","Enabled","checkbox",{value:r.enabled})],submit:v=>api("/users/"+encoded(r.id),"PATCH",v)});
 const create=()=>open({title:"Create user",fields:[field("username","Username"),field("role","Role","select",{options:roleOptions,value:"viewer"}),field("password","Initial password","password",{maxLength:1024})],submit:v=>api("/users","POST",v)});
 const manageable=r=>role==="administrator"||["viewer","operator"].includes(r.role);
 return h(React.Fragment,null,h(PageHeading,{title:"Users & roles",description:"Human identities and predefined RBAC grants",actions:h(Button,{primary:true,onClick:create},"New user")}),h(Panel,{title:"Users"},h(Listing,{list,columns:[["Username",r=>r.username],["Role",r=>r.role],["Status",r=>h(State,{value:r.enabled?"Enabled":"Disabled"})],["Last login",r=>date(r.last_login)]],actions:r=>manageable(r)?[h(Button,{key:"edit",onClick:()=>edit(r)},"Edit"),h(Button,{key:"password",onClick:()=>open({title:"Reset password · "+r.username,description:"Existing sessions will be revoked.",fields:[field("new_password","New password","password")],submit:v=>api("/users/"+encoded(r.id)+"/password","POST",v)})},"Reset password"),h(Button,{key:"sessions",onClick:()=>askConfirm(open,"Revoke sessions","Sign out this user from all sessions?",()=>api("/users/"+encoded(r.id)+"/sessions","DELETE"),true)},"Revoke sessions")]:null})),h(Panel,{title:"Built-in roles"},h(Listing,{list:roleList,columns:[["Role",r=>r.name],["Permissions",r=>(r.permissions||[]).join(", ")]]})));
}
function Credentials({api,refresh,open,notify,client,onToken}){
 const path="/clients/"+encoded(client.id)+"/credentials",list=useList(api,path,refresh);
 const issue=()=>open({title:"Issue client credential",description:"The new bearer token will be shown once. Assigned client access policies determine permissions.",fields:[field("label","Label"),field("days","Lifetime (days)","number",{value:30,min:1,max:365})],submit:v=>api(path,"POST",{label:v.label,expires_in_seconds:number(v.days)*86400}),onToken});
 return h(Panel,{title:"Credentials · "+client.name,actions:h(Button,{primary:true,onClick:issue,disabled:!client.enabled},"Issue credential")},h(Listing,{list,columns:[["Label",r=>r.label],["ID",r=>h(Text,{value:r.id})],["Expires",r=>date(r.expires_at)],["Status",r=>h(Pill,{state:r.revoked_at||r.expires_at*1000<Date.now()?"bad":"good"},r.revoked_at?"Revoked":r.expires_at*1000<Date.now()?"Expired":"Active")]],actions:r=>!r.revoked_at?[h(Button,{key:"rotate",disabled:!client.enabled||r.expires_at*1000<Date.now(),onClick:()=>open({title:"Rotate credential",fields:[field("days","Lifetime (days)","number",{value:30,min:1,max:365}),field("revokePrevious","Revoke previous credential","checkbox",{value:true})],submit:v=>api(path+"/"+encoded(r.id)+"/rotate","POST",{expires_in_seconds:number(v.days)*86400,revoke_previous:v.revokePrevious}),onToken})},"Rotate"),h(Button,{key:"revoke",danger:true,onClick:()=>askConfirm(open,"Revoke credential","This token will no longer work.",()=>api(path+"/"+encoded(r.id),"DELETE"),true)},"Revoke")]:null}));
}
function Clients({api,refresh,open,notify}){
 const list=useList(api,"/clients",refresh),[selected,setSelected]=useState(""),[credentialType,setCredentialType]=useState("bearer");
 const selectedClient=list.items.find(x=>x.id===selected);
 const onToken=token=>open({title:"New client credential",content:h(React.Fragment,null,h("p",null,"Copy this token now. It cannot be retrieved later."),h("pre",{className:"token"},token),h(Button,{onClick:()=>navigator.clipboard?.writeText(token).then(()=>notify("Copied.","success")).catch(()=>notify("Select the token and copy manually.","error"))},"Copy token"))});
 const managePolicies=async client=>{try{const policies=await policyRows(api,"/policies");const assigned=new Set(client.policy_ids||[]);open({title:"Manage access policies · "+client.name,description:"Assignments are independent of credential issuance. Select a reusable policy to assign or remove.",fields:[field("operation","Operation","select",{value:"assign",options:options("assign","remove")}),field("policy","Access policy","select",{value:"",options:v=>[{value:"",label:"Select a policy"},...policies.filter(p=>v.operation==="assign"?!assigned.has(p.id):assigned.has(p.id)).map(p=>({value:p.id,label:p.name+(p.enabled?"":" (disabled)")}))]})],update:(v,k,value)=>k==="operation"?{...v,operation:value,policy:""}:{...v,[k]:value},submit:v=>api("/clients/"+encoded(client.id)+"/policies/"+encoded(v.policy),v.operation==="assign"?"PUT":"DELETE")})}catch(e){notify(e.message,"error")}};
 const edit=r=>open({title:r?"Edit client":"Create client",description:r?"Disabling a client revokes its existing credentials.":"New client identities are disabled by default.",fields:[...(!r?[field("id","Client ID")]:[]),field("name","Name","text",{value:r?.name||""}),field("description","Description","text",{value:r?.description||"",required:false}),...(r?[field("enabled","Enabled","checkbox",{value:r.enabled})]:[])],submit:v=>api(r?"/clients/"+encoded(r.id):"/clients",r?"PATCH":"POST",v)});
 return h(React.Fragment,null,h(PageHeading,{title:"Clients",description:"Machine identities, bearer credentials, certificates and SSH public keys",actions:h(Button,{primary:true,onClick:()=>edit(null)},"New client")}),h(Panel,{title:"Client identities"},h(Listing,{list,columns:[["Name",r=>r.name],["ID",r=>r.id],["Status",r=>h(State,{value:r.enabled?"Enabled":"Disabled"})],["Access policies",r=>(r.policy_ids||[]).join(", ")||"None"],["Last used",r=>date(r.last_used_at)]],actions:r=>[h(Button,{key:"edit",onClick:()=>edit(r)},"Edit"),h(Button,{key:"policies",onClick:()=>managePolicies(r)},"Manage policies"),h(Button,{key:"creds",onClick:()=>{setSelected(r.id);setCredentialType("bearer")}},"Credentials"),h(Button,{key:"certs",onClick:()=>{setSelected(r.id);setCredentialType("certificate")}},"Certificates"),h(Button,{key:"ssh",onClick:()=>{setSelected(r.id);setCredentialType("ssh")}},"SSH keys")]})),selectedClient&&(credentialType==="ssh"?h(SSHKeys,{key:selected,api,refresh,open,client:selectedClient}):credentialType==="certificate"?h(ClientCertificates,{key:selected,api,refresh,open,client:selectedClient}):h(Credentials,{key:selected,api,refresh,open,notify,client:selectedClient,onToken})));
}
// Bounded, explicit registry reads; never invent a resource or broaden a rule.
async function policyRows(api,path){
 let after="",rows=[];
 for(let page=0;page<20;page++){
  const result=await api(path+"?limit=100"+(after?"&after="+encoded(after):""));
  if(Array.isArray(result))return result;
  rows.push(...(result.items||[]));
  if(!result.next_cursor)return rows;
  if(result.next_cursor===after)throw Error("Resource registry changed. Refresh and retry.");
  after=result.next_cursor;
 }
 throw Error("Too many resources for this editor. Narrow the registry before editing.");
}
const policyHTTPMethods=["GET","HEAD","POST","PUT","PATCH","DELETE","OPTIONS","PROPFIND","MKCOL","MOVE"];
const policyConnectMethods=["TCP_CONNECT","PROXY_CONNECT","SOCKS5_CONNECT"];
function policyResourceActions(type){
 if(type==="tcp-proxy")return ["connect"];
 if(type==="udp-proxy")return [];
 if(type==="http-forward-proxy")return ["invoke","connect"];
 if(type==="cdn")return ["read"];
 if(["file-service","webdav","sftp"].includes(type))return ["read","write"];
 return ["read","write","invoke"];
}
function policyRuleEditor(rules,change,resources){
 const select=(label,value,choices,onChange)=>h("label",null,label,h("select",{"aria-label":label,value,onChange:e=>onChange(e.target.value),required:true},choices.map(x=>h("option",{key:x.value,value:x.value},x.label))));
 return h("div",{className:"form"},h("h3",null,"Access rules"),rules.map((rule,i)=>{
  const update=patch=>change(rules.map((r,j)=>i===j?{...r,...patch}:r));
  const resource=resources.find(r=>r.value===rule.resource);
  const choices=[{value:"",label:"Select a resource"},...resources.map(r=>({value:r.value,label:r.label}))];
  if(rule.resource&&!resource)choices.push({value:rule.resource,label:rule.resource+" (not currently listed)"});
  const actions=resource?.actions||[rule.action].filter(Boolean);
  const modeChoices=[{value:"",label:"Select permission"},...new Set([...actions,...(rule.action?[rule.action]:[])])].map(x=>typeof x==="string"?{value:x,label:x}:x);
  const methods=rule.action==="connect"?policyConnectMethods:policyHTTPMethods;
  return h("div",{className:"card form",key:i},h("div",{className:"panelhead"},h("strong",null,"Rule "+(i+1)),h(Button,{danger:true,disabled:rules.length===1,onClick:()=>change(rules.filter((_,j)=>i!==j))},"Remove rule")),
   select("Resource "+(i+1),rule.resource,choices,value=>update({resource:value,action:resources.find(r=>r.value===value)?.actions[0]||"",methods:[]})),
   select("Effect "+(i+1),rule.effect,options("allow","deny"),effect=>update({effect})),
   select("Permission "+(i+1),rule.action,modeChoices,action=>update({action,methods:[]})),
   h("details",{open:rule.action==="connect"||undefined},h("summary",null,"Method conditions"+(rule.methods?.length?" ("+rule.methods.length+")":" — all applicable")),
    h("div",{className:"pipeline-fields"},methods.map(method=>h("label",{key:method,className:"checklabel"},h("input",{type:"checkbox",checked:(rule.methods||[]).includes(method),onChange:e=>update({methods:e.target.checked?[...(rule.methods||[]),method]:(rule.methods||[]).filter(m=>m!==method)})}),method))),
    h("p",{className:"small muted"},"No selected methods matches applicable methods except SOCKS5 allow, which must be explicit.")));
 }),h(Button,{disabled:rules.length>=128,onClick:()=>change([...rules,{effect:"allow",resource:"",action:"",methods:[]}])},"Add rule"));
}
async function policyResources(api){
 const [fluxes,registry,targets,publications]=await Promise.all([policyRows(api,"/fluxes"),policyRows(api,"/connectivity"),policyRows(api,"/software/targets"),policyRows(api,"/software/publications")]);
 const out=["system","library","fluxes","events"].map(id=>({value:"management:"+id,label:"Management · "+id,actions:["read"]}));
 for(const r of fluxes){const d=r.definition||r;if(d.id&&policyResourceActions(d.type).length)out.push({value:"flux:"+d.id,label:"Flux · "+(d.name||d.id)+" ("+d.id+")",actions:policyResourceActions(d.type)})}
 for(const r of registry){const d=r.definition||r;if(d.id)out.push({value:"resource:"+d.id,label:"Resource · "+(d.name||d.id)+" ("+d.id+")",actions:["read","write","invoke"]})}
 for(const [rows,prefix,action] of [[targets,"software-target","invoke"],[publications,"software-publication","read"]])for(const r of rows){const d=r.definition||r;if(d.id)out.push({value:prefix+":"+d.id,label:prefix+" · "+(d.name||d.id),actions:[action]})}
 return out;
}
function Policies({api,refresh,open,notify}){
 const list=useList(api,"/policies",refresh);
 const edit=async r=>{try{const resources=await policyResources(api);open({title:r?"Edit policy":"New access policy",description:"Reusable policies are assigned from Clients. Deny overrides allow.",fields:[field("id","Policy ID","text",{value:r?.id||"",disabled:!!r,maxLength:63}),field("name","Name","text",{value:r?.name||""}),field("enabled","Enabled","checkbox",{value:r?.enabled??true}),field("rules","Access rules","custom",{value:r?.rules||[{effect:"allow",resource:"",action:"",methods:[]}],render:(v,update)=>policyRuleEditor(v.rules,rules=>update("rules",rules),resources)})],submit:v=>{if(v.rules.some(x=>!x.resource||!x.action))throw Error("Select a resource and permission for each rule.");return api("/policies/"+encoded(v.id),"PUT",{name:v.name,enabled:v.enabled,rules:v.rules,expected_revision:r?.revision||0})}})}catch(e){notify(e.message,"error")}};
 const simulate=async()=>{try{const resources=await policyResources(api),people=await policyRows(api,"/clients");open({title:"Simulate authorization",fields:[field("client_id","Client","select",{options:[{value:"",label:"Select client"},...people.map(c=>({value:c.id,label:c.name}))]}),field("credential_id","Credential ID (optional)","text",{required:false}),field("resource","Resource","select",{options:[{value:"",label:"Select resource"},...resources.map(r=>({value:r.value,label:r.label}))]}),field("action","Permission","select",{options:v=>options("",...(resources.find(r=>r.value===v.resource)?.actions||[]))}),field("method","Method or network selector","select",{value:"GET",options:v=>options(...(v.action==="connect"?policyConnectMethods:policyHTTPMethods))})],update:(v,k,value)=>k==="resource"?{...v,resource:value,action:resources.find(r=>r.value===value)?.actions[0]||"",method:resources.find(r=>r.value===value)?.actions[0]==="connect"?"TCP_CONNECT":"GET"}:k==="action"?{...v,action:value,method:value==="connect"?"TCP_CONNECT":"GET"}:{...v,[k]:value},submit:async v=>{const result=await api("/policies/simulate","POST",v);return {message:(result.allowed?"Allowed: ":"Denied: ")+result.reason+(result.credential_checked?" · Credential checked":" · Policy only"),type:result.allowed?"success":"error"}}})}catch(e){notify(e.message,"error")}};
 return h(React.Fragment,null,h(PageHeading,{title:"Access policies",description:"Reusable default-deny authorization rules",actions:[h(Button,{key:"sim",onClick:simulate},"Simulate"),h(Button,{key:"new",primary:true,onClick:()=>edit(null)},"New policy")]}),h(Panel,{title:"Policies"},h(Listing,{list,columns:[["Name",r=>r.name],["Assignments",r=>r.assigned_clients??0],["Status",r=>h(State,{value:r.enabled?"Enabled":"Disabled"})],["Revision",r=>r.revision],["Rules",r=>h("div",{className:"stacked-values"},(r.rules||[]).map((x,i)=>h("div",{key:i},h(Pill,{state:x.effect==="allow"?"good":"bad"},x.effect+" "+x.action)," "+x.resource,x.methods?.length&&h("div",{className:"small muted"},x.methods.join(", "))))) ]],actions:r=>[h(Button,{key:"edit",onClick:()=>edit(r)},"Edit"),h(Button,{key:"delete",danger:true,disabled:!!r.assigned_clients,onClick:()=>askConfirm(open,"Delete policy","The policy will be removed immediately.",()=>api("/policies/"+encoded(r.id)+"?expected_revision="+r.revision,"DELETE"),true)},"Delete")]})));
}
function CredentialLibrary({api,refresh,open,notify}){
 const clients=useList(api,"/clients",refresh);
 const [id,setID]=useState(""),[type,setType]=useState("bearer");
 const client=clients.items.find(c=>c.id===id);
 const onToken=token=>open({title:"New client credential",content:h(React.Fragment,null,h("p",null,"Copy this token now. It cannot be retrieved later."),h("pre",{className:"token"},token),h(Button,{onClick:()=>navigator.clipboard?.writeText(token)},"Copy token"))});
 return h(React.Fragment,null,h(PageHeading,{title:"Credentials",description:"Authentication material belongs to exactly one client."}),h(Panel,{title:"Client and credential type"},h("div",{className:"form"},h("label",null,"Client",h("select",{"aria-label":"Client",value:id,onChange:e=>setID(e.target.value)},h("option",{value:""},"Select client"),clients.items.map(c=>h("option",{key:c.id,value:c.id},c.name)))),clients.next&&h(Button,{onClick:clients.more},"Load more clients"),clients.error&&h("p",{className:"notice error"},clients.error),h("label",null,"Credential type",h("select",{"aria-label":"Credential type",value:type,onChange:e=>setType(e.target.value)},...options("bearer","certificate","ssh").map(o=>h("option",{key:o.value,value:o.value},o.label)))))),client&&(type==="bearer"?h(Credentials,{key:id,api,refresh,open,notify,client,onToken}):type==="certificate"?h(ClientCertificates,{key:id,api,refresh,open,client}):h(SSHKeys,{key:id,api,refresh,open,client})));
}
const vaultTypes=["mac-key","signing-key","verification-key","password","api-key","api-token","username-password","private-key","certificate","tls-keypair","encryption-key","generic","secret-json"];
function secretValue(type,value){return type==="username-password"||type==="secret-json"||type==="tls-keypair"?parseObject(value):pipelineKeyValue(type,value)}
function VaultDetails({api,refresh,open,record}){
 const path="/vault/"+encoded(record.id),versions=useList(api,path+"/versions",refresh),grants=useList(api,path+"/grants",refresh);
 return h(React.Fragment,null,h(Panel,{title:"Version history · "+record.id},h(Listing,{list:versions,keyFor:r=>r.version,columns:[["Version",r=>r.version],["Master key version",r=>r.key_version],["Created",r=>date(r.created_at)]]})),h(Panel,{title:"Flux grants · "+record.id,actions:h(Button,{primary:true,disabled:record.type==="tls-keypair",onClick:()=>open({title:"Grant Flux access",description:"The Flux must also declare this exact Vault reference.",fields:[field("flux","Flux ID")],submit:v=>api(path+"/grants/"+encoded(v.flux),"PUT")})},"Grant access")},h(Listing,{list:grants,keyFor:r=>r,columns:[["Flux ID",r=>r]],actions:r=>h(Button,{danger:true,onClick:()=>askConfirm(open,"Revoke grant","Remove this Flux's access to the secret?",()=>api(path+"/grants/"+encoded(r),"DELETE"),true)},"Revoke")})),pipelineKeyOps(record.type).length>0&&h(CryptoGrantDetails,{api,refresh,open,record}));
}
function Vault({api,refresh,open}){
 const list=useList(api,"/vault",refresh),[selected,setSelected]=useState(""),[status,setStatus]=useState(null);
 useEffect(()=>{let live=true;api("/vault/status").then(r=>{if(live)setStatus(r)}).catch(()=>{if(live)setStatus(null)});return()=>{live=false}},[api,refresh]);
 const create=()=>open({title:"Create Vault record",description:"Enter the secret value. For username-password or secret-json, enter JSON. Use the dedicated CA or TLS keypair import for PEM material. Supply canonical Base64 random AES key (32 bytes), MAC key (32–64 bytes), Ed25519 seed or public key (32 bytes) for payload cryptography.",fields:[field("id","Record ID"),field("name","Name"),field("type","Type","select",{value:"api-key",options:options(...vaultTypes.filter(t=>t!=="certificate"&&t!=="tls-keypair"))}),field("description","Description","text",{required:false}),field("tags","Tags (comma-separated)","text",{required:false}),field("value","Secret value","password"),field("expires","Expires (Unix seconds, optional)","number",{required:false,min:1})],submit:v=>api("/vault","POST",{id:v.id,name:v.name,type:v.type,description:v.description,tags:parseList(v.tags),value:secretValue(v.type,v.value),...(v.expires?{expires_at:number(v.expires)}:{})})});
 const edit=r=>open({title:"Edit Vault metadata",fields:[field("name","Name","text",{value:r.name}),field("description","Description","text",{value:r.description,required:false}),field("tags","Tags","text",{value:(r.tags||[]).join(", "),required:false}),field("enabled","Enabled","checkbox",{value:r.enabled}),field("expires","Expiration (Unix seconds; 0 clears)","number",{value:r.expires_at||0,min:0})],submit:v=>api("/vault/"+encoded(r.id),"PATCH",{name:v.name,description:v.description,tags:parseList(v.tags),enabled:v.enabled,...(number(v.expires)!==(r.expires_at||0)?{expires_at:number(v.expires)}:{}),expected_revision:r.revision})});
 const selectedRecord=list.items.find(r=>r.id===selected);
 return h(React.Fragment,null,h(PageHeading,{title:"Vault",description:"Encrypted, versioned records and explicit Flux grants",actions:[h(Button,{key:"new",primary:true,onClick:create},"New secret"),h(Button,{key:"ca",onClick:()=>tlsVaultEditor(api,open,"certificate")},"Import CA"),h(Button,{key:"pair",onClick:()=>tlsVaultEditor(api,open,"tls-keypair")},"Import TLS keypair"),h(Button,{key:"ssh",onClick:()=>sshHostKeyEditor(api,open)},"Import SSH host key")]}),h("div",{className:"grid"},h("div",{className:"card"},h("div",{className:"muted"},"Active master key"),h("div",{className:"metric"},status?.active_key_version??"—")),h("div",{className:"card"},h("div",{className:"muted"},"Retained key versions"),h("div",{className:"metric"},status?.key_versions??"—"))),h(Panel,{title:"Secret records"},h(Listing,{list,columns:[["Name",r=>r.name],["Reference",r=>h(Text,{value:"vault://"+r.id})],["Type",r=>r.type],["Status",r=>h(State,{value:r.enabled?"Enabled":"Disabled"})],["Version",r=>r.version],["Expires",r=>date(r.expires_at)]],actions:r=>[h(Button,{key:"edit",onClick:()=>edit(r)},"Edit metadata"),h(Button,{key:"rotate",onClick:()=>r.type==="ssh-host-key"?sshHostKeyEditor(api,open,r):r.type==="certificate"||r.type==="tls-keypair"?tlsVaultEditor(api,open,r.type,r):open({title:"Rotate secret · "+r.id,description:"The new value becomes the current Vault version. TLS profiles and cryptographic pipelines remain pinned until explicitly updated; existing grants are unchanged. Payload-key rotation blocks old pinned pipelines; migrate old ciphertext before rotation.",fields:[field("value","New secret value","password")],submit:v=>api("/vault/"+encoded(r.id)+"/rotate","POST",{value:secretValue(r.type,v.value),expected_revision:r.revision})})},"Rotate"),h(Button,{key:"details",onClick:()=>setSelected(r.id)},"Versions & grants"),h(Button,{key:"delete",danger:true,disabled:r.enabled,onClick:()=>askConfirm(open,"Delete secret","Delete this disabled record and its versions? References and grants block removal.",()=>api("/vault/"+encoded(r.id)+"?expected_revision="+r.revision,"DELETE"),true)},"Delete")]})),selectedRecord&&h(VaultDetails,{key:selected,api,refresh,open,record:selectedRecord}));
}
function Sessions({api,refresh,open,all,userID}){
 const list=useList(api,all?"/sessions":"/auth/sessions",refresh);
 return h(React.Fragment,null,h(PageHeading,{title:all?"Sessions":"My sessions",description:"Active authenticated sessions"}),h(Panel,{title:"Sessions"},h(Listing,{list,columns:[["Session ID",r=>h(Text,{value:r.id})],["User ID",r=>r.user_id],["Last active",r=>date(r.last_seen)],["Expires",r=>date(r.expires_at)]],actions:r=>h(Button,{danger:true,onClick:()=>askConfirm(open,"Revoke session","Sign this session out?",()=>api("/sessions/"+encoded(r.id),"DELETE"),true)},"Revoke")})));
}
function Audit({api,refresh}){
 const list=useList(api,"/audit",refresh);
 return h(React.Fragment,null,h(PageHeading,{title:"Audit log",description:"Security and configuration actions"}),h(Panel,{title:"Events"},h(Listing,{list,columns:[["Time",r=>date(r.occurred_at)],["Actor",r=>r.actor_kind+" · "+r.actor_id],["Action",r=>r.action],["Target",r=>r.target_id],["Outcome",r=>h(Pill,{state:r.outcome==="success"?"good":"bad"},r.outcome)]]})));
}
function Account({api,refresh,open,session,user}){
 return h(React.Fragment,null,h(PageHeading,{title:"My account",description:"Account and current session"}),h(Panel,{title:"Profile",actions:h(Button,{onClick:()=>open({title:"Change password",description:"Changing the password revokes existing sessions.",fields:[field("current_password","Current password","password"),field("new_password","New password","password")],submit:async v=>{await api("/auth/password","POST",v);location.reload()}})},"Change password")},h("dl",{className:"details"},h("dt",null,"Username"),h("dd",null,user.username),h("dt",null,"Role"),h("dd",null,user.role),h("dt",null,"Session expiry"),h("dd",null,date(session.expires_at)))),h(Sessions,{api,refresh,open,all:false,userID:user.id}));
}
function Login({signIn,message,api}){
 const [name,setName]=useState(""),[password,setPassword]=useState(""),[busy,setBusy]=useState(false),[error,setError]=useState("");
 const [available,setAvailable]=useState(false),[setup,setSetup]=useState(false),[token,setToken]=useState(""),[confirm,setConfirm]=useState("");
 const secure=location.protocol==="https:";
 useEffect(()=>{if(!secure)return;let live=true;const check=()=>api("/auth/setup").then(v=>{if(live)setAvailable(v.available===true)}).catch(()=>{});check();const timer=setInterval(check,15000);return()=>{live=false;clearInterval(timer)}},[api,secure]);
 const toggle=()=>{setSetup(!setup);setError("");setPassword("");setConfirm("");setToken("")};
 const submit=async e=>{
  e.preventDefault();setError("");
  if(setup&&password!==confirm){setError("Passwords do not match.");return}
  setBusy(true);const pwd=password,secret=token;setPassword("");setToken("");setConfirm("");
  try{
   if(setup){await api("/auth/setup","POST",{token:secret,username:name,password:pwd});setSetup(false);setAvailable(false);await signIn(name,pwd)}
   else await signIn(name,pwd);
  }catch(e){setError(setup?"Administrator setup failed. Verify your token and password requirements, or sign in if setup is already complete.":e.message)}
  finally{setBusy(false)}
 };
 return h("div",{className:"loginpage"},h("section",{className:"panel loginbox"},
  h("div",{className:"brand"},h("div",{className:"mark"},"C"),h("div",null,h("strong",null,"CONFLUX"),h("div",{className:"small muted"},"Service Hub"))),
  h("div",null,h("h1",null,setup?"Create administrator":"Sign in"),h("p",{className:"muted"},setup?"Use the one-time token generated on the server.":"Management console")),
  !secure?h("div",{className:"notice error"},"HTTPS is required. Configure management TLS and use the HTTPS address."):h("form",{className:"form",onSubmit:submit},
   setup&&h("label",null,"Setup token",h("input",{type:"password",value:token,required:true,maxLength:43,autoComplete:"off",onChange:e=>setToken(e.target.value)})),
   h("label",null,"Username",h("input",{value:name,autoComplete:"username",required:true,maxLength:64,onChange:e=>setName(e.target.value)})),
   h("label",null,"Password",h("input",{type:"password",value:password,required:true,maxLength:1024,autoComplete:setup?"new-password":"current-password",onChange:e=>setPassword(e.target.value)})),
   setup&&h("label",null,"Confirm password",h("input",{type:"password",value:confirm,required:true,maxLength:1024,autoComplete:"new-password",onChange:e=>setConfirm(e.target.value)})),
   h(Button,{type:"submit",primary:true,disabled:busy},busy?"Please wait…":setup?"Create administrator":"Sign in")),
  error||message?h("div",{className:"notice error",role:"alert"},error||message):null,
  secure&&(available||setup)&&h(Button,{type:"button",disabled:busy,onClick:toggle},setup?"Back to sign in":"First-time administrator setup"),
  !available&&!setup&&h("p",{className:"small muted"},"First installation? Generate a setup token or provision the administrator locally.")));
}
// This capability is advertised by the independent broker. Core and updater
// versions are not coupled, so never infer support from the web build version.
function Updates({api,refresh,open}){
 const [state,setState]=useState(null),[error,setError]=useState(""),[loading,setLoading]=useState(true),[posting,setPosting]=useState(false);
 const sequence=useRef({epoch:0,posting:false});
 useEffect(()=>{let live=true,busy=false;const fetchStatus=async()=>{
  if(busy||sequence.current.posting)return;busy=true;const epoch=sequence.current.epoch;
  try{const s=await api("/updates");if(live&&epoch===sequence.current.epoch){setState(s);setError("")}}
  catch(e){if(live&&epoch===sequence.current.epoch)setError(e.message)}
  finally{busy=false;if(live)setLoading(false)}
 };fetchStatus();const timer=setInterval(fetchStatus,3000);return()=>{live=false;clearInterval(timer)}},[api,refresh]);
 const mutate=async request=>{
  if(sequence.current.posting)throw new Error("An update request is already in progress.");
  sequence.current.posting=true;sequence.current.epoch++;setPosting(true);
  try{const s=await api("/updates","POST",request);setState(s);setError("");return s}
  catch(e){setError(e.message);throw e}
  finally{sequence.current.posting=false;setPosting(false)}
 };
 const action=async(name,version,planID)=>{
  await mutate({action:name,...(version?{version}:{}),...(planID?{plan_id:planID}:{})});
  return {message:"Update request accepted. Monitor the progress below."}
 };
 const candidate=state?.candidate,job=state?.job,tx=state?.transaction,replacement=state?.updater_replacement,updaterCandidate=state?.updater_candidate,combined=state?.combined;
 const replacing=!!replacement&&!["committed","rolled-back","failed"].includes(replacement.phase);
 const corePending=!!tx&&!["committed","rolled-back"].includes(tx.phase);
 const combining=!!combined&&!combined.finished;
 const working=posting||(!!job?.started&&!job.finished)||replacing||combining||corePending;
 const blocked=working||!!error||!state?.key_ready;
 const planned=state?.channel==="stable"&&state?.component_plan_protocol===1,plan=planned?state.plan:null;
 const planCurrent=!!plan&&plan.core_from===state.current&&plan.updater_from===state.updater_version&&(plan.supervisor_from||"")===(state.supervisor_version||"");
 const canRecommended=planCurrent&&state.plan_installable===true&&(plan.upgrade_core||plan.upgrade_updater);
 const independentCore=!plan&&!!candidate&&candidate.version!==state?.current&&candidate.compatibility!=="incompatible";
 const independentUpdater=!plan&&!!updaterCandidate&&updaterCandidate.version!==state?.updater_version;
 const canCore=independentCore||(planCurrent&&plan.upgrade_core&&["ready","migration-required"].includes(plan.core_status)&&candidate?.version===plan.core_version&&candidate?.digest===plan.manifest_digest);
 const canUpdater=independentUpdater||(planCurrent&&plan.upgrade_updater&&updaterCandidate?.version===plan.updater_version&&updaterCandidate?.release===plan.release&&updaterCandidate?.digest===plan.manifest_digest);
 const settings=()=>open({title:"Update preferences",description:"Automatic installation is off by default. Scheduled installation remains Core-only, stable and same-schema; updater replacement and schema migrations require manual confirmation. Scheduled checks run every 24 hours.",fields:[field("channel","Release channel","select",{value:state.channel,options:options("stable","development")}),field("automatic","Automatic updates","select",{value:state.automatic,options:options("disabled","check","install")})],submit:async v=>{if(v.channel==="development"&&v.automatic==="install")throw new Error("Automatic installation is available only for stable releases.");await mutate({action:"settings",...v});return {message:"Update preferences saved."}}});
 const coreWarning="Conflux will restart. The updater backs up the stopped database, validates the signed migration on an isolated copy, and verifies readiness. A failure after a schema-changing release may have written requires local recovery; preserve your Vault key backup.";
 const updaterWarning="Only the updater control service restarts. Core and SQLite remain online. The supervisor verifies the signed candidate and retains the previous updater.";
 const coreOnly=()=>askConfirm(open,"Install Core "+candidate.version,coreWarning+" Updater and supervisor versions will remain unchanged.",()=>action("install",candidate.version),true);
 const updaterOnly=()=>askConfirm(open,"Install updater "+updaterCandidate.version,updaterWarning+" Core and supervisor versions remain unchanged. Scheduled automatic installation will be disabled until re-enabled.",()=>action("install-updater",updaterCandidate.version),true);
 const stageCore=()=>askConfirm(open,"Download and stage "+candidate.version,"Verify the signed package and stage Core without stopping Conflux.",()=>action("stage",candidate.version));
 const summary=p=>[p.upgrade_updater&&"Updater "+p.updater_from+" → "+p.updater_version,p.upgrade_core&&"Core + Migrator "+p.core_from+" → "+p.core_version].filter(Boolean).join("; ");
 const recommended=()=>askConfirm(open,"Install recommended update",summary(plan)+". "+(plan.upgrade_updater&&plan.upgrade_core?"Updater is replaced and verified first. Core activation will not start unless replacement commits. ":"")+(plan.upgrade_core?coreWarning+" Database schema "+plan.source_schema+" → "+plan.target_schema+". ":"")+(plan.upgrade_updater?"Updater replacement disables scheduled automatic installation until re-enabled. ":"")+"Supervisor is never replaced from the UI.",()=>action("install-plan",plan.release,plan.id),true);
 const coreLabel=plan?({ready:"Update available","migration-required":"Migration required","requires-updater":"New updater required",incompatible:"Incompatible",current:"Current",older:"Installed is newer"}[plan.core_status]||"Check again"):"Not checked";
 const componentRows=[
  {name:"Core + Migrator",installed:state?.current||"Unknown",available:plan?.core_version||candidate?.version||"—",status:!plan&&candidate?(candidate.compatibility==="incompatible"?"Incompatible":"Independently checked"):coreLabel,tone:plan?.core_status==="incompatible"?"bad":plan?.upgrade_core&&plan.core_status!=="requires-updater"?"good":""},
  {name:"Updater",installed:state?.updater_version||"Unknown",available:plan?.updater_version||updaterCandidate?.version||"—",status:plan?(plan.upgrade_updater?"Update available":plan.updater_version===state.updater_version?"Current":"No newer signed version"):updaterCandidate?"Independently checked":"Not checked",tone:plan?.upgrade_updater?"good":""},
  {name:"Supervisor",installed:state?.supervisor_version||plan?.supervisor_from||"Unknown",available:plan?.supervisor_version||"—",status:plan?.supervisor_manual?"Local installer required":plan?.supervisor_version?"Local maintenance only":"Not checked",tone:""},
  {name:"Database schema",installed:fmt(plan?.source_schema),available:fmt(plan?.target_schema),status:plan?(plan.source_schema===plan.target_schema?"Unchanged":!plan.upgrade_core?"Not selected":plan.core_status==="incompatible"?"Incompatible":"Migration required"):"Not checked",tone:plan?.core_status==="incompatible"?"bad":""}
 ];
 const check=()=>askConfirm(open,"Check for updates",planned?"Verify the latest stable signed release and compare independent component versions.":"Verify the latest signed Core release in the selected channel.",()=>action(planned?"check-plan":"check"));
 return h(React.Fragment,null,h(PageHeading,{title:"Update Manager",description:"Verify signed releases and update Conflux components",actions:state&&h(Button,{onClick:settings,disabled:working||!!error},"Preferences")}),
 error&&h("div",{role:"alert",className:"notice error"},error,state&&" Status will retry automatically. Do not resubmit an update while its outcome is unknown."),
 !state?h(Panel,{title:"Updater"},h(Empty,null,loading?"Loading update status…":"Control service unavailable. Install and start the independent updater on the host.")):
 h(React.Fragment,null,
 h(Panel,{title:"Release status",actions:h(Button,{primary:true,disabled:blocked,onClick:check},"Check for updates")},
 h("dl",{className:"details"},h("dt",null,"Installed Core"),h("dd",null,state.current||"Unknown"),h("dt",null,"Channel"),h("dd",null,state.channel),h("dt",null,"Trusted signing key"),h("dd",null,h(Pill,{state:state.key_ready?"good":"bad"},state.key_ready?"Ready":"Not provisioned")),h("dt",null,state.update_protocol?"Updater protocol / migration protocol":"Updater supported schema"),h("dd",null,state.update_protocol?`${state.update_protocol} / ${state.migration_protocol}`:state.supported_schema),h("dt",null,"Last check"),h("dd",null,date(state.last_check)),h("dt",null,"Automatic Core updates"),h("dd",null,state.automatic),h("dt",null,"Next scheduled check"),h("dd",null,date(state.next_check)))),
 planned?h(React.Fragment,null,
 h(Panel,{title:"Component versions"},h(Table,{rows:componentRows,keyFor:r=>r.name,columns:[["Component",r=>r.name],["Installed",r=>h(Text,{value:r.installed})],["Available",r=>h(Text,{value:r.available})],["Status",r=>h(Pill,{state:r.tone},r.status)]]}),
 plan?.supervisor_manual&&h("p",{className:"notice update-note"},"Supervisor version differs or its installed identity is unknown. Use the verified local installer to maintain it. No UI update replaces the supervisor."),
 !plan&&!combining&&h("p",{className:"muted update-note"},"Check for updates to discover a signed component plan."),
 plan&&!planCurrent&&h("p",{className:"notice update-note"},"Installed versions have changed. Check for updates again before installing.")),
 h(Panel,{title:"Recommended update",actions:canRecommended&&h(Button,{primary:true,disabled:blocked,onClick:recommended},"Install recommended update")},
 plan&&planCurrent?h("div",{className:"update-choice"},
 h("h3",null,canRecommended?summary(plan):!plan.upgrade_core&&!plan.upgrade_updater?"Core and Updater are up to date":"Recommended update unavailable"),
 h("p",{className:"muted"},canRecommended?(plan.upgrade_core&&plan.upgrade_updater?"Updater first, then Core + Migrator.":plan.upgrade_core?"Core + Migrator only. Updater remains unchanged.":"Updater only. Core remains online.")+" Supervisor remains unchanged.":plan.core_status==="incompatible"?"Core is incompatible with the current database or protocol. Use only eligible independent operations.":!plan.upgrade_core&&!plan.upgrade_updater?"No newer eligible Core or Updater in this signed release.":"Check for updates or review the independent options.")):h(Empty,null,combining?"Approved plan is in progress; see progress below.":"No current verified component plan.")),
 h(Panel,{title:"Advanced update options"},
 h("div",{className:"update-options"},
 h("div",{className:"update-choice"},h("h3",null,"Core + Migrator only"),h("p",{className:"muted"},plan?.core_status==="requires-updater"?"Install the required updater first or use the recommended update.":"Leave independent updater and supervisor unchanged."),canCore&&state.staged===candidate?.version&&h("p",{className:"small muted"},"Package staged."),h("div",{className:"row"},h(Button,{disabled:blocked,onClick:()=>askConfirm(open,"Check Core only","Verify the latest stable signed Core release separately; no updater replacement is selected.",()=>action("check"))},"Check Core only"),h(Button,{disabled:blocked||!canCore,onClick:stageCore},"Download & stage"),h(Button,{disabled:blocked||!canCore,onClick:coreOnly},"Install Core only"))),
 h("div",{className:"update-choice"},h("h3",null,"Updater only"),h("p",{className:"muted"},"Replace the independent updater without stopping Core."),h("div",{className:"row"},h(Button,{disabled:blocked,onClick:()=>askConfirm(open,"Check updater only","Verify the latest stable signed updater release separately.",()=>action("check-updater"))},"Check updater only"),h(Button,{disabled:blocked||!canUpdater,onClick:updaterOnly},"Install updater only"))),
 h("div",{className:"update-choice"},h("h3",null,"Supervisor"),h("p",{className:"muted"},"Local signed installer required. Supervisor replacement is not available through the UI."))))):
 h(React.Fragment,null,
 h(Panel,{title:"Core release"},
 state.component_plan_protocol!==1&&h("p",{className:"notice update-note"},"This updater does not support combined plans. The independent Core and updater controls remain available; upgrade the updater to enable recommended updates."),
 state.channel==="development"&&h("p",{className:"muted update-note"},"Development channel uses manual Core-only updates. Switch to stable for a recommended component plan."),
 h("dl",{className:"details"},h("dt",null,"Available Core"),h("dd",null,candidate?.version||"No verified newer release")),
 candidate&&h("div",{className:"row"},h(Button,{disabled:blocked||candidate.compatibility==="incompatible",onClick:stageCore},"Download & stage"),h(Button,{primary:true,disabled:blocked||candidate.compatibility==="incompatible",onClick:coreOnly},"Install now")),
 candidate&&h("p",{className:"muted small"},"Target database schema: "+candidate.schema+(candidate.compatibility?" · "+candidate.compatibility:"")+(candidate.minimum_source_schema?" · Minimum source schema: "+candidate.minimum_source_schema:"")+(state.staged===candidate.version?" · Package staged":""))),
 state.channel==="stable"&&state.replacement_protocol&&h(Panel,{title:"Independent updater",actions:h(Button,{disabled:blocked,onClick:()=>askConfirm(open,"Check updater","Verify the latest stable signed updater release.",()=>action("check-updater"))},"Check updater")},
 h("dl",{className:"details"},h("dt",null,"Installed updater"),h("dd",null,state.updater_version),h("dt",null,"Available updater"),h("dd",null,updaterCandidate?.version||"No verified newer updater")),
 updaterCandidate&&h(Button,{primary:true,disabled:blocked,onClick:updaterOnly},"Install updater"))),
 candidate?.notes&&(!planned||!plan||planCurrent&&candidate.digest===plan.manifest_digest)&&h(Panel,{title:"Release notes"},h("pre",null,candidate.notes)),
 h(Panel,{title:"Progress"},combined&&h("div",{className:"update-progress","aria-live":"polite"},
 h("h3",null,"Combined update"),h("p",{className:"muted"},summary(combined.plan)),
 h("dl",{className:"details"},h("dt",null,"Combined phase"),h("dd",null,h(State,{value:combined.phase})),h("dt",null,"Started"),h("dd",null,date(combined.started)),h("dt",null,"Finished"),h("dd",null,date(combined.finished))),
 combining&&h("p",{className:"notice update-note"},combined.phase==="handoff"?"Waiting for the supervisor to commit the updater replacement. Status may temporarily disconnect.":"The approved operation is in progress. Do not resubmit it."),
 combined.error&&combined.error!==job?.error&&h("p",{className:"notice error"},combined.error)),
 job?.started?h("dl",{className:"details"},h("dt",null,"Action"),h("dd",null,job.action),h("dt",null,"Phase"),h("dd",null,h(State,{value:job.phase})),h("dt",null,"Started"),h("dd",null,date(job.started)),h("dt",null,"Finished"),h("dd",null,date(job.finished)),job.error&&h("dt",null,"Result"),job.error&&h("dd",null,job.error)):h(Empty,null,"No update requested."),
 replacement&&h("p",{className:"update-note"},"Updater replacement: "+replacement.previous+" → "+replacement.next+" · "+replacement.phase),
 replacement?.error&&h("p",{className:"notice error"},replacement.error),
 tx&&h("p",{className:"update-note"},"Core transaction: "+tx.previous+" → "+tx.next+" · "+tx.phase),
 (corePending||replacement?.phase==="manual-recovery")&&h("p",{className:"notice error"},"Pending recovery requires local inspection. Do not initiate another update.")),
 h(Panel,{title:"Update history"},h(Table,{rows:[...(tx?[tx]:[]),...(state.history||[])],columns:[["Previous",r=>r.previous],["Target",r=>r.next],["Schema",r=>fmt(r.previous_schema)+" → "+fmt(r.next_schema)],["Status",r=>h(State,{value:r.phase})]]}))));
}

function App(){
 const [identity,setIdentity]=useState(null),[initial,setInitial]=useState(true),[page,setPage]=useState("overview"),[refresh,setRefresh]=useState(0),[notice,setNotice]=useState(null),[modal,setModal]=useState(null),[catalog,setCatalog]=useState([]);
 const csrf=useRef(""),generation=useRef(0);
 const notify=React.useCallback((text,type="success")=>setNotice({text,type}),[]);
 const reset=React.useCallback(()=>{generation.current++;csrf.current="";setIdentity(null);setModal(null);setCatalog([]);setPage("overview")},[]);
 const api=React.useCallback(async(path,method="GET",body,headers={},exact=false)=>{
  const authGeneration=generation.current;
  const r=await fetch(ROOT+path,{method,cache:"no-store",credentials:"same-origin",headers:{...(method!=="GET"?{"X-CSRF-Token":csrf.current}:{}),...(body!==undefined?{"Content-Type":"application/json"}:{}),...headers},...(body!==undefined?{body:body instanceof Blob?body:body instanceof PipelineJSONBody?body.text:JSON.stringify(body)}:{})});
  if(r.status===204)return null;
  let data;try{const raw=await r.text();data=exact&&r.ok?pipelineParseExact(raw):JSON.parse(raw)}catch{throw new Error("Management returned an invalid response.")}
  if(!r.ok){if(r.status===401&&path!=="/auth/login"&&authGeneration===generation.current){reset();notify("Session ended. Sign in again.","error")}throw new APIError(r.status,data.error?.code||"unknown_error")}
  return data;
 },[reset,notify]);
 const me=React.useCallback(async()=>{const i=await api("/auth/me");csrf.current=i.csrf_token;setIdentity(i)},[api]);
 useEffect(()=>{if(location.protocol!=="https:"){setInitial(false);return}me().catch(e=>{if(e.status!==401)notify(e.message,"error");else setNotice(null)}).finally(()=>setInitial(false))},[me,notify]);
 useEffect(()=>{if(!identity)return;let live=true;api("/library").then(v=>{if(live)setCatalog(v)}).catch(()=>{});return()=>{live=false}},[api,identity?.user.id,refresh]);
 const signIn=async(username,password)=>{await api("/auth/login","POST",{username,password});await me();setNotice(null);setRefresh(v=>v+1)};
 const run=async(action,refreshAfter=true)=>{try{await action();if(refreshAfter)setRefresh(v=>v+1)}catch(e){notify(e.message,"error")}};
 const role=identity?.user.role,admin=role==="administrator",sec=admin||role==="security-administrator",canWrite=admin||role==="operator",canReadConnectivity=sec||role==="operator";
 const launch=spec=>setModal({...spec,sequence:Date.now()+Math.random()});
 const close=()=>{setModal(null);setRefresh(v=>v+1)};
 const props={api,refresh,open:launch,notify,run,role,canWrite,catalog,user:identity?.user,session:identity?.session};
 const createDraft=type=>draftSpec(type,null,0,api,launch,notify,refresh,catalog);
 if(initial)return h("main",{className:"loading"},"Connecting to Conflux…");
 if(!identity)return h(Login,{signIn,message:notice?.text,api});
 const groups=[["Workspace",[["overview","Overview"],["fluxes","Fluxes"],["worker-groups","Worker groups"],["pipelines","Pipelines"],["library","Flux library"]]],["Orchestration",[["blueprints","Blueprints"],["blueprint-deployments","Deployments & reconciliation"],...(stage12ReadGit(role)?[["git-repositories","Git repositories"]]:[]),["topology","Topology & placement"],["remote-agents","Remote agents"]]],["Connectivity",canReadConnectivity?[["resources","Resources"],["file-services","File services"],["network-services","Network services"],["listeners","Listeners"],["routes","Routes"],["certificates","Certificates & trust"],["connectivity-diagnostics","Connectivity diagnostics"]]:[]],["Security",sec?[["users","Users & roles"],["clients","Clients"],["credentials","Credentials"],["policies","Access policies"],["certificate-manager","Certificate manager"],...(admin?[["certificate-authorities","Certificate authorities"],["certificate-requests","Certificate requests"]]:[]),["vault","Vault"],["sessions","Sessions"],["audit","Audit log"]]:[]],["Software",[["software","Software management"]]],["Administration",[["operations","Operations"],...(admin?[["updates","Update Manager"]]:[])]],["Personal",[["account","My account"]]]];
 const pages={operations:Operations,blueprints:Stage12Blueprints,"blueprint-deployments":Stage12Deployments,"git-repositories":Stage12Git,topology:Stage12Topology,"remote-agents":Stage12Agents,software:SoftwareManagement,updates:Updates,overview:Overview,fluxes:Fluxes,"worker-groups":WorkerGroups,pipelines:Pipelines,library:Library,resources:ConnectivityResources,"file-services":FileServices,"network-services":NetworkServices,listeners:ConnectivityListeners,routes:ConnectivityRoutes,certificates:ConnectivityCertificates,"connectivity-diagnostics":ConnectivityDiagnostics,users:Users,clients:Clients,credentials:CredentialLibrary,policies:Policies,"certificate-manager":CertificateManager,"certificate-authorities":CertificateAuthorities,"certificate-requests":CertificateRequests,vault:Vault,sessions:Sessions,audit:Audit,account:Account};
 const allowed=groups.flatMap(g=>g[1].map(x=>x[0]));const current=allowed.includes(page)?page:"overview";const Page=pages[current];
 return h("div",{className:"shell"},h("aside",{className:"sidebar"},h("div",{className:"brand"},h("div",{className:"mark"},"C"),h("div",null,h("strong",null,"CONFLUX"),h("div",{className:"small muted"},"Service Hub"))),groups.filter(g=>g[1].length).map(([label,items])=>h("nav",{key:label,className:"navgroup","aria-label":label},h("div",{className:"navlabel"},label),items.map(([id,label])=>h("button",{key:id,type:"button",className:id===current?"active":"",onClick:()=>{setPage(id);setNotice(null);setRefresh(v=>v+1)}},label)))),h("div",{className:"sidebarfooter"},"Management plane")),h("div",{className:"layout"},h("header",{className:"topbar"},h("div",{className:"identity"},h("div",{className:"avatar"},identity.user.username.charAt(0).toUpperCase()),h("div",null,h("strong",null,identity.user.username),h("span",{className:"small muted"},role))),h("div",{className:"actions"},h(Button,{onClick:()=>launch({title:"Re-authenticate",description:"Confirm your password to authorize sensitive actions for the next five minutes.",fields:[field("password","Password","password")],submit:v=>api("/auth/reauthenticate","POST",v),success:"Password confirmed."})},"Re-authenticate"),h(Button,{onClick:()=>{setRefresh(v=>v+1);run(me,false)}},"Refresh"),h(Button,{onClick:()=>run(async()=>{await api("/auth/logout","POST");reset();setNotice(null)},false)},"Sign out"))),h("main",{className:"main"},notice&&h("div",{className:"notice "+notice.type,role:"status"},notice.text,h(Button,{onClick:()=>setNotice(null)},"Dismiss")),h(Page,{...props,key:current,all:true,createDraft,navigate:id=>{if(allowed.includes(id)){setPage(id);setNotice(null);setRefresh(v=>v+1)}}}))),modal&&h(FormDialog,{key:modal.sequence,spec:modal,close,notify}));
}
ReactDOM.createRoot(document.getElementById("root")).render(h(App));
