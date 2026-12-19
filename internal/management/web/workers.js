"use strict";
const workerMode=r=>r==="shared-worker"||r==="dedicated-worker";
const workerCandidate=t=>["http-proxy","api-relay","direct-handler","transform","cdn"].includes(t);
const workerIDValid=v=>/^[a-z][a-z0-9-]{0,62}$/.test(v);
const workerPin=(id,rev)=>id&&rev?id+"@"+rev:"";
function placementLabel(d){
 const mode=d.runtime||"embedded";
 return mode==="shared-worker"?"Shared · "+(d.workerGroup||"unassigned")+(d.workerGroupRevision?" @r"+d.workerGroupRevision:""):mode==="dedicated-worker"?"Dedicated":mode==="embedded"?"Embedded":mode;
}
function workerGroupConfig(v){
 const n=(v,min,max,label)=>{if(String(v).trim()==="")throw Error(label+" is required.");const x=Number(v);if(!Number.isSafeInteger(x)||x<min||x>max)throw Error(label+" is out of range.");return x};
 const id=String(v.id||""),name=String(v.name||"").trim();
 if(!workerIDValid(id)||!name||new TextEncoder().encode(name).length>128)throw Error("Enter a valid group ID and name.");
 const memory=n(v.memory_bytes,0,64*2**30,"Memory limit");
 if(memory!==0&&memory<64*2**20)throw Error("Memory limit must be zero or at least 64 MiB.");
 return {id,name,enabled:!!v.enabled,max_fluxes:n(v.max_fluxes,1,64,"Flux capacity"),memory_bytes:memory,cpu_quota_percent:n(v.cpu_quota_percent,0,6400,"CPU quota")};
}
function workerGroupOptions(records,current){
 const opts=[{value:"",label:"Select a group revision"}];
 for(const {definition:g,revision:r} of records){
  if(!Number.isSafeInteger(r)||r<1||!workerIDValid(g.id))continue;
  opts.push({value:workerPin(g.id,r),label:g.name+" · "+g.id+" @r"+r+(!g.enabled?" (disabled)":g.memory_bytes||g.cpu_quota_percent?" (limits not enforced)":"")});
 }
 if(current&&!opts.some(o=>o.value===current))opts.push({value:current,label:current+" (stale or unavailable — explicitly repin)"});
 return opts;
}
function workerPlacementFields(d,records){
 const mode=d.runtime||"embedded",pin=workerPin(d.workerGroup,d.workerGroupRevision);
 return [
 field("runtime","Runtime","select",{value:mode,options:v=>{
  const available=workerCandidate(v.type)?["embedded","shared-worker","dedicated-worker"]:fileFluxType(v.type)?["embedded"]:["embedded","external"];
  return [...new Set([...available,v.runtime])].filter(Boolean).map(m=>({value:m,label:m+(available.includes(m)?"":" (incompatible — change explicitly)")}));
 }}),
 field("workerGroupPin","Worker group revision","select",{value:pin,options:v=>workerGroupOptions(records,v.workerGroupPin),show:v=>v.runtime==="shared-worker"}),
 field("workerPlacementNote","Worker placement information","text",{show:v=>workerMode(v.runtime),render:()=>h("p",{className:"muted small"},"Only dependency-free static Direct Handler execution is supported with deployment opt-in. Other candidate drafts are configuration-only. Group changes require explicit repinning.")})
 ];
}
function applyWorkerPlacement(def,v,records,registryOK){
 const mode=v.runtime||"embedded";
 if(workerMode(mode)&&!workerCandidate(def.type))throw Error("This capability requires embedded execution. Change Runtime explicitly.");
 if(!workerMode(mode)&&mode!=="embedded"&&(workerCandidate(def.type)||fileFluxType(def.type)||mode!=="external"))throw Error("Choose a compatible runtime.");
 def.runtime=mode;delete def.workerGroup;delete def.workerGroupRevision;
 if(mode==="shared-worker"){
  if(!registryOK)throw Error("Worker group registry unavailable. Reopen the draft after refreshing.");
  const selected=records.find(r=>Number.isSafeInteger(r.revision)&&r.revision>0&&workerPin(r.definition.id,r.revision)===v.workerGroupPin);
  if(!selected)throw Error("Select the current worker group revision explicitly.");
  def.workerGroup=selected.definition.id;def.workerGroupRevision=selected.revision;
 }
 return def;
}
function workerActivationReason(d,registry){
 if(!workerMode(d.runtime))return "";
 if(!registry)return "Worker group status is unavailable.";
 if(d.type!=="direct-handler"||d.settings?.mode!=="static"||d.resourceRefs?.length||d.secretRefs?.length||d.policyRef||d.requestPipeline||d.responsePipeline)return "Only dependency-free static Direct Handler execution is available.";
 if(d.runtime==="shared-worker"){
  const r=(registry.items||[]).find(r=>r.definition.id===d.workerGroup&&r.revision===d.workerGroupRevision);
  if(!r)return "Worker group pin is stale or missing.";
  if(!r.definition.enabled)return "Worker group is disabled.";
  if(r.definition.memory_bytes||r.definition.cpu_quota_percent)return "Configured resource limits are not enforced yet.";
 }
 if(!registry.execution_available)return "Worker execution is unavailable in this deployment.";
 return "";
}
async function readWorkerGroups(api){
 const r=await api("/worker-groups?limit=100");
 if(!Array.isArray(r.items)||r.items.length>32||r.next_cursor)throw Error("Worker group registry changed or is unavailable.");
 return r;
}
function useWorkerGroups(api,refresh){
 const [state,setState]=useState({data:null,error:"",loading:true});
 useEffect(()=>{let live=true;setState({data:null,error:"",loading:true});readWorkerGroups(api).then(data=>{if(live)setState({data,error:"",loading:false})}).catch(e=>{if(live)setState({data:null,error:e.message,loading:false})});return()=>{live=false}},[api,refresh]);
 return state;
}
function useWorkerDiagnostics(api,refresh){
 const [state,setState]=useState({data:null,error:"",loading:true});
 useEffect(()=>{
  let live=true,timer;setState({data:null,error:"",loading:true});
  const sample=async()=>{if(!live)return;if(document.visibilityState!=="hidden"){try{const data=await api("/worker-diagnostics");if(live)setState({data,error:"",loading:false})}catch(e){if(live)setState(old=>({...old,error:e.message,loading:false}))}}if(live)timer=setTimeout(sample,5000)};
  sample();return()=>{live=false;clearTimeout(timer)};
 },[api,refresh]);
 return state;
}
function workerGroupDetail(g){
 return recordDetail(["Group",g.id],["Name",g.name],["Enabled",g.enabled?"Yes":"No"],["Flux capacity",g.max_fluxes],["Memory limit",g.memory_bytes?byteCount(g.memory_bytes):"Unset"],["CPU quota",g.cpu_quota_percent?g.cpu_quota_percent+"%":"Unset"]);
}
function editWorkerGroup(api,open,record){
 const d=record?.definition||{id:"",name:"",enabled:false,max_fluxes:8,memory_bytes:0,cpu_quota_percent:0};
 open({title:record?"Edit worker group":"New worker group",description:record?"Every edit creates a new revision and invalidates previous group pins. Repin affected Flux drafts explicitly. Resource limits are not enforced yet.":"Group metadata does not launch processes. Nonzero resource limits prevent worker activation until enforcement is available.",
 fields:[field("id","Worker group ID","text",{value:d.id,disabled:!!record,maxLength:63}),field("name","Group name","text",{value:d.name,maxLength:128}),field("enabled","Enable group","checkbox",{value:d.enabled}),field("max_fluxes","Maximum Fluxes","number",{value:d.max_fluxes,min:1,max:64}),field("memory_bytes","Memory limit (bytes, 0 = unset)","number",{value:d.memory_bytes,min:0,max:64*2**30}),field("cpu_quota_percent","CPU quota (percent, 0 = unset)","number",{value:d.cpu_quota_percent,min:0,max:6400})],
 submit:v=>{const definition=workerGroupConfig(v);if(record&&!Number.isSafeInteger(record.revision))throw Error("Revision cannot be safely represented.");return api("/worker-groups/"+encoded(definition.id),"PUT",{definition,expected_revision:record?.revision||0})},success:"Worker group revision saved."});
}
function workerGroupHistory(api,open,r){
 open({title:"Worker group revision · "+r.definition.id,fields:[field("revision","Revision","number",{value:r.revision,min:1,max:Number.MAX_SAFE_INTEGER})],confirm:"View revision",submit:v=>{const rev=number(v.revision);if(rev<1)throw Error("Enter a positive revision.");return api("/worker-groups/"+encoded(r.definition.id)+"/revisions/"+rev)},onResult:rec=>open({title:"Worker group · r"+rec.revision,content:workerGroupDetail(rec.definition)})});
}
function WorkerGroups({api,refresh,open,role,canWrite,catalog,notify}){
 const registry=useWorkerGroups(api,refresh),sample=useWorkerDiagnostics(api,refresh),d=sample.data,groups=registry.data?.items||[],admin=role==="administrator";
 return h(React.Fragment,null,h(PageHeading,{title:"Worker groups",description:"Shared execution configuration and independent process status",actions:admin&&h(Button,{primary:true,disabled:registry.loading||!!registry.error||groups.length>=32,onClick:()=>editWorkerGroup(api,open,null)},"New worker group")}),
 registry.error&&h("div",{className:"notice error",role:"alert"},registry.error),
 h(Panel,{title:"Execution availability",actions:canWrite&&h(Button,{onClick:()=>draftSpec("direct-handler",null,0,api,open,notify,refresh,catalog)},"New Direct Handler draft")},registry.loading?h(Empty,null,"Loading worker groups…"):h(React.Fragment,null,h(Pill,{state:registry.data?.execution_available?"good":""},registry.data?.execution_available?"Worker execution available":"Worker execution unavailable"),h("p",{className:"muted small"},"Only dependency-free static Direct Handler worker execution is supported. Core owns TLS, Vault, CDN caches and file transfers. Resource limits are metadata, not enforced limits."))),
 h(Panel,{title:"Desired groups"},h(Table,{rows:groups,keyFor:r=>r.definition.id,columns:[["Group",r=>definitionName(r)],["Revision",r=>"r"+r.revision],["Desired",r=>h(State,{value:r.definition.enabled?"Enabled":"Disabled"})],["Capacity",r=>r.definition.max_fluxes],["Memory / CPU limits",r=>[r.definition.memory_bytes?byteCount(r.definition.memory_bytes):"Unset",r.definition.cpu_quota_percent?r.definition.cpu_quota_percent+"%":"Unset"].join(" / ")],["Activation",r=>!r.definition.enabled?"Disabled":r.definition.memory_bytes||r.definition.cpu_quota_percent?"Limits not enforced":registry.data?.execution_available?"Eligible group":"Deployment opt-in required"]],actions:r=>[h(Button,{key:"rev",onClick:()=>workerGroupHistory(api,open,r)},"Revision lookup"),admin&&h(Button,{key:"edit",onClick:()=>editWorkerGroup(api,open,r)},"Edit")]})),
 h(Panel,{title:"Worker processes",actions:d&&h("span",{className:"small muted"},(sample.error?"Last successful sample ":"Sampled ")+date(d.sampled_at))},sample.error&&h("div",{className:"notice error",role:"alert"},sample.error),!d?h(Empty,null,sample.loading?"Loading worker diagnostics…":"Worker diagnostics unavailable."):h(React.Fragment,null,recordDetail(["Supervisor",d.supervisor_configured?(d.execution_available?"Available":"Unavailable"):"Not configured"],["Tracked processes",(d.workers||[]).length+" / "+d.max_processes],["OS resource limits",d.resource_limits_enforced?"Enforced":"Not enforced"]),h(Table,{rows:d.workers||[],keyFor:r=>r.plan.worker_id,columns:[["Process",r=>h("div",null,h(Text,{value:r.plan.worker_id}),h("div",{className:"small muted"},r.plan.mode+(r.plan.group_id?" · "+r.plan.group_id+" @r"+r.plan.group_revision:"")))],["State",r=>h("div",null,h(State,{value:r.state}),h("div",{className:"small muted"},r.code))],["PID",r=>fmt(r.pid)],["Assignments",r=>h("div",{className:"stacked-values"},r.plan.assignments.map(a=>h("span",{key:a.flux_id},a.flux_id+" @r"+a.revision)))],["Started / ended",r=>h("div",{className:"stacked-values"},h("span",null,date(r.started_at)),h("span",null,date(r.ended_at)))]]}))),
 d&&h(Panel,{title:"Worker recovery"},d.reconcile_busy?h("p",{className:"muted small"},"Reconciliation in progress; retries and reconciliation counters are not sampled."):h(React.Fragment,null,recordDetail(["Attempts / errors",d.reconcile_attempts+" / "+d.reconcile_errors],["Last attempt",date(d.last_reconcile_attempt)],["Last successful pass",date(d.last_reconcile_success)]),h(Table,{rows:d.retries||[],keyFor:r=>r.plan.worker_id,columns:[["Worker",r=>r.plan.worker_id],["Retry at",r=>date(r.retry_at)],["Backoff (seconds)",r=>r.delay_seconds]]}))),
 d&&h(Panel,{title:"Worker dispatch activity"},recordDetail(["Attempts",fmt(d.dispatch.attempts)],["Active",fmt(d.dispatch.active)],["Completed",fmt(d.dispatch.completed)],["Failed",fmt(d.dispatch.failed)],["Aborted after commitment",fmt(d.dispatch.aborted)]),h("p",{className:"small muted"},"Process-local IPC exchange counters reset with Core. Completed exchanges do not indicate HTTP application success.")));
}
function showWorkerValidation(open,d,v){
 const label=v.activatable?"Configuration is activatable.":v.configuration_valid?"Runtime activation unavailable":"Invalid configuration";
 open({title:"Worker validation · "+d.id,content:h(React.Fragment,null,h(Pill,{state:v.activatable?"good":"bad"},label),recordDetail(["Placement",placementLabel(d)],["Configuration valid",v.configuration_valid?"Yes":"No"],["Execution available",v.execution_available?"Yes":"No"],["Executable contract",v.supported_execution?"Supported":"Metadata only"],["Storage / network tested","No"],["Result",v.code||"—"]))});
}
