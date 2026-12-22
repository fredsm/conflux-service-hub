"use strict";
// Read-only operations console. All data comes from existing protected APIs.
const opsComponents=[["core","Core"],["state_disk","State disk"],["fluxes","Fluxes"],["embedded_http","Embedded HTTP"],["listeners","Listeners"],["workers","Workers"],["agents","Remote agents"],["transfers","File transfers"],["processing","Processing"],["software","Software acquisition"]];
const opsNum=n=>typeof n==="number"&&Number.isFinite(n)&&n>=0?(Number.isSafeInteger(n)?n.toLocaleString():n.toLocaleString(undefined,{maximumFractionDigits:2})):"Unavailable";
function opsBytes(n){
 if(typeof n!=="number"||!Number.isFinite(n)||n<0)return "Unavailable";
 const units=["B","KiB","MiB","GiB","TiB"];let i=0;while(n>=1024&&i<units.length-1){n/=1024;i++}
 return n.toLocaleString(undefined,{maximumFractionDigits:1})+" "+units[i];
}
function opsStatus(value){
 const states={ready:"Ready",degraded:"Degraded",unavailable:"Unavailable",unknown:"Unknown",disabled:"Disabled"};
 return h(Pill,{state:value==="ready"?"good":value==="degraded"||value==="unavailable"?"bad":""},states[value]||"Unknown");
}
function opsPairs(rows){return h("dl",{className:"details ops-details"},rows.map(([name,value])=>h(React.Fragment,{key:name},h("dt",null,name),h("dd",null,value))))}
function opsCard(name,value,detail){return h("div",{className:"card",key:name},h("div",{className:"muted"},name),h("div",{className:"metric"},value),h("div",{className:"small muted"},detail))}
const opsReady=x=>x&&typeof x.ready==="number"&&typeof x.enabled==="number"?opsNum(x.ready)+" / "+opsNum(x.enabled):"Unavailable";
function Operations({api,refresh,role,navigate}){
 const [version,setVersion]=useState(0),[state,setState]=useState({loading:true,data:null,error:""});
 useEffect(()=>{let live=true;setState({loading:true,data:null,error:""});api("/observability").then(data=>{if(live)setState({loading:false,data,error:""})}).catch(e=>{if(live)setState({loading:false,data:null,error:e.message})});return()=>{live=false}},[api,refresh,version]);
 const d=state.data,p=d?.process||{},disk=d?.state_disk,db=d?.database||{},layout=d?.database_layout,net=d?.listeners?.network_resources,listen=d?.listeners,http=d?.embedded_http,worker=d?.workers,agent=d?.agents,admit=d?.management_admission;
 const layoutSize=layout&&Number.isSafeInteger(layout.pages)&&Number.isSafeInteger(layout.page_bytes)?layout.pages*layout.page_bytes:null;
 return h(React.Fragment,null,
  h(PageHeading,{title:"Operations",description:"Live health, resource use, diagnostic history and maintenance guidance",actions:h(Button,{onClick:()=>setVersion(v=>v+1),disabled:state.loading},"Refresh health")}),
  state.loading&&h(Panel,{title:"Platform health"},h(Empty,null,"Loading health snapshot...")),
  state.error&&h("div",{className:"notice error",role:"alert"},"Health snapshot unavailable: "+state.error),
  d&&h(React.Fragment,null,
   h("section",{className:"panel ops-status"},h("div",null,h("h2",null,"Platform health"),h("p",{className:"muted small"},"Sampled "+date(d.sampled_at)+"; process counters reset on restart.")),opsStatus(d.health)),
   h("div",{className:"grid ops-grid"},
    opsCard("Ready Fluxes",opsReady(d.fluxes),"Observed / enabled"),
    opsCard("Ready listeners",opsReady(listen?.services),"Observed / enabled"),
    opsCard("Core resident memory",opsBytes(p.rss_bytes),"Process RSS, not total LXC memory"),
    opsCard("State disk available",opsBytes(disk?.available_bytes),disk?"Reserve "+opsBytes(disk.reserve_bytes):"Filesystem data unavailable")),
   h(Panel,{title:"Component health"},h("div",{className:"ops-components"},opsComponents.map(([key,label])=>h("div",{className:"ops-component",key},h("strong",null,label),opsStatus(d.components?.[key]))))),
   h("div",{className:"ops-panels"},
    h(Panel,{title:"Core resources"},opsPairs([["CPU (% of one core)",p.cpu_percent_one_core==null?"Collect another sample":opsNum(p.cpu_percent_one_core)+"%"],["Go heap",opsBytes(p.go_heap_objects_bytes)],["Go runtime memory",opsBytes(p.go_runtime_memory_bytes)],["Goroutines",opsNum(p.goroutines)],["Go scheduling processors",opsNum(p.gomaxprocs)],["GC cycles",opsNum(p.gc_cycles)],["Processing reserved",opsBytes(d.processing?.reserved_bytes)],["Processing limit",opsBytes(d.processing?.limit_bytes)]])),
    h(Panel,{title:"Database and storage"},opsPairs([["Database pages",opsNum(layout?.pages)],["Free pages",opsNum(layout?.free_pages)],["Page size",opsBytes(layout?.page_bytes)],["Estimated database size",opsBytes(layoutSize)],["Open connections",opsNum(db.open)],["In use",opsNum(db.in_use)],["Connection waits",opsNum(db.wait_count)],["Total wait time",db.wait_milliseconds==null?"Unavailable":opsNum(db.wait_milliseconds)+" ms"],["State disk",disk?(disk.low?"Low space":"Within reserve"):"Unavailable"],["Total state disk",opsBytes(disk?.total_bytes)]])),
    h(Panel,{title:"Network and HTTP activity"},opsPairs([["Listener requests",opsNum(listen?.requests)],["Listener active connections",opsNum(listen?.active_connections)],["Denied requests",opsNum(listen?.denied)],["Active network sessions",opsNum(net?.active_sessions)],["Peak sessions",opsNum(net?.peak_sessions)],["Session limit",opsNum(net?.limits?.sessions)],["Reserved network buffers",opsBytes(net?.reserved_buffer_bytes)],["Embedded HTTP requests",opsNum(http?.requests)],["HTTP active",opsNum(http?.active)],["HTTP response bytes",opsBytes(http?.response_bytes)]])),
    h(Panel,{title:"Workers and remote agents"},opsPairs([["Worker processes",opsNum(worker?.processes)],["Ready workers",opsNum(worker?.ready)],["Failed workers",opsNum(worker?.failed)],["Pending retries",opsNum(worker?.pending_retries)],["Remote agents",opsNum(agent?.total)],["Online agents",opsNum(agent?.online)],["Unavailable agents",opsNum(agent?.unavailable)],["Management active requests",opsNum(admit?.active)],["Management rejected",opsNum(admit?.rejected)]]))
   )),
  h(OperationsHistory,{api,refresh}),
  h(Panel,{title:"Maintenance and recovery",actions:role==="administrator"&&h(Button,{onClick:()=>navigate("updates")},"Open Update Manager")},
   h("p",null,"Database layout is informational, not an integrity check. Backups, verification, checkpointing and restore staging are local operator operations."),
   h("ul",{className:"ops-checklist"},h("li",null,"Run the native maintenance check and verify recovery bundles from the host shell."),h("li",null,"Keep Vault-bearing recovery bundles private and outside approved service roots."),h("li",null,"Restore to a fresh directory; stop Core and preserve current state before manual activation."),h("li",null,"The independent updater owns signed release installation and rollback.")),
   h("p",{className:"muted small"},"See docs/stage-13-maintenance.md and docs/stage-13-acceptance.md in the repository. This console never runs host commands, exports Vault keys or replaces live state.")));
}
const opsInitialFilter=()=>({kind:"events",component:"",success:"",flux_id:"",action:"",request_id:"",outcome:"",limit:"50"});
function opsQuery(f,after){
 const q=new URLSearchParams();for(const key of ["kind","limit","flux_id","action",...(f.kind==="events"?["component","success"]:["request_id","outcome"])])if(f[key])q.set(key,f[key]);
 if(after)q.set("after",after);return "?"+q.toString();
}
function OperationsHistory({api,refresh}){
 const [draft,setDraft]=useState(opsInitialFilter),[filter,setFilter]=useState(opsInitialFilter),[after,setAfter]=useState(""),[request,setRequest]=useState(0),[state,setState]=useState({loading:true,data:null,error:""});
 const query=opsQuery(filter,after);
 useEffect(()=>{let live=true;setState({loading:true,data:null,error:""});api("/diagnostics/history"+query).then(data=>{if(live)setState({loading:false,data,error:""})}).catch(e=>{if(live)setState({loading:false,data:null,error:e.message})});return()=>{live=false}},[api,refresh,query,request]);
 const set=(key,value)=>setDraft(x=>({...x,[key]:value}));
 const select=(key,label,values)=>h("label",{key},label,h("select",{"aria-label":label,value:draft[key],onChange:e=>set(key,e.target.value)},values.map(([v,t])=>h("option",{key:v,value:v},t))));
 const input=(key,label,max)=>h("label",{key},label,h("input",{"aria-label":label,value:draft[key],maxLength:max,onChange:e=>set(key,e.target.value),autoComplete:"off",spellCheck:false}));
 const data=state.data,trace=filter.kind==="trace",rows=Array.isArray(data?.entries)?data.entries:[];
 const actions=draft.kind==="events"?["apply","ready","stopped","transfer.cleanup","trace.config","maintenance.checkpoint","validate","restore","close","blueprint.apply","blueprint.reconcile","blueprint.recover","cache.purge","worker.start","worker.dispatch","embedded.retry","reconcile","owner.exit"]:["listener","dispatch","http","pipeline"];
 const cursor=data&&Number.isSafeInteger(data.next_after)&&data.next_after>Number(after||0)?String(data.next_after):"";
 return h(Panel,{title:"Diagnostic history",actions:data&&!state.loading&&h("a",{className:"btn",href:ROOT+"/diagnostics/export"+query,download:"conflux-diagnostics.json"},"Export filtered page")},
  h("form",{className:"ops-filters",onSubmit:e=>{e.preventDefault();setFilter({...draft});setAfter("");setRequest(v=>v+1)}},
   h("label",null,"History type",h("select",{"aria-label":"History type",value:draft.kind,onChange:e=>setDraft({...opsInitialFilter(),kind:e.target.value})},h("option",{value:"events"},"Lifecycle events"),h("option",{value:"trace"},"Request traces"))),
   draft.kind==="events"&&select("component","Component",[["","All"],["core","Core"],["orchestrator","Orchestrator"],["dataplane","Dataplane"]]),
   select("action","Action or stage",[["","All"],...actions.map(x=>[x,x])]),
   input("flux_id","Flux ID",63),
   draft.kind==="events"?select("success","Result",[["","All"],["true","Success"],["false","Failed"]]):select("outcome","Outcome",[["","All"],...["completed","rejected","aborted","dispatched","unavailable","skipped","failed"].map(x=>[x,x])]),
   draft.kind==="trace"&&input("request_id","Request ID",32),
   select("limit","Page size",[["25","25"],["50","50"],["100","100"],["250","250"]]),
   h(Button,{type:"submit",primary:true,disabled:state.loading},"Apply filters")),
  state.loading&&h(Empty,null,"Loading diagnostic history..."),
  state.error&&h("div",{className:"notice error",role:"alert"},"Diagnostic history unavailable: "+state.error),
  data&&h(React.Fragment,null,
   h("p",{className:"small muted"},"Bounded in-memory history; separate from the durable security audit log."),
   data.history_lost&&h("div",{className:"notice error",role:"status"},"Some older history has been overwritten. Showing retained entries."),
   trace&&!data.enabled?h(Empty,null,"Request tracing is disabled on this host."):h(Table,{rows,columns:[["Sequence",r=>opsNum(r.sequence)],["Time",r=>date(r.time)],...(trace?[["Request ID",r=>h(Text,{value:r.request_id})],["Flux",r=>fmt(r.flux_id)],["Stage",r=>fmt(r.stage)],["Outcome",r=>fmt(r.outcome)],["Duration",r=>r.duration_microseconds==null?"Unavailable":opsNum(r.duration_microseconds/1000)+" ms"]]:[["Component",r=>fmt(r.component)],["Flux",r=>fmt(r.fluxId)],["Action",r=>fmt(r.action)],["Result",r=>r.success===true?"Success":r.success===false?"Failed":"Unknown"]])],keyFor:r=>r.sequence}),
   h("div",{className:"ops-pagination"},h("span",{className:"small muted"},rows.length+" entries; latest sequence "+opsNum(data.latest_sequence)),h("div",{className:"row"},h(Button,{onClick:()=>setAfter(""),disabled:!after},"First page"),h(Button,{onClick:()=>setAfter(cursor),disabled:!data.more||!cursor},"Next page")))));
}
