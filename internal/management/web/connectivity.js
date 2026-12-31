"use strict";

// The embedded console's typed connectivity views. All mutation and TLS
// validation uses the existing authenticated management API; there is no
// browser-side network probe, private key store, or alternate security gate.

const connectivityLabels={upstream:"Upstream",storage:"Storage root","file-share":"File share","cache-policy":"Cache policy",listener:"Listener","network-endpoint":"Network endpoint","destination-policy":"Destination policy",route:"Route","certificate-profile":"Certificate profile",trust:"Trust profile"};
const connectivityCodes={
 http3_configuration_invalid:"HTTP/3 deployment selection invalid",http3_bind_conflict:"HTTP/3 UDP bind conflict",ready:"Ready",storage_denied:"Root not approved or protected",storage_busy:"Probe capacity exhausted",storage_unavailable:"Root or mount unavailable",disabled:"Disabled",reconcile_pending:"Waiting for reconciliation",bind_failed:"Address could not be bound",owner_exited:"Ingress owner exited",listener_exited:"Listener exited",protected_address:"Management or readiness address",tls_material_invalid:"TLS material invalid or unavailable",registry_unavailable:"Registry unavailable",shutdown:"Stopped during shutdown",valid:"Validated",configuration_valid:"Configuration valid",egress_allowlist_required:"Explicit destination CIDRs required",egress_denied:"Literal destination denied by egress policy",invalid_egress:"Invalid egress configuration",matched:"Configured route matched",route_not_found:"No matching configured route",reserved_path:"Reserved management or readiness path"
};
function connectivityCode(code){return connectivityCodes[code]||fmt(code)}
function definitionName(r){return h(React.Fragment,null,h("strong",null,r.definition.name),h("div",{className:"muted small"},r.definition.id))}
function recordDetail(...pairs){return h("dl",{className:"details"},pairs.flatMap(([label,value])=>[h("dt",{key:label+"-label"},label),h("dd",{key:label+"-value"},value??"—")]))}
function profileOptions(records,predicate,blank,current){
 const result=records.filter(r=>predicate(r.definition)).map(r=>({value:r.definition.id,label:r.definition.name+" · "+r.definition.id}));
 if(current&&!result.some(o=>o.value===current))result.push({value:current,label:current+" (unavailable)"});
 return blank===null?result:[{value:"",label:blank},...result];
}
function useConnectivityRegistry(api,refresh){
 const [state,setState]=useState({items:[],loading:true,error:""});
 useEffect(()=>{
  let live=true;setState({items:[],loading:true,error:""});
  (async()=>{let items=[],after="";const seen=new Set();
   for(let page=0;page<7;page++){
    const part=await api("/connectivity?limit=100"+(after?"&after="+encoded(after):""));
    if(!Array.isArray(part.items))throw new Error("Invalid connectivity registry response.");
    for(const r of part.items){if(seen.has(r.definition.id))throw new Error("Registry changed during pagination. Refresh and retry.");seen.add(r.definition.id);items.push(r)}
    if(items.length>512)throw new Error("Connectivity registry limit exceeded.");
    if(!part.next_cursor){if(live)setState({items,loading:false,error:""});return}
    if(part.next_cursor===after)throw new Error("Invalid connectivity registry cursor.");
    after=part.next_cursor;
    if(!live)return;
   }
   throw new Error("Connectivity registry pagination limit exceeded.");
  })().catch(e=>{if(live)setState({items:[],loading:false,error:e.message})});
  return()=>{live=false};
 },[api,refresh]);
 return state;
}
function useServiceDiagnostics(api,refresh){
 const [state,setState]=useState({data:null,error:"",loading:true});
 useEffect(()=>{
  let live=true,timer;setState({data:null,error:"",loading:true});
  const sample=async()=>{
   if(!live)return;
   if(document.visibilityState!=="hidden"){
    try{const data=await api("/connectivity-diagnostics");if(live)setState({data,error:"",loading:false})}
    catch(e){if(live)setState(old=>({...old,error:e.message,loading:false}))}
   }
   if(live)timer=setTimeout(sample,5000);
  };
  sample();return()=>{live=false;clearTimeout(timer)};
 },[api,refresh]);
 return state;
}
function registryTable(registry,kind,columns,actions){
 const rows=registry.items.filter(r=>r.definition.kind===kind);
 return h(React.Fragment,null,registry.error&&h("div",{className:"notice error",role:"alert"},registry.error),registry.loading?h(Empty,null,"Loading configuration…"):h(Table,{rows,keyFor:r=>r.definition.id,columns,actions}));
}
function connectivityConfigKey(kind){return kind==="certificate-profile"?"certificate":kind==="cache-policy"?"cache_policy":kind==="file-share"?"file_share":kind==="network-endpoint"?"network_endpoint":kind==="destination-policy"?"destination_policy":kind}
function cachePolicyConfig(v){
 const mode=v.mode,max_bytes=number(v.max_bytes),max_object_bytes=number(v.max_object_bytes),default_ttl_seconds=number(v.default_ttl_seconds),max_ttl_seconds=number(v.max_ttl_seconds),cache_ranges=mode==="disk"&&!!v.cache_ranges;
 if(!["memory","disk"].includes(mode)||max_bytes<1||max_bytes>(mode==="memory"?256*2**20:2**40)||max_object_bytes<1||max_object_bytes>max_bytes||default_ttl_seconds<1||max_ttl_seconds<default_ttl_seconds||max_ttl_seconds>2592000)throw new Error("Check the cache byte budgets and TTL limits (maximum TTL 30 days).");
 const config={mode,max_bytes,max_object_bytes,default_ttl_seconds,max_ttl_seconds,cache_ranges};
 if(cache_ranges){const segment_bytes=number(v.segment_bytes);if(segment_bytes<65536||segment_bytes>8388608||segment_bytes>max_object_bytes||(segment_bytes&(segment_bytes-1))!==0)throw new Error("Segment size must be a power of two from 64 KiB to 8 MiB and fit the object budget.");config.segment_bytes=segment_bytes}
 return config;
}
function editConnectivity(api,open,registry,kind,record,preferredProtocol="https"){
 const d=record?.definition||{}, cfg=d[connectivityConfigKey(kind)]||{};
 const adminFields=[
  field("id",connectivityLabels[kind]+" ID","text",{value:d.id||"",disabled:!!record,maxLength:63,placeholder:"local-service"}),
  field("name","Name","text",{value:d.name||"",maxLength:128})
 ];
 const refs=(k,usage,blank,current)=>profileOptions(registry.items,x=>x.kind===k&&(!usage||(k==="trust"?x.trust?.mode===usage:x.certificate?.usage===usage)),blank,current);
 const https=v=>v.protocol==="https", cert=v=>https(v)||v.protocol==="tcp"||v.protocol==="forward-proxy", originHTTPS=v=>v.origin.startsWith("https://"), originHTTP=v=>v.origin.startsWith("http://");
 let specific=[],describe="";
 switch(kind){
 case "upstream":
  describe="Register an origin, not a full request URL. Destination CIDRs restrict every DNS answer; the origin is not contacted when saving.";
  specific=[field("origin","Origin","text",{value:cfg.origin||"https://",placeholder:"https://routing.home:9443",maxLength:512}),field("cidrs","Allowed destination CIDRs","textarea",{value:(cfg.allowed_cidrs||[]).join("\n"),required:false,placeholder:"192.168.20.15/32\nfd12:3456::15/128"}),field("allow_loopback","Allow explicitly listed loopback destinations","checkbox",{value:!!cfg.allow_loopback}),field("allow_plain_http","Allow plain HTTP","checkbox",{value:!!cfg.allow_plain_http,show:originHTTP}),field("trust_profile_id","Upstream trust","select",{value:cfg.trust_profile_id||"",options:refs("trust",null,"System CA store (default)",cfg.trust_profile_id),required:false,show:originHTTPS}),field("client_certificate_profile_id","Client certificate (optional)","select",{value:cfg.client_certificate_profile_id||"",options:refs("certificate-profile","client","None",cfg.client_certificate_profile_id),required:false,show:originHTTPS})];
  break;
 case "storage":
  describe="Register an absolute Linux path or an existing mount point. The operator must separately approve the exact root in deployment configuration. Saving does not probe storage. CDN remains read-only; writable file shares require separate deployment approval.";
  specific=[field("root","Absolute storage root","text",{value:cfg.root||"",placeholder:"/srv/conflux/maps",maxLength:1024}),field("backend","Storage backend","select",{value:cfg.backend||"local",options:options("local","mounted")}),field("writable","Write eligibility for approved file services","checkbox",{value:!!cfg.writable})];break;
 case "file-share":
  describe="Define a share within a registered root. Writable shares require explicit quotas and a separately approved deployment root. Grants do not issue credentials.";
  specific=fileShareFields(cfg,registry);break;
 case "cache-policy":
  describe="Reusable per-Flux cache budget. Memory is limited to 256 MiB; disk to 1 TiB. Range caching requires disk. Origin cache restrictions always apply; credentialed or custom-trust origins bypass caching.";
  specific=[field("mode","Cache mode","select",{value:cfg.mode||"memory",options:options("memory","disk")}),field("max_bytes","Cache budget (bytes)","number",{value:cfg.max_bytes??64*2**20,min:1,max:2**40}),field("max_object_bytes","Maximum cached object (bytes)","number",{value:cfg.max_object_bytes??16*2**20,min:1,max:2**40}),field("default_ttl_seconds","Default TTL (seconds)","number",{value:cfg.default_ttl_seconds??60,min:1,max:2592000}),field("max_ttl_seconds","Maximum TTL (seconds)","number",{value:cfg.max_ttl_seconds??3600,min:1,max:2592000}),field("cache_ranges","Cache aligned byte ranges","checkbox",{value:!!cfg.cache_ranges,show:v=>v.mode==="disk"}),field("segment_bytes","Range segment size (bytes)","number",{value:cfg.segment_bytes||1048576,min:65536,max:8388608,show:v=>v.mode==="disk"&&v.cache_ranges})];break;
 case "network-endpoint":
  describe="Fixed destination metadata. Saving never resolves DNS, opens a connection or grants destination permission.";
  specific=networkEndpointFields(cfg,registry);break;
 case "destination-policy":
  describe="Explicit allowlists are mandatory. Denies override all allows. Optional correlated routes must match the full destination tuple.";
  specific=destinationPolicyFields(cfg);break;
 case "listener":
  describe="Enabled listeners bind real sockets. Editing an enabled listener can close existing connections. Plain HTTP is loopback-only. Network listeners need a separate deployment-approved exact bind and source CIDRs.";
  specific=[field("address","Bind address and port","text",{value:cfg.address||"127.0.0.1:9443",placeholder:"192.168.1.20:9443 or [::1]:9443"}),field("protocol","Protocol","select",{value:cfg.protocol||preferredProtocol,options:options(...(record?(cfg.network?[cfg.protocol]:["https","http"]):["https","http","tcp","udp","forward-proxy"]))}),field("certificate_profile_id","Server certificate profile","select",{value:cfg.certificate_profile_id||"",options:refs("certificate-profile","server","None (disabled HTTPS only)",cfg.certificate_profile_id),required:false,show:cert}),field("client_trust_profile_id","Client trust for mTLS (optional)","select",{value:cfg.client_trust_profile_id||"",options:refs("trust","custom","None (Forward Proxy requires custom trust)",cfg.client_trust_profile_id),required:false,show:cert}),...networkListenerFields(cfg),field("enabled","Enable listener and bind socket","checkbox",{value:!!cfg.enabled})];break;
 case "route":
  describe="The route selects a Flux and required access scope. Use separate read/write routes for HTTPS file service and webdav action for WebDAV method-specific scopes. Exact hosts take priority over wildcard hosts, then the longest matching segment prefix.";
  specific=[field("listener_id","Listener","select",{value:cfg.listener_id||"",options:profileOptions(registry.items,x=>x.kind==="listener"&&!x.listener?.network,"Select listener",cfg.listener_id)}),field("host","Host (or *)","text",{value:cfg.host||"*",placeholder:"maps.home"}),field("path_prefix","Path prefix","text",{value:cfg.path_prefix||"/",maxLength:1024}),field("flux_id","Target Flux ID","text",{value:cfg.flux_id||"",placeholder:"maps",maxLength:63}),field("action","Required scope action","select",{value:cfg.action||"read",options:options("read","write","invoke","webdav")})];break;
 case "trust":
  describe="Pin specific Vault CA bundle versions. Inbound client identity trust must use custom-only CA mode.";
  specific=[field("mode","Trust mode","select",{value:cfg.mode||"custom",options:options("custom","system","system-and-custom")}),field("authorities","CA Vault version pins (one per line)","textarea",{value:(cfg.authorities||[]).map(p=>p.ref+"@"+p.version).join("\n"),placeholder:"vault://private-ca@1",required:false,show:v=>v.mode!=="system"})];break;
 case "certificate-profile":
  describe="Pin an existing atomic TLS keypair and trust profile. Rotating a Vault secret does not repin the certificate; edit this profile only after staging the new version.";
  specific=[field("usage","Certificate usage","select",{value:cfg.usage||"server",options:options("server","client")}),field("material_ref","Vault keypair reference","text",{value:cfg.material?.ref||"",placeholder:"vault://edge-keypair"}),field("material_version","Vault keypair version","number",{value:cfg.material?.version||1,min:1}),field("trust_profile_id","Verification trust profile","select",{value:cfg.trust_profile_id||"",options:refs("trust",null,"Select trust profile",cfg.trust_profile_id)}),field("names","Declared server names / IPs","textarea",{value:(cfg.names||[]).join("\n"),placeholder:"maps.home\n192.168.1.20",required:false,show:v=>v.usage==="server"})];break;
 default:return;
 }
 const pin=(ref,version)=>{if(!/^vault:\/\/[a-z][a-z0-9-]{0,62}$/.test(ref)||number(version)<1)throw new Error("Enter a vault://id reference and positive pinned version.");return {ref,version:number(version)}};
 const submit=v=>{
  let config,key=connectivityConfigKey(kind);
  switch(kind){
  case "upstream":
   config={origin:v.origin,allowed_cidrs:parseList(v.cidrs),allow_loopback:v.allow_loopback,...(originHTTP(v)?{allow_plain_http:v.allow_plain_http}:{trust_profile_id:v.trust_profile_id,client_certificate_profile_id:v.client_certificate_profile_id})};break;
  case "storage":config={root:v.root,backend:v.backend,writable:v.writable};break;
  case "file-share":config=fileShareConfig(v);break;
  case "cache-policy":config=cachePolicyConfig(v);break;
  case "network-endpoint":config=networkEndpointConfig(v);break;
  case "destination-policy":config=destinationPolicyConfig(v);break;
  case "listener":config=networkListenerProtocol(v.protocol)?networkListenerConfig(v):{address:v.address,protocol:v.protocol,enabled:v.enabled,...(https(v)?{certificate_profile_id:v.certificate_profile_id,client_trust_profile_id:v.client_trust_profile_id}:{})};break;
  case "route":config={listener_id:v.listener_id,host:v.host,path_prefix:v.path_prefix,flux_id:v.flux_id,action:v.action};break;
  case "trust":config={mode:v.mode,authorities:v.mode==="system"?[]:parseList(v.authorities).map(line=>{const m=/^(vault:\/\/[a-z][a-z0-9-]{0,62})@([1-9][0-9]*)$/.exec(line);if(!m)throw new Error("Enter each authority as vault://id@version.");return pin(m[1],m[2])})};break;
  case "certificate-profile":config={usage:v.usage,material:pin(v.material_ref,v.material_version),trust_profile_id:v.trust_profile_id,names:v.usage==="server"?parseList(v.names):[]};break;
  }
  return api("/connectivity/"+encoded(v.id),"PUT",{definition:{id:v.id,name:v.name,kind,[key]:config},expected_revision:record?.revision||0});
 };
 open({title:(record?"Edit ":"New ")+connectivityLabels[kind].toLowerCase(),description:describe,fields:[...adminFields,...specific],submit,success:kind==="listener"?"Desired listener saved. Check observed runtime status.":"Configuration saved."});
}
function editActions(api,open,registry,record,canEdit,extra=[]){
 return [...extra, ...(canEdit?[
  h(Button,{key:"edit",onClick:()=>editConnectivity(api,open,registry,record.definition.kind,record)},"Edit"),
  h(Button,{key:"delete",danger:true,onClick:()=>askConfirm(open,"Delete "+connectivityLabels[record.definition.kind].toLowerCase(),"Delete "+record.definition.id+"? References may block removal. Enabled listener sockets will be closed.",()=>api("/connectivity/"+encoded(record.definition.id)+"?expected_revision="+record.revision,"DELETE"),true)},"Delete")
 ]:[])];
}
// Deployment preferences and observed runtime are deliberately separate.
function upstreamTransportLabel(id,sample){
 if(sample.error||!sample.data?.http3)return "Not reported";
 const mode=sample.data.http3.outbound?.[id];
 return mode==="require-h3"?"Require HTTP/3":mode==="prefer-h3"?"Prefer HTTP/3":"Conventional";
}
function listenerTransportLabel(rec,sample){
 if(sample.error||!sample.data)return "Not reported";
 const row=sample.data.listeners?.find(s=>s.id===rec.definition.id);
 const selected=sample.data.http3?.inbound?.[rec.definition.id];
 if(row?.desired_revision===rec.revision&&row?.observed_revision===rec.revision&&row.state==="running"){
  if(row.http_transport==="tcp-quic")return "TCP + HTTP/3";
  if(selected)return "Preview not active";
  if(rec.definition.listener.protocol==="https")return "TCP / HTTPS";
  return rec.definition.listener.protocol.toUpperCase();
 }
 return selected?"Preview selected · not running":"Not running / pending";
}
function ConnectivityResources({api,refresh,open,run,role}){
 const registry=useConnectivityRegistry(api,refresh),sample=useServiceDiagnostics(api,refresh),canEdit=role==="administrator";
 const newResource=(kind,label)=>canEdit&&h(Button,{primary:true,disabled:registry.loading||!!registry.error,onClick:()=>editConnectivity(api,open,registry,kind,null)},label);
 const check=r=>run(async()=>{
  const result=await api("/connectivity/"+encoded(r.definition.id)+"/transport-status");
  open({title:"Upstream configuration · "+r.definition.id,content:h(React.Fragment,null,h(Pill,{state:result.valid?"good":"bad"},connectivityCode(result.code)),recordDetail(["Revision",result.revision],["Transport preference",upstreamTransportLabel(r.definition.id,sample)],["Checked",date(result.checked_at)],["Network tested","No · DNS and connection are not attempted"]))});
 },false);
 const checkStorage=r=>run(async()=>{
  const s=await api("/connectivity/"+encoded(r.definition.id)+"/storage-status"),stale=s.revision!==r.revision;
  open({title:"Storage status · "+r.definition.id,content:h(React.Fragment,null,h(Pill,{state:s.available&&!stale?"good":"bad"},connectivityCode(s.code)),stale&&h("div",{className:"notice"},"Resource revision changed; refresh the registry."),recordDetail(["Revision",s.revision],["Backend",s.backend],["Read / seek",s.capabilities?.read&&s.capabilities?.seek?"Supported":"Unavailable"],["Write","Separate file-share and deployment approval required"],["Resource readers",fmt(s.active_readers)+" / "+fmt(s.reader_limit)],["Process readers",fmt(s.global_active_readers)+" / "+fmt(s.global_reader_limit)]),h("p",{className:"muted small"},"This checks the approved root or mount, not individual objects. Reader counts are a point-in-time sample."))});
 },false);
 return h(React.Fragment,null,h(PageHeading,{title:"Resources",description:"Registered upstream origins, storage roots and reusable cache policies"}),h(Panel,{title:"Upstreams",actions:newResource("upstream","New upstream")},registryTable(registry,"upstream",[["Upstream",definitionName],["Origin",r=>h(Text,{value:r.definition.upstream.origin})],["Transport preference",r=>upstreamTransportLabel(r.definition.id,sample)],["Destination CIDRs",r=>r.definition.upstream.allowed_cidrs?.length?h("div",{className:"stacked-values"},r.definition.upstream.allowed_cidrs.map(x=>h("code",{key:x},x))):h(State,{value:"Not configured"})],["TLS / client identity",r=>h("div",null,r.definition.upstream.trust_profile_id|| (r.definition.upstream.allow_plain_http?"Plain HTTP":"System CA"),h("div",{className:"small muted"},r.definition.upstream.client_certificate_profile_id||"No client certificate"))],["Revision",r=>r.revision]],r=>editActions(api,open,registry,r,canEdit,[h(Button,{key:"check",onClick:()=>check(r)},"Check configuration")]))),h(Panel,{title:"Storage roots",actions:newResource("storage","New storage root")},registryTable(registry,"storage",[["Storage",definitionName],["Root",r=>h(Text,{value:r.definition.storage.root})],["Backend",r=>r.definition.storage.backend||"local"],["Access",r=>r.definition.storage.writable?"Write eligible · CDN read-only":"Read only"],["Revision",r=>r.revision]],r=>editActions(api,open,registry,r,canEdit,[h(Button,{key:"storage-check",onClick:()=>checkStorage(r)},"Check storage")]))),h(Panel,{title:"Cache policies",actions:newResource("cache-policy","New cache policy")},registryTable(registry,"cache-policy",[["Policy",definitionName],["Mode",r=>r.definition.cache_policy.mode],["Budget / object limit",r=>byteCount(r.definition.cache_policy.max_bytes)+" / "+byteCount(r.definition.cache_policy.max_object_bytes)],["TTL default / maximum",r=>r.definition.cache_policy.default_ttl_seconds+" / "+r.definition.cache_policy.max_ttl_seconds+" s"],["Ranges",r=>r.definition.cache_policy.cache_ranges?byteCount(r.definition.cache_policy.segment_bytes):"Disabled"],["Revision",r=>r.revision]],r=>editActions(api,open,registry,r,canEdit))));
}
function listenerAuth(l){if(l.network)return l.client_trust_profile_id?"Source CIDRs · mTLS":l.protocol==="forward-proxy"?"mTLS required":"Source CIDRs";return l.protocol==="http"?"HTTPS required":l.client_trust_profile_id?"mTLS":"Bearer · TLS"}
function listenerObserved(rec,sample){
 if(sample.error)return {state:"unavailable",code:"Status unavailable"};
 if(!sample.data)return {state:"pending",code:"Waiting for status"};
 const row=sample.data.listeners.find(s=>s.id===rec.definition.id);
 if(!row||row.desired_revision!==rec.revision)return {state:"pending",code:"Waiting for reconciliation"};
 return {state:row.state,code:connectivityCode(row.code),revision:row.observed_revision,ownership:row.ownership,pid:row.owner_pid,retry:row.retry_at};
}
function ConnectivityListeners({api,refresh,open,role}){
 const registry=useConnectivityRegistry(api,refresh),sample=useServiceDiagnostics(api,refresh),canEdit=role==="administrator";
 const toggle=r=>{const enabled=!r.definition.listener.enabled;askConfirm(open,enabled?"Enable listener":"Disable listener",enabled?"Bind "+r.definition.listener.address+" and expose the configured service routes?":"Close the listener socket and existing connections?",()=>api("/connectivity/"+encoded(r.definition.id),"PUT",{definition:{...r.definition,listener:{...r.definition.listener,enabled}},expected_revision:r.revision}),!enabled)};
 return h(React.Fragment,null,h(PageHeading,{title:"Listeners",description:"Desired configuration and observed service sockets",actions:canEdit&&h(Button,{primary:true,onClick:()=>editConnectivity(api,open,registry,"listener",null),disabled:registry.loading||!!registry.error},"New listener")}),sample.error&&h("div",{className:"notice error",role:"alert"},sample.error),h(Panel,{title:"Service listeners",actions:sample.data&&h("span",{className:"small muted"},"Sampled "+date(sample.data.sampled_at))},registryTable(registry,"listener",[["Listener",definitionName],["Bind",r=>h(React.Fragment,null,h(Text,{value:r.definition.listener.address}),h("div",{className:"small muted"},r.definition.listener.protocol.toUpperCase()))],["Transport observed",r=>listenerTransportLabel(r,sample)],["Authentication",r=>listenerAuth(r.definition.listener)],["Desired",r=>h(React.Fragment,null,h(State,{value:r.definition.listener.enabled?"Enabled":"Disabled"}),h("div",{className:"small muted"},"r"+r.revision))],["Observed",r=>{const st=listenerObserved(r,sample);return h(React.Fragment,null,h(State,{value:st.state}),h("div",{className:"small muted"},st.revision?"r"+st.revision+" · "+st.code:st.code))}],["Owner",r=>{const st=listenerObserved(r,sample);return h("div",null,st.ownership||"—",st.pid&&h("div",{className:"small muted"},"PID "+st.pid),st.retry&&h("div",{className:"small muted"},"Retry "+date(st.retry)))}],["TLS profile",r=>r.definition.listener.certificate_profile_id||"—"]],r=>editActions(api,open,registry,r,canEdit,canEdit?[h(Button,{key:"toggle",primary:!r.definition.listener.enabled,onClick:()=>toggle(r),disabled:!r.definition.listener.enabled&&r.definition.listener.protocol==="https"&&!r.definition.listener.certificate_profile_id},r.definition.listener.enabled?"Disable":"Enable")]:[]))));
}
function routePreviewDialog(api,open,registry){
 const listeners=profileOptions(registry.items,d=>d.kind==="listener"&&!d.listener?.network,"Select listener");
 open({title:"Preview route",description:"Configuration match only. This does not establish TLS, authenticate a client, or send traffic.",fields:[field("listener_id","Listener","select",{options:listeners,value:""}),field("host","Host without port","text",{placeholder:"maps.home"}),field("path","Canonical path","text",{value:"/maps"}),field("method","HTTP method","select",{value:"GET",options:options("GET","HEAD","POST","PUT","PATCH","DELETE","OPTIONS","PROPFIND","MKCOL","MOVE")})],confirm:"Preview",submit:v=>api("/connectivity-route-preview","POST",v),onResult:r=>open({title:"Route preview",content:h(React.Fragment,null,h(Pill,{state:r.matched?"good":"bad"},connectivityCode(r.code)),recordDetail(["Listener desired",r.listener_enabled?"Enabled":"Disabled"],["Authentication",r.authentication],["Host declared in TLS profile",r.host_declared?"Yes":"No"],["Matched route",r.route_id||"—"],["Matched prefix",r.route?.path_prefix],["Required scope",r.required_scope?r.required_scope.resource+" · "+r.required_scope.action:"—"],["Method allowed by route",r.matched?(r.method_allowed?"Yes":"No"):"—"],["Target desired",r.target_desired||"—"],["Target desired revision",r.target_revision]),h("p",{className:"small muted"},"No client policy, certificate handshake, or running Flux was tested."))})});
}
function ConnectivityRoutes({api,refresh,open,role}){
 const registry=useConnectivityRegistry(api,refresh),canEdit=role==="administrator";
 const ready=!registry.loading&&!registry.error&&registry.items.some(r=>r.definition.kind==="listener");
 return h(React.Fragment,null,h(PageHeading,{title:"Routes",description:"Host and segment-prefix routing to Flux targets",actions:[h(Button,{key:"preview",onClick:()=>routePreviewDialog(api,open,registry),disabled:!ready},"Preview route"),canEdit&&h(Button,{key:"new",primary:true,onClick:()=>editConnectivity(api,open,registry,"route",null),disabled:!ready},"New route")]}),h(Panel,{title:"Route definitions"},registryTable(registry,"route",[["Route",definitionName],["Listener",r=>r.definition.route.listener_id],["Host",r=>h(Text,{value:r.definition.route.host})],["Path prefix",r=>h(Text,{value:r.definition.route.path_prefix})],["Target / action",r=>h("div",null,r.definition.route.flux_id,h("div",{className:"small muted"},r.definition.route.action))],["Revision",r=>r.revision]],r=>editActions(api,open,registry,r,canEdit))));
}
function tlsVaultEditor(api,open,type,record){
 const isPair=type==="tls-keypair";
 const materialFields=[field("certificate_pem",isPair?"Public certificate chain (PEM)":"CA bundle (PEM)","textarea",{maxLength:65536,placeholder:"-----BEGIN CERTIFICATE-----"})];
 if(isPair)materialFields.push(field("key_file","Private key PEM file","file",{accept:".pem,.key,.txt"}));
 open({title:record?(isPair?"Rotate TLS keypair":"Rotate CA bundle"):(isPair?"Import TLS keypair":"Import CA bundle"),description:"The material is submitted through HTTPS and stored as a new encrypted Vault value. Private keys are read from the selected local file and are never displayed or returned. Existing profile pins do not change.",fields:[...(!record?[field("id","Vault record ID","text",{maxLength:63}),field("name","Name","text",{maxLength:128})]:[]),...materialFields],confirm:record?"Rotate":"Import",submit:async v=>{
  let value=v.certificate_pem;
  if(isPair){if(!v.key_file||v.key_file.size===0||v.key_file.size>65536)throw new Error("Select a private key PEM file no larger than 64 KiB.");value={certificate_pem:v.certificate_pem,private_key_pem:await v.key_file.text()}}
  if(record)return api("/vault/"+encoded(record.id)+"/rotate","POST",{value,expected_revision:record.revision});
  return api("/vault","POST",{id:v.id,name:v.name,type,value});
 },success:record?"New Vault version saved. Existing profile pins are unchanged.":"TLS material imported into Vault."});
}
function TLSStatusDetails({status}){
 const cert=status.certificate,trust=status.trust;
 return h(React.Fragment,null,h(Pill,{state:status.valid?"good":"bad"},connectivityCode(status.code)),recordDetail(["Profile revision",status.revision],...(cert?[["SHA-256 fingerprint",h(Text,{value:cert.sha256})],["Valid from",date(cert.not_before)],["Expires",date(cert.not_after)],["Chain length",cert.chain_length]]:[]),...(trust?[["Mode",trust.mode],["Custom authorities",trust.custom_authority_count],["Earliest custom expiry",date(trust.earliest_custom_expiry)]]:[])),h("p",{className:"small muted"},"Validation checks current pinned material; it is not a running connection."));
}
function ConnectivityCertificates({api,refresh,open,run,role}){
 const registry=useConnectivityRegistry(api,refresh),canEdit=role==="administrator",canImport=canEdit||role==="security-administrator";
 const check=r=>run(async()=>{const status=await api("/connectivity/"+encoded(r.definition.id)+"/tls-status");open({title:"TLS status · "+r.definition.id,content:h(TLSStatusDetails,{status})})},false);
 const newProfile=(kind,label)=>canEdit&&h(Button,{primary:true,onClick:()=>editConnectivity(api,open,registry,kind,null),disabled:registry.loading||!!registry.error||(kind==="certificate-profile"&&!registry.items.some(r=>r.definition.kind==="trust"))},label);
 const actions=r=>editActions(api,open,registry,r,canEdit,[h(Button,{key:"check",onClick:()=>check(r)},"Check TLS")]);
 return h(React.Fragment,null,h(PageHeading,{title:"Certificates & trust",description:"Vault-pinned TLS identities and CA trust profiles",actions:canImport&&[h(Button,{key:"ca",onClick:()=>tlsVaultEditor(api,open,"certificate")},"Import CA"),h(Button,{key:"pair",onClick:()=>tlsVaultEditor(api,open,"tls-keypair")},"Import TLS keypair")]}),h(Panel,{title:"Trust profiles",actions:newProfile("trust","New trust profile")},registryTable(registry,"trust",[["Name",definitionName],["Mode",r=>r.definition.trust.mode],["Pinned authorities",r=>r.definition.trust.authorities?.length?h("div",{className:"stacked-values"},r.definition.trust.authorities.map(p=>h("code",{key:p.ref},p.ref+" @"+p.version))):"System only"],["Revision",r=>r.revision]],actions)),h(Panel,{title:"Certificate profiles",actions:newProfile("certificate-profile","New certificate profile")},registryTable(registry,"certificate-profile",[["Name",definitionName],["Usage",r=>r.definition.certificate.usage],["Keypair pin",r=>h(Text,{value:r.definition.certificate.material.ref+" @"+r.definition.certificate.material.version})],["Trust",r=>r.definition.certificate.trust_profile_id],["Names",r=>r.definition.certificate.names?.join(", ")||"—"],["Revision",r=>r.revision]],actions)));
}
function ClientCertificates({api,refresh,open,client}){
 const path="/clients/"+encoded(client.id)+"/certificates",list=useList(api,path,refresh),registry=useConnectivityRegistry(api,refresh);
 const trusts=profileOptions(registry.items,d=>d.kind==="trust"&&d.trust.mode==="custom","Select private trust profile");
 const enroll=()=>open({title:"Enroll client certificate",description:"Enroll a public leaf-first chain for this enabled client. Keep the private key on the client device. An assigned client policy must allow the request.",fields:[field("label","Label"),field("trust_profile_id","Private trust profile","select",{options:trusts,value:""}),field("certificate_pem","Public client certificate chain (PEM)","textarea",{maxLength:65536,placeholder:"-----BEGIN CERTIFICATE-----"}),field("days","Maximum lifetime (days)","number",{value:30,min:1,max:365})],confirm:"Enroll",submit:v=>api(path,"POST",{label:v.label,trust_profile_id:v.trust_profile_id,certificate_pem:v.certificate_pem,expires_in_seconds:number(v.days)*86400})});
 return h(Panel,{title:"Client certificates · "+client.name,actions:[h(Button,{key:"general",primary:true,onClick:enroll,disabled:!client.enabled||registry.loading||trusts.length<2},"Enroll certificate")]},registry.error&&h("div",{className:"notice error"},registry.error),!registry.loading&&trusts.length<2&&h("p",{className:"small muted"},"Create a custom-only trust profile before enrollment."),h(Listing,{list,keyFor:r=>r.fingerprint,columns:[["Label",r=>r.label],["Fingerprint",r=>h(Text,{value:r.fingerprint})],["Trust",r=>r.trust_profile_id],["Credential expiry",r=>date(r.expires_at)],["Certificate expiry",r=>date(r.certificate_not_after)],["Status",r=>h(Pill,{state:r.revoked_at||r.expires_at*1000<=Date.now()?"bad":"good"},r.revoked_at?"Revoked":r.expires_at*1000<=Date.now()?"Expired":"Active")],["Last used",r=>date(r.last_used_at)]],actions:r=>!r.revoked_at&&h(Button,{danger:true,onClick:()=>askConfirm(open,"Revoke client certificate","This fingerprint cannot be used again. Enroll a new leaf certificate to rotate.",()=>api(path+"/"+encoded(r.fingerprint),"DELETE"),true)},"Revoke")}));
}
function ConnectivityDiagnostics({api,refresh}){
 const sample=useServiceDiagnostics(api,refresh),d=sample.data;
 const total=(key)=>d.listeners.reduce((n,s)=>n+(s.counters?.[key]||0),0);
 const metrics=d?[["Running listeners",d.listeners.filter(l=>l.state==="running").length],["Failed listeners",d.listeners.filter(l=>l.state==="failed").length],["Active connections",total("active_connections")],["Requests received",total("requests")]]:[];
 return h(React.Fragment,null,h(PageHeading,{title:"Connectivity diagnostics",description:"Process-local listener and transport counters",actions:d&&h("span",{className:"small muted"},(sample.error?"Last successful sample ":"Sampled ")+date(d.sampled_at))}),sample.error&&h("div",{className:"notice error",role:"alert"},sample.error),!d?h(Empty,null,sample.loading?"Loading diagnostics…":"Diagnostics unavailable."):h(React.Fragment,null,h("div",{className:"grid"},metrics.map(([label,value])=>h("div",{key:label,className:"card"},h("div",{className:"muted"},label),h("div",{className:"metric"},fmt(value))))),h(Panel,{title:"Listener activity"},h(Table,{rows:d.listeners,columns:[["Listener",r=>h("div",null,h("strong",null,r.id),h("div",{className:"small muted"},r.address))],["Observed",r=>h(React.Fragment,null,h(State,{value:r.state}),h("div",{className:"small muted"},connectivityCode(r.code)))],["Revision",r=>"r"+r.desired_revision+" / "+(r.observed_revision?"r"+r.observed_revision:"—")],["Ownership / recovery",r=>h("div",{className:"stacked-values"},h("span",null,r.ownership||"—"),r.owner_pid&&h("span",null,"PID "+r.owner_pid),r.retry_at&&h("span",null,"Retry "+date(r.retry_at)),r.consecutive_failures>0&&h("span",null,r.consecutive_failures+" failures"))],["Connections",r=>h("div",null,r.counters.active_connections+" active",h("div",{className:"muted small"},r.counters.connections+" total · "+r.counters.peak_connections+" peak"))],["Requests",r=>h("div",null,r.counters.requests+" total",h("div",{className:"small muted"},r.counters.active_requests+" active · "+r.counters.peak_requests+" peak"))],["Admission",r=>h("div",null,r.counters.admitted+" admitted",h("div",{className:"small muted"},r.counters.dispatched+" dispatched"))],["Rejections",r=>h("div",{className:"stacked-values"},h("span",null,r.counters.authentication_denied+" auth · "+r.counters.policy_denied+" policy"),h("span",null,r.counters.invalid_requests+" invalid · "+r.counters.no_route+" no route"),h("span",null,r.counters.unavailable+" unavailable · "+r.counters.tls_guard_rejected+" TLS guard"))]]})),h(Panel,{title:"Reconciliation"},recordDetail(["Process started",date(d.started_at)],["Last attempt",date(d.last_reconcile_attempt)],["Last successful sweep",date(d.last_reconcile_success)],["Attempts / registry errors",d.reconcile_attempts+" / "+d.reconcile_errors],["Protected management and readiness binds",h("div",{className:"stacked-values"},d.protected_addresses.map(a=>h("code",{key:a},a)))])),d.http3&&h(Panel,{title:"HTTP/3 preview"},recordDetail(
 ["Inbound deployment selections",Object.keys(d.http3.inbound||{}).length+" / "+d.http3.listener_limit],
 ["Outbound deployment selections",Object.keys(d.http3.outbound||{}).length+" / "+d.http3.upstream_limit],
 ["Negotiation policy","TLS "+d.http3.tls_version+" · ALPN "+d.http3.alpn+" · no 0-RTT"],
 ["Inbound limits",d.http3.connections_per_listener+" connections/listener · "+d.http3.streams_per_connection+" streams/connection · "+d.http3.packets_per_second+" packets/s/listener"],
 ["Outbound connections",d.http3.outbound_connection_limit+" global maximum"],
 ["Fallback","Prefer HTTP/3: eligible pre-request timeout/refusal only; require HTTP/3: never"],
 ["Trust","Existing registered certificate, trust, identity and egress policies"],
 ["H3 attempts / responses",(d.upstream.http3_attempts||0)+" / "+(d.upstream.http3_responses||0)],
 ["H3 fallbacks / failures",(d.upstream.http3_fallbacks||0)+" / "+(d.upstream.http3_failed||0)],
 ["Inbound QUIC connections",total("quic_active_connections")+" active · "+total("quic_connections")+" admitted"],
 ["Inbound handshakes",total("quic_handshake_validated")+" validated · "+total("quic_handshake_incomplete")+" incomplete · "+total("quic_handshake_rejected")+" guard rejections"],
 ["Inbound H3 streams",total("quic_active_streams")+" active · "+total("quic_requests")+" requests"],
 ["Inbound datagrams",total("quic_packets_read")+" received · "+total("quic_packets_written")+" sent · "+total("quic_packet_rejected")+" rejected"],
 ["Inbound UDP payload",byteCount(total("quic_bytes_read"))+" in · "+byteCount(total("quic_bytes_written"))+" out"],
 ["Outbound QUIC reservations",(d.upstream.http3_active_connections||0)+" active · "+(d.upstream.http3_peak_connections||0)+" peak"],
 ["Outbound H3 exchanges",(d.upstream.http3_active_streams||0)+" active · "+(d.upstream.http3_peak_streams||0)+" peak · "+(d.upstream.http3_streams_started||0)+" started"],
 ["Outbound handshake / stream rejections",(d.upstream.http3_handshake_failed||0)+" / "+(d.upstream.http3_stream_rejected||0)],
 ["Shared network budget",d.network_resources?.limits?byteCount(d.network_resources.reserved_buffer_bytes)+" / "+byteCount(d.network_resources.limits.buffer_bytes)+" reserved":"Not reported"]
 ),h("p",{className:"muted small"},"Read-only deployment selections; loopback ingress only. No network probe or per-origin negotiated-version claim. Outbound counters are process-wide, not per upstream. Handshake outcomes count admitted connections; guard rejections may overlap. Budget reservations are not measured heap or RSS.")),h(Panel,{title:"Outbound transport"},recordDetail(["Operations attempted",d.upstream.attempts],["Configuration rejected",d.upstream.configuration_rejected],["Transport failures",d.upstream.transport_failed],["Responses opened",d.upstream.responses_opened]),h("p",{className:"small muted"},"Counters reset on process restart. A dispatched request or opened response is not a guarantee of application success; TLS guard rejections are not a count of every TLS handshake failure."))));
}

// Independent certificate inventory; TLS profile binding remains separate.
function CertificateManager({api,refresh,open,run,role}){
 const list=useList(api,"/certificates",refresh);
 const importMaterial=kind=>{
  const pair=kind==="tls-keypair";
  open({title:pair?"Import certificate and key":"Import CA certificate",description:"Import existing public CA material or a matching TLS identity. No service or trust profile is changed. Private keys stay in encrypted Vault custody.",fields:[
   field("id","Certificate ID","text",{maxLength:63}),field("name","Name","text",{maxLength:128}),
   field("certificate_pem",pair?"Public certificate chain (PEM)":"CA bundle (PEM)","textarea",{maxLength:65536}),
   ...(pair?[field("key_file","Private key PEM file","file",{accept:".pem,.key,.txt"})]:[])],
   confirm:"Import",submit:async v=>{
    const body={id:v.id,name:v.name,kind,certificate_pem:v.certificate_pem};
    if(pair){if(!v.key_file||v.key_file.size===0||v.key_file.size>65536)throw Error("Select a private key PEM file no larger than 64 KiB.");body.private_key_pem=await v.key_file.text()}
    return api("/certificates/import","POST",body);
   }});
 };
 const generate=()=>open({title:"Generate self-signed certificate",description:"Generate a single-purpose non-CA identity using ECDSA P-256. The encrypted private key stays in Vault. No trust or service is configured automatically.",fields:[
  field("id","Certificate ID","text",{maxLength:63}),field("name","Name","text",{maxLength:128}),
  field("usage","Usage","select",{value:"server",options:options("server","client")}),
  field("common_name","Common name","text",{maxLength:128}),
  field("names","Server DNS names or IP addresses (comma-separated)","text",{show:v=>v.usage==="server",maxLength:4096}),
  field("days","Validity (days)","number",{value:90,min:1,max:365})],
  confirm:"Generate",submit:v=>api("/certificates/self-signed","POST",{id:v.id,name:v.name,usage:v.usage,common_name:v.common_name,names:v.usage==="server"?parseList(v.names):[],days:number(v.days)})});
 const inspect=r=>run(async()=>{
  const info=await api("/certificates/"+encoded(r.id));
  open({title:"Certificate details · "+r.name,content:h(React.Fragment,null,
   recordDetail(["Material status",info.status],["Vault version",info.version],["Vault revision",info.revision]),
   info.issuance&&recordDetail(["Issued by",info.issuance.issuer_id],["Issuer key version",info.issuance.issuer_version],["Issued at",date(info.issuance.issued_at)],["Issued purpose",info.issuance.purpose]),
   info.issuance?.csr_sha256&&recordDetail(["CSR fingerprint",h(Text,{value:info.issuance.csr_sha256})],["Key custody",info.issuance.key_custody]),
   role==="administrator"&&info.issuance?.csr_sha256&&h(Button,{onClick:()=>run(async()=>{const result=await api("/certificates/"+encoded(r.id)+"/public-chain");open({title:"Public certificate chain · "+r.name,content:publicPEM("Public certificate chain (PEM)",result.certificate_pem)})},false)},"View public chain"),
   h("p",{className:"small muted"},"Current material does not establish issuer trust or activate a connection."),
   (info.certificates||[]).map((c,i)=>h("div",{key:c.sha256,className:"card"},h("h3",null,(info.type==="certificate"?"Authority ":"Chain certificate ")+(i+1)),
    recordDetail(["Subject",c.subject],["Issuer",c.issuer],["SHA-256 fingerprint",h(Text,{value:c.sha256})],["Serial",h(Text,{value:c.serial})],["Valid from",date(c.not_before)],["Expires",date(c.not_after)],["CA",c.ca?"Yes":"No"],["Self-signed",c.self_signed?"Yes":"No"],["Usage",c.usages?.join(", ")||"—"],["DNS names",c.dns_names?.join(", ")||"—"],["IP addresses",c.ip_addresses?.join(", ")||"—"],["Public key",c.public_key_algorithm],["Signature",c.signature_algorithm]))) )});
 },false);
 return h(React.Fragment,null,h(PageHeading,{title:"Certificate manager",description:"Central certificate material for CONFLUX and external service identities",actions:[
  h(Button,{key:"ca",onClick:()=>importMaterial("certificate")},"Import CA certificate"),
  h(Button,{key:"pair",onClick:()=>importMaterial("tls-keypair")},"Import certificate and key"),
  h(Button,{key:"generate",primary:true,onClick:generate},"Generate self-signed")]}),
  h(Panel,{title:"Certificate library"},h(Listing,{list,columns:[["Name",r=>r.name],["ID",r=>r.id],["Material",r=>r.type==="certificate"?"CA certificates":r.type==="issued-public"?"Public certificate only":"TLS identity"],["Vault version",r=>r.version],["Enabled",r=>h(State,{value:r.enabled?"Enabled":"Disabled"})]],actions:r=>h(Button,{onClick:()=>inspect(r)},"Inspect")})));
}

// CA signing material is intentionally separate from leaf identities and
// public trust bundles; no generic Vault controls or trust toggles are shown.
function CertificateAuthorities({api,refresh,open,run}){
 const list=useList(api,"/certificate-authorities",refresh);
 const create=()=>open({title:"Create private CA",description:"Create a local root CA with an encrypted signing key that cannot be exported through the API. No trust profile is configured.",fields:[
  field("id","Authority ID","text",{maxLength:63}),field("name","Name","text",{maxLength:128}),
  field("common_name","Common name","text",{maxLength:128}),field("days","Validity (days)","number",{value:1825,min:1,max:3650})],
  confirm:"Create CA",submit:v=>api("/certificate-authorities","POST",{id:v.id,name:v.name,common_name:v.common_name,days:number(v.days)})});
 const inspect=r=>run(async()=>{
  const detail=await api("/certificate-authorities/"+encoded(r.id));
  open({title:"Authority details · "+r.name,content:h(React.Fragment,null,
   recordDetail(["Custody status",detail.enabled?detail.status:"retired"],["Key version",detail.version],["Revision",detail.revision]),
   ...(detail.certificates||[]).map(c=>h("div",{key:c.sha256,className:"card"},
    recordDetail(["Subject",c.subject],["Issuer",c.issuer],["SHA-256 fingerprint",h(Text,{value:c.sha256})],["Serial",h(Text,{value:c.serial})],["Valid from",date(c.not_before)],["Expires",date(c.not_after)],["Public key",c.public_key_algorithm],["Signature",c.signature_algorithm]))))});
 },false);
 const issue=r=>open({title:"Issue certificate · "+r.name,description:"Selected issuer: "+r.id+". Generate a new private key and a single-purpose server or client certificate. The key remains encrypted in Vault. Validity must fit the issuer expiration. No trust, client access, or service is enabled.",fields:[
  field("id","Certificate ID","text",{maxLength:63}),field("name","Name","text",{maxLength:128}),
  field("usage","Usage","select",{value:"server",options:options("server","client")}),field("common_name","Common name","text",{maxLength:128}),
  field("names","Server DNS names or IP addresses (comma-separated)","text",{show:v=>v.usage==="server",maxLength:4096}),
  field("days","Validity (days)","number",{value:90,min:1,max:365})],
  confirm:"Issue",submit:v=>api("/certificate-authorities/"+encoded(r.id)+"/issue","POST",{id:v.id,name:v.name,issuer_revision:r.revision,usage:v.usage,common_name:v.common_name,names:v.usage==="server"?parseList(v.names):[],days:number(v.days)}),
  onResult:detail=>open({title:"Certificate issued · "+detail.name,content:h(React.Fragment,null,
   recordDetail(["Certificate ID",detail.id],["Issued by",detail.issuance.issuer_id],["Purpose",detail.issuance.purpose],["Serial",h(Text,{value:detail.issuance.serial})],["Expires",date(detail.issuance.not_after)],["SHA-256 fingerprint",h(Text,{value:detail.issuance.fingerprint})]),
   h("p",{className:"small muted"},"The identity is available in Certificate manager. Issuance does not establish trust or grant access."))})});
 const retire=r=>open({title:"Retire private CA",description:"Retirement is permanent. The encrypted signing key is retained; retirement does not revoke certificates or change external trust.",fields:[],confirm:"Retire CA",submit:()=>api("/certificate-authorities/"+encoded(r.id)+"/retire","POST",{expected_revision:r.revision})});
 return h(React.Fragment,null,h(PageHeading,{title:"Certificate authorities",description:"Optional private roots and managed certificate issuance.",actions:[h(Button,{key:"create",primary:true,onClick:create},"Create private CA")]}),
  h(Panel,{title:"Private authorities"},h(Listing,{list,columns:[["Name",r=>r.name],["ID",r=>r.id],["Key version",r=>r.version],["Custody",r=>h(State,{value:r.enabled?"Available":"Retired"})]],actions:r=>h(React.Fragment,null,h(Button,{onClick:()=>inspect(r)},"Inspect"),r.enabled&&h(Button,{onClick:()=>issue(r)},"Issue certificate"),r.enabled&&h(Button,{onClick:()=>retire(r)},"Retire"))})));
}

// The user can select/copy the public PEM; no private key is accepted or
// rendered by these request forms.
function publicPEM(label,value){return h("label",{className:"form"},label,h("textarea",{"aria-label":label,readOnly:true,rows:8,value,spellCheck:false}))}
function CertificateRequests({api,refresh,open,run}){
 const list=useList(api,"/certificate-requests",refresh);
 const details=d=>recordDetail(["Common name",d.common_name],["Purpose",d.usage],["DNS/IP names",d.names?.join(", ")||"—"],["Key algorithm",d.public_key_algorithm],["Key custody",d.key_custody==="external"?"External device":"Encrypted Vault"],["CSR SHA-256",h(Text,{value:d.sha256})]);
 const show=d=>open({title:"Certificate request · "+d.name,content:h(React.Fragment,null,details(d),publicPEM("Public CSR (PEM)",d.csr_pem))});
 const fields=[field("id","Request ID","text",{maxLength:63}),field("name","Name","text",{maxLength:128}),field("usage","Usage","select",{value:"server",options:options("server","client")})];
 const generate=()=>open({title:"Generate CSR",description:"Generate a new P-256 key in encrypted Vault custody. The public CSR can be reviewed and signed by a selected Conflux CA. The private key is never returned.",fields:[...fields,field("common_name","Common name","text",{maxLength:128}),field("names","Server DNS names or IP addresses (comma-separated)","text",{show:v=>v.usage==="server",maxLength:4096})],confirm:"Generate CSR",submit:v=>api("/certificate-requests/generate","POST",{id:v.id,name:v.name,usage:v.usage,common_name:v.common_name,names:v.usage==="server"?parseList(v.names):[]}),onResult:show});
 const importCSR=()=>open({title:"Import CSR",description:"Paste only a signed PKCS#10 public request from the external device. Use a single common name and DNS/IP SANs only. The device retains its private key.",fields:[...fields,field("csr_pem","Public CSR (PEM)","textarea",{maxLength:16384})],confirm:"Import CSR",submit:v=>api("/certificate-requests/import","POST",{id:v.id,name:v.name,usage:v.usage,csr_pem:v.csr_pem}),onResult:show});
 const path=r=>"/certificate-requests/"+encoded(r.id);
 const inspect=r=>run(async()=>show(await api(path(r))),false);
 const sign=r=>run(async()=>{
  const d=await api(path(r)),authorities=(await policyRows(api,"/certificate-authorities")).filter(x=>x.enabled);
  if(!authorities.length)throw Error("Create a private CA before signing.");
  open({title:"Sign CSR · "+d.name,description:"Review the verified request: "+d.common_name+" · "+d.usage+" · "+(d.names?.join(", ")||"No server SANs")+". Issuance will consume this pending request and does not grant trust or service access.",fields:[
   field("issuer_id","Issuing authority","select",{value:"",options:[{value:"",label:"Select CA"},...authorities.map(x=>({value:x.id,label:x.name+" ("+x.id+")"}))]}),
   field("days","Validity (days)","number",{value:90,min:1,max:365})],
   confirm:"Sign CSR",submit:v=>{const issuer=authorities.find(x=>x.id===v.issuer_id);if(!issuer)throw Error("Select an issuing CA.");return api(path(r)+"/sign","POST",{expected_revision:d.revision,csr_sha256:d.sha256,issuer_id:issuer.id,issuer_revision:issuer.revision,days:number(v.days)})},
   onResult:result=>open({title:"CSR signed · "+result.name,content:h(React.Fragment,null,recordDetail(["Certificate ID",result.id],["Issuer",result.issuance.issuer_id],["Key custody",result.issuance.key_custody],["Serial",h(Text,{value:result.issuance.serial})]),publicPEM("Public certificate chain (PEM)",result.certificate_pem))})});
 },false);
 const cancel=r=>run(async()=>{const d=await api(path(r));open({title:"Cancel certificate request",description:"Remove this pending request and any locally held pending key. This does not revoke an issued certificate.",fields:[],danger:true,confirm:"Cancel request",submit:()=>api(path(r)+"/cancel","POST",{expected_revision:d.revision,csr_sha256:d.sha256})})},false);
 return h(React.Fragment,null,h(PageHeading,{title:"Certificate requests",description:"Generate or import public CSRs, review proof-of-possession identities, and sign with a selected private CA.",actions:[h(Button,{key:"import",onClick:importCSR},"Import CSR"),h(Button,{key:"generate",primary:true,onClick:generate},"Generate CSR")]}),
  h(Panel,{title:"Pending requests"},h(Listing,{list,columns:[["Name",r=>r.name],["ID",r=>r.id],["Created",r=>date(r.created_at)]],actions:r=>h(React.Fragment,null,h(Button,{onClick:()=>inspect(r)},"Review"),h(Button,{onClick:()=>sign(r)},"Sign CSR"),h(Button,{danger:true,onClick:()=>cancel(r)},"Cancel request"))})));
}
