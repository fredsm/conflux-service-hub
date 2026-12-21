// Typed Stage 11 forms use the existing revision-fenced management API.
// All deployment, authorization, canonical address and policy checks remain server-owned.
const networkType=t=>["tcp-proxy","udp-proxy","http-forward-proxy"].includes(t);
const networkProtocol=t=>({"tcp-proxy":"tcp","udp-proxy":"udp","http-forward-proxy":"forward-proxy"})[t];
const networkListenerProtocol=p=>["tcp","udp","forward-proxy"].includes(p);
const networkID=x=>typeof x==="string"&&/^[a-z][a-z0-9-]{0,62}$/.test(x);
function netInt(v,min,max,label){
 const n=Number(v);if(v===""||v==null||!Number.isSafeInteger(n)||n<min||n>max)throw Error(label+" is out of range.");return n;
}
function netList(v,max,label,required=false){
 const a=parseList(v||"");
 if((required&&!a.length)||a.length>max||new Set(a).size!==a.length)throw Error("Check "+label+" (required entries, duplicates or limit).");
 return a;
}
function netPorts(v,max,label){return netList(v,max,label).map(x=>{if(!/^[1-9][0-9]*$/.test(x))throw Error("Enter decimal ports.");return netInt(x,1,65535,label)})}
function netRanges(v,label){return netList(v,32,label).map(x=>{const m=/^([1-9][0-9]*)-([1-9][0-9]*)$/.exec(x);if(!m)throw Error("Enter port ranges as first-last.");const first=netInt(m[1],1,65535,label),last=netInt(m[2],first,65535,label);return {first,last}})}
const netRangeText=a=>(a||[]).map(x=>x.first+"-"+x.last).join(", ");
const netText=a=>(a||[]).join("\n");
function networkDraftFields(d,records,registryOK){
 const s=networkType(d.type)?d.settings||{}:{},show=v=>networkType(v.type),fixed=v=>show(v)&&v.type!=="http-forward-proxy",tcp=v=>v.type==="tcp-proxy",udp=v=>v.type==="udp-proxy",forward=v=>v.type==="http-forward-proxy";
 const ref=(key,label,visible,predicate)=>field("net_"+key,label,registryOK?"select":"text",{show:visible,value:s[key]||"",...(registryOK?{options:v=>profileOptions(records,x=>predicate(x,v),"Select "+label.toLowerCase(),v["net_"+key])}:{})});
 return [
 ref("listener_id","Network listener",show,(x,v)=>x.kind==="listener"&&x.listener?.protocol===networkProtocol(v.type)&&(!v.id||x.listener.network?.flux_id===v.id)),
 ref("endpoint_id","Network endpoint",fixed,(x,v)=>x.kind==="network-endpoint"&&x.network_endpoint?.protocol===networkProtocol(v.type)),
 ref("destination_policy_id","Destination policy",show,x=>x.kind==="destination-policy"),
 field("net_tls_mode","TCP TLS mode","select",{value:s.tls_mode||"plain",options:options("plain","passthrough","terminate","originate","bridge"),show:tcp}),
 ...[["connect_timeout_seconds","Connect timeout (seconds)",5,1,60,v=>show(v)&&!udp(v)],["idle_seconds","Session idle timeout (seconds)",30,1,600,show],["max_duration_seconds","Maximum session duration (seconds)",3600,1,86400,show],["max_sessions","Maximum sessions",16,1,64,show],["max_bytes_per_session","Maximum combined session bytes",64*2**20,1,2**40,show],["max_datagram_bytes","Maximum datagram bytes",1200,1,65507,udp],["max_packets_per_second","Packets per session per second",100,1,10000,udp]].map(([key,label,def,min,max,visible])=>field("net_"+key,label,"number",{value:s[key]??def,min,max,show:visible})),
 field("net_allow_connect","Allow HTTP CONNECT","checkbox",{value:!!s.allow_connect,show:forward}),
 field("net_allow_socks5","Allow SOCKS5 CONNECT over mTLS ALPN","checkbox",{value:!!s.allow_socks5,show:forward}),
 field("net_note","Deployment and policy","custom",{show,render:()=>h("p",{className:"muted small"},"Embedded Flux execution. Independent TCP ingress and approved bind addresses are configured by the deployment administrator. Forward Proxy requires enrolled mTLS clients, explicit scopes and method policies; saving a draft grants none of these.")})
 ];
}
function networkDraftDefinition(v,records=[],registryOK=false){
 if(!networkType(v.type))throw Error("Choose a network capability.");
 const l=v.net_listener_id,p=v.net_destination_policy_id,e=v.net_endpoint_id,forward=v.type==="http-forward-proxy",udp=v.type==="udp-proxy";
 const refs=forward?[l,p]:[l,e,p];
 if(refs.some(x=>!networkID(x))||new Set(refs).size!==refs.length)throw Error("Select distinct listener, destination policy and (where required) endpoint IDs.");
 const n=(k,min,max)=>netInt(v["net_"+k],min,max,k.replaceAll("_"," "));
 const settings={listener_id:l,destination_policy_id:p,idle_seconds:n("idle_seconds",1,600),max_duration_seconds:n("max_duration_seconds",1,86400),max_sessions:n("max_sessions",1,64),max_bytes_per_session:n("max_bytes_per_session",1,2**40)};
 if(settings.idle_seconds>settings.max_duration_seconds)throw Error("Idle timeout must not exceed maximum duration.");
 if(!forward)settings.endpoint_id=e;
 if(udp){settings.max_datagram_bytes=n("max_datagram_bytes",1,65507);settings.max_packets_per_second=n("max_packets_per_second",1,10000)}
 else settings.connect_timeout_seconds=n("connect_timeout_seconds",1,60);
 if(v.type==="tcp-proxy"){if(!["plain","passthrough","terminate","originate","bridge"].includes(v.net_tls_mode))throw Error("Select a TCP TLS mode.");settings.tls_mode=v.net_tls_mode}
 if(forward){settings.allow_connect=!!v.net_allow_connect;settings.allow_socks5=!!v.net_allow_socks5}
 if(registryOK){
  const get=id=>records.find(r=>r.definition.id===id)?.definition;
  const listener=get(l)?.listener, endpoint=get(e)?.network_endpoint;
  if(!listener||listener.protocol!==networkProtocol(v.type)||listener.network?.flux_id!==v.id||!get(p)?.destination_policy||(!forward&&(!endpoint||endpoint.protocol!==networkProtocol(v.type))))throw Error("Select matching registered resources for this Flux ID and protocol.");
  if(v.type==="tcp-proxy"&&(["terminate","bridge"].includes(settings.tls_mode)!==!!listener.certificate_profile_id||["originate","bridge"].includes(settings.tls_mode)!==!!endpoint.tls))throw Error("TCP TLS mode must match the listener certificate and endpoint TLS configuration.");
 }
 return {runtime:"embedded",resourceRefs:refs,secretRefs:[],settings};
}
function networkEndpointFields(cfg,registry){
 const tls=v=>v.protocol==="tcp"&&v.endpoint_tls;
 return [field("protocol","Endpoint protocol","select",{value:cfg.protocol||"tcp",options:options("tcp","udp")}),
 field("host","Destination host (canonical DNS name or IP)","text",{value:cfg.host||"",maxLength:253}),
 field("port","Destination port","number",{value:cfg.port||"",min:1,max:65535}),
 field("endpoint_tls","Originate TLS to endpoint","checkbox",{value:!!cfg.tls,show:v=>v.protocol==="tcp"}),
 field("trust_profile_id","Endpoint verification trust","select",{value:cfg.trust_profile_id||"",options:profileOptions(registry.items,x=>x.kind==="trust","System CA store (default)",cfg.trust_profile_id),required:false,show:tls}),
 field("client_certificate_profile_id","Endpoint client certificate","select",{value:cfg.client_certificate_profile_id||"",options:profileOptions(registry.items,x=>x.kind==="certificate-profile"&&x.certificate?.usage==="client","None",cfg.client_certificate_profile_id),required:false,show:tls})];
}
function networkEndpointConfig(v){
 if(!["tcp","udp"].includes(v.protocol)||!v.host||v.host!==v.host.trim()||/[\s/*?#@\[\]]/.test(v.host))throw Error("Enter a canonical host without scheme, path or wildcard.");
 const cfg={protocol:v.protocol,host:v.host,port:netInt(v.port,1,65535,"Destination port")};
 if(v.protocol==="tcp"&&v.endpoint_tls){cfg.tls=true;if(v.trust_profile_id)cfg.trust_profile_id=v.trust_profile_id;if(v.client_certificate_profile_id)cfg.client_certificate_profile_id=v.client_certificate_profile_id}
 return cfg;
}
function networkListenerFields(cfg){
 return [field("network_flux_id","Exclusive network Flux ID","text",{value:cfg.network?.flux_id||"",maxLength:63,show:v=>networkListenerProtocol(v.protocol)}),
 field("network_source_cidrs","Allowed source CIDRs","textarea",{value:netText(cfg.network?.source_cidrs),placeholder:"192.168.1.0/24",show:v=>networkListenerProtocol(v.protocol)})];
}
function networkListenerConfig(v){
 if(!networkListenerProtocol(v.protocol)||!networkID(v.network_flux_id))throw Error("Enter the exclusive network Flux ID.");
 const m=/^(?:\d{1,3}(?:\.\d{1,3}){3}|\[[0-9a-f:]+\]):([1-9][0-9]*)$/.exec(v.address||"");
 if(!m)throw Error("Enter a literal IP address and nonprivileged port.");
 netInt(m[1],1024,65535,"Bind port");
 const cfg={address:v.address,protocol:v.protocol,enabled:!!v.enabled,network:{flux_id:v.network_flux_id,source_cidrs:netList(v.network_source_cidrs,32,"source CIDRs",true)}};
 if(v.protocol!=="udp"){
  if(v.certificate_profile_id)cfg.certificate_profile_id=v.certificate_profile_id;
  if(v.client_trust_profile_id)cfg.client_trust_profile_id=v.client_trust_profile_id;
  if(cfg.client_trust_profile_id&&!cfg.certificate_profile_id)throw Error("Client trust requires a server certificate.");
  if(v.protocol==="forward-proxy"&&(!cfg.certificate_profile_id||(cfg.enabled&&!cfg.client_trust_profile_id)))throw Error("Forward Proxy requires a server certificate and, when enabled, custom client trust.");
 }
 return cfg;
}
const netPolicyFields=[["hosts","Exact hosts",64],["host_suffixes","DNS suffixes (subdomains only)",32],["ports","Exact ports",64],["port_ranges","Port ranges (first-last)",32],["cidrs","CIDRs",32]];
function routeValues(r){return {id:r.id||"",protocol:r.protocol||"tcp",hosts:netText(r.hosts),host_suffixes:netText(r.host_suffixes),ports:netText(r.ports),port_ranges:netRangeText(r.port_ranges),cidrs:netText(r.cidrs)}}
function destinationRouteEditor(v,update){
 const routes=v.net_routes||[],set=(i,key,value)=>update("net_routes",routes.map((r,j)=>j===i?{...r,[key]:value}:r));
 return h(React.Fragment,null,h("h3",null,"Correlated destination routes"),h("p",{className:"small muted"},"If routes exist, each destination must match a complete route in addition to the global allowlist. Denies always win."),
 ...routes.map((r,i)=>h("div",{className:"card",key:i},
 h("label",null,"Route ID",h("input",{"aria-label":"Destination route "+(i+1)+" ID",value:r.id,required:true,maxLength:63,onChange:e=>set(i,"id",e.target.value)})),
 h("label",null,"Protocol",h("select",{"aria-label":"Destination route "+(i+1)+" protocol",value:r.protocol,onChange:e=>set(i,"protocol",e.target.value)},h("option",{value:"tcp"},"TCP"),h("option",{value:"udp"},"UDP"))),
 ...netPolicyFields.map(([k,label])=>h("label",{key:k},label,h("textarea",{"aria-label":"Destination route "+(i+1)+" "+label,value:r[k],required:k==="cidrs",onChange:e=>set(i,k,e.target.value)}))),
 h(Button,{danger:true,onClick:()=>update("net_routes",routes.filter((_,j)=>j!==i))},"Remove route"))),
 h(Button,{disabled:routes.length>=32,onClick:()=>update("net_routes",[...routes,routeValues({})])},"Add destination route"));
}
function destinationPolicyFields(cfg){
 return [...["allowed","denied"].flatMap(prefix=>netPolicyFields.map(([k,l])=>field("net_"+prefix+"_"+k,(prefix==="allowed"?"Allow ":"Deny ")+l.toLowerCase(),"textarea",{value:k==="port_ranges"?netRangeText(cfg[prefix+"_"+k]):netText(cfg[prefix+"_"+k]),required:prefix==="allowed"&&k==="cidrs"}))),
 field("net_allow_loopback","Allow explicitly listed loopback destinations","checkbox",{value:!!cfg.allow_loopback}),
 field("net_routes","Correlated routes","custom",{value:(cfg.routes||[]).map(routeValues),render:destinationRouteEditor})];
}
function destinationPolicyConfig(v){
 const parse=(x,k,label,max)=>k==="ports"?netPorts(x,max,label):k==="port_ranges"?netRanges(x,label):netList(x,max,label);
 const cfg={allowed_hosts:[],allowed_ports:[],allowed_cidrs:[]};
 for(const prefix of ["allowed","denied"])for(const [k,l,max] of netPolicyFields){const key=prefix+"_"+k,a=parse(v["net_"+key],k,l,max);if(a.length||["allowed_hosts","allowed_ports","allowed_cidrs"].includes(key))cfg[key]=a}
 if(!(cfg.allowed_hosts.length||cfg.allowed_host_suffixes?.length)||!(cfg.allowed_ports.length||cfg.allowed_port_ranges?.length)||!cfg.allowed_cidrs.length)throw Error("Allow at least one host or suffix, port or range, and destination CIDR.");
 if(v.net_allow_loopback)cfg.allow_loopback=true;
 const seen=new Set(),routes=(v.net_routes||[]).map(r=>{
  if(!networkID(r.id)||seen.has(r.id)||!["tcp","udp"].includes(r.protocol))throw Error("Check route IDs and protocols.");seen.add(r.id);
  const out={id:r.id,protocol:r.protocol};
  for(const [k,l,max] of netPolicyFields){const a=parse(r[k],k,l,k==="cidrs"?16:max);if(a.length)out[k]=a}
  if(!(out.hosts?.length||out.host_suffixes?.length)||!(out.ports?.length||out.port_ranges?.length)||!out.cidrs?.length)throw Error("Each route needs hosts/suffixes, ports/ranges and CIDRs.");
  return out;
 });
 if(routes.length>32)throw Error("Too many destination routes.");if(routes.length)cfg.routes=routes;
 return cfg;
}
function NetworkServices({api,refresh,open,notify,role,canWrite,catalog}){
 const registry=useConnectivityRegistry(api,refresh),sample=useServiceDiagnostics(api,refresh),d=sample.data,canEdit=role==="administrator";
 const create=(kind,label)=>canEdit&&h(Button,{primary:true,disabled:registry.loading||!!registry.error,onClick:()=>editConnectivity(api,open,registry,kind,null,kind==="listener"?"tcp":undefined)},label);
 const policySummary=p=>[...(p.allowed_hosts||[]),...(p.allowed_host_suffixes||[]).map(x=>"*."+x)].join(", ");
 const resources=d?.network_resources,security=d?.network_security;
 const limits=(value,limit)=>fmt(value)+" / "+fmt(limit);
 return h(React.Fragment,null,h(PageHeading,{title:"Network services",description:"TCP Proxy, UDP Relay, HTTP Forward Proxy and optional SOCKS5"}),
 canWrite&&h(Panel,{title:"Network Flux drafts"},h("div",{className:"actions"},...["tcp-proxy","udp-proxy","http-forward-proxy"].map(t=>h(Button,{key:t,onClick:()=>draftSpec(t,null,0,api,open,notify,refresh,catalog)},"New "+({"tcp-proxy":"TCP Proxy","udp-proxy":"UDP Relay","http-forward-proxy":"Forward Proxy"}[t])+" draft")))),
 h(Panel,{title:"Network endpoints",actions:create("network-endpoint","New network endpoint")},registryTable(registry,"network-endpoint",[["Endpoint",definitionName],["Protocol",r=>r.definition.network_endpoint.protocol.toUpperCase()],["Host",r=>r.definition.network_endpoint.host],["Port",r=>r.definition.network_endpoint.port],["TLS / trust",r=>r.definition.network_endpoint.tls?(r.definition.network_endpoint.trust_profile_id||"System CA"):"No TLS"],["Client certificate",r=>r.definition.network_endpoint.client_certificate_profile_id||"—"],["Revision",r=>r.revision]],r=>editActions(api,open,registry,r,canEdit))),
 h(Panel,{title:"Destination policies",actions:create("destination-policy","New destination policy")},registryTable(registry,"destination-policy",[["Policy",definitionName],["Allowed hosts / suffixes",r=>h(Text,{value:policySummary(r.definition.destination_policy)})],["Allowed CIDRs",r=>r.definition.destination_policy.allowed_cidrs.join(", ")],["Correlated routes",r=>r.definition.destination_policy.routes?.length||0],["Revision",r=>r.revision]],r=>editActions(api,open,registry,r,canEdit,[h(Button,{key:"details",onClick:()=>showDestinationPolicy(open,r)},"Details")]))),
 h(Panel,{title:"Network listeners",actions:create("listener","New listener")},registryTable({...registry,items:registry.items.filter(r=>r.definition.listener?.network)},"listener",[["Listener",definitionName],["Bind / protocol",r=>r.definition.listener.address+" · "+r.definition.listener.protocol],["Target Flux",r=>r.definition.listener.network.flux_id],["Admission",r=>listenerAuth(r.definition.listener)],["Source CIDRs",r=>r.definition.listener.network.source_cidrs.join(", ")],["TLS profile",r=>r.definition.listener.certificate_profile_id||"—"],["Desired",r=>r.definition.listener.enabled?"Enabled":"Disabled"],["Observed",r=>{const s=listenerObserved(r,sample);return h("div",null,h(State,{value:s.state}),h("div",{className:"small muted"},s.code+" · "+(s.ownership||"—")))}]],r=>editActions(api,open,registry,r,canEdit))),
 h(Panel,{title:"Network runtime and security",actions:d&&h("span",{className:"small muted"},(sample.error?"Last sample ":"Sampled ")+date(d.sampled_at))},sample.error&&h("div",{className:"notice error",role:"alert"},sample.error),
 !resources||!security?h(Empty,null,"Network diagnostics unavailable."):h(React.Fragment,null,
 recordDetail(["Active sessions",limits(resources.active_sessions,resources.limits.sessions)],["Streams / datagrams",fmt(resources.active_streams)+" / "+fmt(resources.active_datagrams)],["Peak sessions",fmt(resources.peak_sessions)],["Peak buffer reservations",byteCount(resources.peak_buffer_bytes)],["Reserved buffer budget",byteCount(resources.reserved_buffer_bytes)+" / "+byteCount(resources.limits.buffer_bytes)],["Destination setups",limits(resources.active_destination_setups,resources.limits.destination_setups)],["Tracked source entries",limits(security.tracked_sources,security.limits.sources)],["Inbound TLS handshakes",limits(security.active_handshakes,security.limits.handshakes)],["Session / buffer / setup rejections",[resources.session_rejected,resources.buffer_rejected,resources.setup_rejected].map(fmt).join(" / ")],["Aggregate / source rate rejections",fmt(security.global_rate_rejected)+" / "+fmt(security.source_rate_rejected)],["Source table / session rejections",fmt(security.source_table_rejected)+" / "+fmt(security.source_session_rejected)],["Invalid source / handshake rejections",fmt(security.invalid_source)+" / "+fmt(security.handshake_rejected)],["Global / per-source TCP attempts per second",fmt(security.limits.stream_attempts_per_second)+" / "+fmt(security.limits.source_stream_attempts_per_second)],["Global / per-source UDP packets per second",fmt(security.limits.packet_attempts_per_second)+" / "+fmt(security.limits.source_packet_attempts_per_second)],["Global / per-source UDP session attempts per second",fmt(security.limits.datagram_attempts_per_second)+" / "+fmt(security.limits.source_datagram_attempts_per_second)]),
 h("p",{className:"small muted"},"Process-local counters reset on restart; buffer reservations are estimates, not measured memory."),
 h(Table,{rows:(d.listeners||[]).filter(r=>networkListenerProtocol(r.protocol)),keyFor:r=>r.id,columns:[["Listener",r=>r.id],["Owner",r=>r.ownership],["Active TCP / UDP",r=>fmt(r.counters?.active_connections)+" / "+fmt(r.counters?.udp_active_sessions)],["TCP / Forward bytes to destination",r=>byteCount((r.counters?.tcp_bytes_to_destination||0)+(r.counters?.forward_bytes_to_destination||0))],["TCP / Forward bytes to client",r=>byteCount((r.counters?.tcp_bytes_to_client||0)+(r.counters?.forward_bytes_to_client||0))],["UDP sent / received / dropped",r=>[r.counters?.udp_packets_to_destination,r.counters?.udp_packets_to_client,r.counters?.udp_dropped].map(fmt).join(" / ")],["Abuse denials",r=>fmt(r.counters?.abuse_rejected)],["Policy recheck denials",r=>fmt(r.counters?.policy_recheck_denied)],["Dial failures",r=>fmt(r.counters?.destination_dial_failed)],["UDP amplification denials",r=>fmt(r.counters?.udp_amplification_rejected)]]}))));
}

function showNetworkValidation(open,d,v){
 open({title:"Network validation · "+d.id,content:h(React.Fragment,null,
 h(Pill,{state:v.activatable?"good":"bad"},v.activatable?"Configuration is activatable.":v.configuration_valid?"Deployment or runtime activation unavailable":"Invalid configuration"),
 recordDetail(["Configuration valid",v.configuration_valid?"Yes":"No"],["Listener revision",v.pins?.listener_revision||"—"],["Destination policy revision",v.pins?.destination_policy_revision||"—"],["Endpoint revision",v.pins?.endpoint_revision||"Not applicable"],["Network tested","No · DNS and connection are not attempted"]),
 h("p",{className:"small muted"},"Validation does not grant a bind or a client scope. Live listener status is separate."))});
}

const netHTTPMethods=["GET","HEAD","POST","PUT","PATCH","DELETE","OPTIONS"];
const netConnectMethods=["TCP_CONNECT","PROXY_CONNECT","SOCKS5_CONNECT"];
function networkPolicyRules(v){
 if(!networkID(v.flux_id)||!["allow","deny"].includes(v.effect))throw Error("Select an exact Flux and effect.");
 const resource="flux:"+v.flux_id,invoke=netHTTPMethods.filter(m=>v["method_"+m]),connect=netConnectMethods.filter(m=>v["method_"+m]);
 const rules=[];
 if(invoke.length)rules.push({effect:v.effect,resource,action:"invoke",methods:invoke});
 if(connect.length)rules.push({effect:v.effect,resource,action:"connect",methods:connect});
 if(!rules.length)throw Error("Select explicit methods. Empty or wildcard access is not granted.");
 return rules;
}
function networkPolicyEditable(r){
 const rules=r?.rules||[];
 if(!rules.length||rules.length>2)return false;
 const first=rules[0];
 return /^flux:[a-z][a-z0-9-]{0,62}$/.test(first.resource)&&["allow","deny"].includes(first.effect)&&new Set(rules.map(x=>x.action)).size===rules.length&&rules.every(x=>x.resource===first.resource&&x.effect===first.effect&&x.methods?.length&&x.methods.every(m=>(x.action==="invoke"?netHTTPMethods:x.action==="connect"?netConnectMethods:[]).includes(m)));
}
function networkPolicyEditor(api,open,r){
 const rules=r?.rules||[],first=rules[0];
 open({title:r?"Edit network access policy":"New network access policy",description:"Choose exact methods for one Flux. Deny takes precedence; SOCKS5 requires explicit SOCKS5_CONNECT permission. Client certificate scopes are separate.",
 fields:[field("id","Policy ID","text",{value:r?.id||"",disabled:!!r,maxLength:63}),field("name","Name","text",{value:r?.name||"",maxLength:128}),field("client_id","Client ID","text",{value:r?.client_id||"",maxLength:63}),field("flux_id","Network Flux ID","text",{value:first?.resource.slice(5)||"",maxLength:63}),field("enabled","Enabled","checkbox",{value:r?.enabled??true}),field("effect","Effect","select",{value:first?.effect||"allow",options:options("allow","deny")}),
 ...[...netConnectMethods,...netHTTPMethods].map(m=>field("method_"+m,m,"checkbox",{value:rules.some(x=>x.methods?.includes(m))}))],
 submit:v=>api("/policies/"+encoded(v.id),"PUT",{client_id:v.client_id,name:v.name,enabled:v.enabled,rules:networkPolicyRules(v),expected_revision:r?.revision||0})});
}
function networkCertificateScopes(v){
 if(!networkID(v.flux_id)||(!v.invoke&&!v.connect))throw Error("Enter the exact network Flux ID and select at least one scope.");
 return ["invoke","connect"].filter(a=>v[a]).map(action=>({resource:"flux:"+v.flux_id,action}));
}
function enrollNetworkCertificate(api,open,path,trusts){
 open({title:"Enroll network client certificate",description:"Public client certificate only. TCP mTLS and proxy tunnels use connect; forward HTTP requests use invoke. Explicit method policies must separately authorize each operation.",
 fields:[field("label","Label"),field("trust_profile_id","Private trust profile","select",{options:trusts,value:""}),field("certificate_pem","Public client certificate chain (PEM)","textarea",{maxLength:65536,placeholder:"-----BEGIN CERTIFICATE-----"}),field("flux_id","Network Flux ID","text",{maxLength:63}),field("invoke","Forward HTTP invoke scope","checkbox",{value:false}),field("connect","TCP / CONNECT / SOCKS5 connect scope","checkbox",{value:false}),field("days","Maximum lifetime (days)","number",{value:30,min:1,max:365})],
 confirm:"Enroll",submit:v=>api(path,"POST",{label:v.label,trust_profile_id:v.trust_profile_id,certificate_pem:v.certificate_pem,scopes:networkCertificateScopes(v),expires_in_seconds:netInt(v.days,1,365,"Maximum lifetime")*86400})});
}

function showDestinationPolicy(open,r){
 const p=r.definition.destination_policy;
 const summary=(prefix)=>netPolicyFields.map(([k,label])=>[(prefix==="allowed"?"Allow ":"Deny ")+label,k==="port_ranges"?netRangeText(p[prefix+"_"+k])||"—":(p[prefix+"_"+k]||[]).join(", ")||"—"]);
 open({title:"Destination policy · "+r.definition.id,content:h(React.Fragment,null,recordDetail(["Revision",r.revision],["Loopback allowed",p.allow_loopback?"Yes":"No"],...summary("allowed"),...summary("denied")),
 h("h3",null,"Correlated routes"),!(p.routes||[]).length?h(Empty,null,"Global allowlist only; explicit denies still apply."):(p.routes||[]).map(route=>h("div",{key:route.id,className:"card"},h("strong",null,route.id+" · "+route.protocol.toUpperCase()),recordDetail(...netPolicyFields.map(([k,label])=>[label,k==="port_ranges"?netRangeText(route[k])||"—":(route[k]||[]).join(", ")||"—"])))) )});
}
