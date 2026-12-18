// Typed file services configuration. The server remains authoritative for
// revision, deployment approval, scope, path and runtime admission checks.
const fileOperations=["read","stat","list","create","overwrite","delete","mkdir","rename","rmdir"];
const fileID=x=>typeof x==="string"&&/^[a-z][a-z0-9-]{0,62}$/.test(x);
const fileFluxType=t=>["file-service","sftp","webdav"].includes(t);
function fileInt(value,min,max,label){
 const n=Number(value);if(value===""||value==null||!Number.isSafeInteger(n)||n<min||n>max)throw new Error(label+" is out of range.");return n;
}
function filePath(value){
 if(value==="")return value;
 const bytes=s=>new TextEncoder().encode(s).length;
 if(typeof value!=="string"||bytes(value)>1024||value.split("/").some(p=>!p||bytes(p)>255||p==="."||p.endsWith(".")||p.trim()!==p||p.toLowerCase()===".conflux-staging"||/[\\%:?#*"<>|\p{Cc}\p{Cf}]/u.test(p)||[...p].some(c=>c!==" "&&/\s/u.test(c))))throw new Error("Enter an exact relative path without reserved or unsafe components.");
 return value;
}
function fileDraftFields(d,records,registryOK){
 const s=fileFluxType(d.type)?d.settings||{}:{},show=v=>fileFluxType(v.type),ssh=v=>v.type==="sftp";
 const f=(key,label,type,extra={})=>field("file_"+key,label,type,{show,...extra});
 return [
 f("share_id","File share",registryOK?"select":"text",{value:s.share_id||"",...(registryOK?{options:profileOptions(records,x=>x.kind==="file-share","Select a file share",s.share_id)}:{})}),
 ...[...fileOperations,...(s.operations?.includes("copy")?["copy"]:[])].map(op=>f("op_"+op,op==="copy"?"Allow copy (unsupported by runtime)":"Allow "+op,"checkbox",{value:(s.operations||["read","stat","list"]).includes(op)})),
 ...[["max_file_bytes","Maximum file bytes",64*2**20,1,2**40],["max_concurrent_transfers","Concurrent transfers",4,1,64],["max_duration_seconds","Maximum transfer duration (seconds)",3600,1,86400],["idle_seconds","Transfer idle timeout (seconds)",60,1,600],["resume_retention_seconds","Interrupted HTTPS upload retention (seconds; 0 disables)",0,0,604800]].map(([k,l,dflt,min,max])=>f(k,l,"number",{value:s[k]??dflt,min,max,...(k==="resume_retention_seconds"?{show:v=>v.type==="file-service"&&(v.file_op_create||v.file_op_overwrite)}:{})})),
 f("bind","SFTP bind (literal IP and nonprivileged port)","text",{value:s.bind||"127.0.0.1:2222",show:ssh}),
 f("host_key_ref","Vault SSH host key reference","text",{value:s.host_key_ref||"",placeholder:"vault://sftp-host",show:ssh}),
 f("host_key_version","Pinned host key version","number",{value:s.host_key_version||1,min:1,show:ssh})
 ];
}
function fileDraftDefinition(v){
 const share=v.file_share_id;if(!fileID(share))throw new Error("Select a file share.");
 const operations=fileOperations.filter(op=>v["file_op_"+op]);if(v.file_op_copy)throw new Error("COPY is not currently supported. Clear the copy operation.");if(!operations.length)throw new Error("Select at least one operation.");
 const n=(k,min,max)=>fileInt(v["file_"+k],min,max,k.replaceAll("_"," "));
 const settings={share_id:share,operations,max_file_bytes:n("max_file_bytes",1,2**40),max_concurrent_transfers:n("max_concurrent_transfers",1,64),max_duration_seconds:n("max_duration_seconds",1,86400),idle_seconds:n("idle_seconds",1,600),resume_retention_seconds:v.type==="file-service"&&(v.file_op_create||v.file_op_overwrite)?n("resume_retention_seconds",0,604800):0};
 if(settings.idle_seconds>settings.max_duration_seconds)throw new Error("Idle timeout must not exceed transfer duration.");
 const secretRefs=[];
 if(v.type==="sftp"){
  const ref=v.file_host_key_ref,bind=v.file_bind,port=Number(/:(\d+)$/.exec(bind)?.[1]);
  if(!/^vault:\/\/[a-z][a-z0-9-]{0,62}$/.test(ref))throw new Error("Enter a Vault host-key reference.");
  if(!/^(?:\d{1,3}(?:\.\d{1,3}){3}|\[[0-9a-f:]+\]):[0-9]+$/.test(bind)||!Number.isInteger(port)||port<1024||port>65535)throw new Error("Enter an explicit IP and nonprivileged port.");
  Object.assign(settings,{bind,host_key_ref:ref,host_key_version:n("host_key_version",1,Number.MAX_SAFE_INTEGER)});secretRefs.push(ref);
 }
 return {runtime:"embedded",resourceRefs:[share],secretRefs,settings};
}
function fileGrantEditor(v,update){
 const grants=v.file_grants||[],set=(i,patch)=>update("file_grants",grants.map((g,j)=>j===i?{...g,...patch}:g));
 return h(React.Fragment,null,h("h3",null,"Client path grants"),h("p",{className:"muted small"},"Empty prefix means the share root. Deny overrides allow. Client credentials must also carry the appropriate Flux scope."),
 ...grants.map((g,i)=>h("div",{key:i,className:"card"},
 h("label",null,"Client ID",h("input",{"aria-label":"Grant "+(i+1)+" client ID",value:g.client_id,required:true,maxLength:63,onChange:e=>set(i,{client_id:e.target.value})})),
 h("label",null,"Relative path prefix",h("input",{"aria-label":"Grant "+(i+1)+" path prefix",value:g.prefix||"",maxLength:1024,onChange:e=>set(i,{prefix:e.target.value})})),
 h("label",null,"Effect",h("select",{"aria-label":"Grant "+(i+1)+" effect",value:g.effect,onChange:e=>set(i,{effect:e.target.value})},h("option",{value:"allow"},"Allow"),h("option",{value:"deny"},"Deny"))),
 ...[...fileOperations,...(g.operations.includes("copy")?["copy"]:[])].map(op=>h("label",{key:op,className:"checklabel"},h("input",{type:"checkbox",checked:g.operations.includes(op),onChange:e=>set(i,{operations:e.target.checked?[...g.operations,op]:g.operations.filter(x=>x!==op)})}),op==="copy"?"copy (not supported by runtime)":op)),
 h(Button,{danger:true,onClick:()=>update("file_grants",grants.filter((_,j)=>j!==i))},"Remove grant"))),
 h(Button,{disabled:grants.length>=128,onClick:()=>update("file_grants",[...grants,{client_id:"",prefix:"",effect:"allow",operations:["read","stat","list"]}])},"Add grant"));
}
function fileShareFields(cfg,registry){
 return [field("file_storage_id","Storage root","select",{value:cfg.storage_id||"",options:profileOptions(registry.items,x=>x.kind==="storage","Select a storage root",cfg.storage_id)}),
 field("file_prefix","Relative share prefix","text",{value:cfg.prefix||"",required:false,maxLength:1024}),
 field("file_writable","Writable share","checkbox",{value:!!cfg.writable}),
 ...[["max_bytes","Share quota (bytes)",2**30,1,2**50],["max_files","Share quota (files)",10000,1,100000000],["max_pending_bytes","Pending upload quota (bytes)",2**28,1,2**50],["max_client_bytes","Per-client byte quota (0 disables additional limit)",0,0,2**50]].map(([k,l,d,min,max])=>field("file_"+k,l,"number",{value:cfg.quota?.[k]||d,min,max,show:v=>v.file_writable})),
 field("file_grants","Grants","custom",{value:cfg.grants||[],render:fileGrantEditor})];
}
function fileShareConfig(v){
 if(!fileID(v.file_storage_id))throw new Error("Select a storage root.");
 const writable=!!v.file_writable,quota={max_bytes:0,max_files:0,max_pending_bytes:0,max_client_bytes:0};
 if(writable){const n=(k,min,max)=>fileInt(v["file_"+k],min,max,k.replaceAll("_"," "));quota.max_bytes=n("max_bytes",1,2**50);quota.max_files=n("max_files",1,100000000);quota.max_pending_bytes=n("max_pending_bytes",1,quota.max_bytes);quota.max_client_bytes=n("max_client_bytes",0,quota.max_bytes)}
 const seen=new Set(),grants=(v.file_grants||[]).map(g=>{
  if(!fileID(g.client_id)||!["allow","deny"].includes(g.effect)||!g.operations.length||new Set(g.operations).size!==g.operations.length)throw new Error("Check each grant's client, effect and operations.");
  const prefix=filePath(g.prefix||"");
  for(const op of g.operations){if(![...fileOperations,"copy"].includes(op)||(!writable&&g.effect==="allow"&&!["read","stat","list"].includes(op)))throw new Error("Read-only shares cannot allow mutation operations.");const key=JSON.stringify([g.client_id,prefix,g.effect,op]);if(seen.has(key))throw new Error("Duplicate client path grant.");seen.add(key)}
  return {client_id:g.client_id,prefix,effect:g.effect,operations:g.operations};
 });
 if(grants.length>128)throw new Error("Too many grants.");
 return {storage_id:v.file_storage_id,prefix:filePath(v.file_prefix||""),writable,quota,grants};
}
function FileServices({api,refresh,open,run,role,canWrite,notify,catalog}){
 const registry=useConnectivityRegistry(api,refresh),canEdit=role==="administrator";
 const [state,setState]=useState({data:null,error:""});
 useEffect(()=>{let live=true,timer;const sample=async()=>{if(document.visibilityState!=="hidden"){try{const data=await api("/file-services/status");if(live)setState({data,error:""})}catch(e){if(live)setState(s=>({...s,error:e.message}))}}if(live)timer=setTimeout(sample,5000)};sample();return()=>{live=false;clearTimeout(timer)}},[api,refresh]);
 const status=r=>run(async()=>{const d=await api("/connectivity/"+encoded(r.definition.id)+"/file-status");open({title:"File share status · "+r.definition.id,content:h(React.Fragment,null,h(State,{value:d.code}),recordDetail(["Share / storage revisions","r"+d.share_revision+" / r"+d.storage_revision],["Ledger initialized",d.initialized?"Yes":"No"],["Ledger revision",d.ledger_revision],["Committed bytes / limit",byteCount(d.committed_bytes)+" / "+byteCount(d.limits.max_bytes)],["Committed files / limit",fmt(d.committed_files)+" / "+fmt(d.limits.max_files)],["Pending bytes / limit",byteCount(d.pending_bytes)+" / "+byteCount(d.limits.max_pending_bytes)],["Pending files",fmt(d.pending_files)],["Pending uploads",fmt(d.pending_uploads)],["Dirty",d.dirty?"Yes":"No"],["Unresolved mutations",fmt(d.unresolved_mutations)],["Reconciliation required",fmt(d.reconciliation_required)],["Last reconciled",date(d.reconciled_at)]),h("p",{className:"muted small"},"Persisted ledger only; actual filesystem contents and mount health are not tested."))})},false);
 const inventory=r=>askConfirm(open,"Check inventory","Measure the share using a bounded read-only scan. This does not repair or clear ledger state.",async()=>{const d=await api("/connectivity/"+encoded(r.definition.id)+"/file-inventory","POST");return {message:"Inventory: "+d.code+(d.measured?" · "+byteCount(d.actual_bytes)+" / "+fmt(d.actual_files)+" files · ledger "+byteCount(d.ledger_bytes)+" / "+fmt(d.ledger_files)+" files · free "+byteCount(d.free_bytes):" · not measured")}},false);
 const d=state.data,r=d?.runtime,l=d?.ledger;
 return h(React.Fragment,null,h(PageHeading,{title:"File services",description:"Shared storage, scoped grants, transfer limits and publication health",actions:canEdit&&h(Button,{primary:true,disabled:registry.loading||!!registry.error,onClick:()=>editConnectivity(api,open,registry,"file-share",null)},"New file share")}),
 h(Panel,{title:"File shares"},registryTable(registry,"file-share",[["Share",definitionName],["Storage",x=>x.definition.file_share.storage_id],["Access",x=>x.definition.file_share.writable?"Writable":"Read-only"],["Byte quota",x=>x.definition.file_share.writable?byteCount(x.definition.file_share.quota.max_bytes):"—"],["Grants",x=>(x.definition.file_share.grants||[]).length],["Revision",x=>x.revision]],x=>editActions(api,open,registry,x,canEdit,[h(Button,{key:"status",onClick:()=>status(x)},"Status"),canEdit&&h(Button,{key:"inventory",disabled:!r?.enabled||!x.definition.file_share.writable,onClick:()=>inventory(x)},"Check inventory")]))),
 canWrite&&h(Panel,{title:"Protocol Fluxes"},h("div",{className:"actions"},...["file-service","sftp","webdav"].map(t=>h(Button,{key:t,onClick:()=>draftSpec(t,null,0,api,open,notify,refresh,catalog)},"New "+({ "file-service":"HTTPS",sftp:"SFTP",webdav:"WebDAV"}[t])+" draft")))),
 h(Panel,{title:"Transfer runtime"},state.error&&h("div",{className:"notice error",role:"alert"},state.error),!d?h(Empty,null,"Awaiting status…"):h(React.Fragment,null,h(State,{value:r.enabled?"Enabled":"Disabled"}),recordDetail(["Active operations",fmt(r.active_operations)+" / "+fmt(r.active_limit)],["Publications",fmt(r.publications)],["Uncertain publications",fmt(r.uncertain_publications)],["Finalization failures",fmt(r.finalization_failures)],["Sweep failures",fmt(r.sweep_failures)],["Last sweep",date(r.last_sweep_at)],["Sampled",r.sampled_at]),h("p",{className:"small muted"},"Process-local counters reset on restart. Deployment approval is separate from Flux configuration."),
 ...(r.protocols||[]).map(p=>h("div",{key:p.protocol,className:"card"},h("strong",null,p.protocol.toUpperCase()),recordDetail(["Uploads started / committed",fmt(p.uploads_started)+" / "+fmt(p.uploads_committed)],["Chunks checkpointed",fmt(p.chunks_checkpointed)],["Bytes received / sent",byteCount(p.bytes_received)+" / "+byteCount(p.bytes_sent)],["Read calls",fmt(p.read_calls)],["Mutations",fmt(p.mutations_completed)],["Canceled uploads",fmt(p.uploads_canceled)],["Failures / denied",fmt(p.failures)+" / "+fmt(p.denied)],["Limits / conflicts / timeouts",fmt(p.limits)+" / "+fmt(p.conflicts)+" / "+fmt(p.timeouts)]))))),
 h(Panel,{title:"Durable transfer ledger"},l?recordDetail(["Pending uploads",fmt(l.pending_uploads)],["Reserved bytes / files",byteCount(l.pending_bytes)+" / "+fmt(l.pending_files)],["Dirty shares",fmt(l.dirty_shares)],["Unresolved mutations",fmt(l.unresolved_mutations)],["Reconciliation required",fmt(l.reconciliation_required)]):h(Empty,null,"Awaiting ledger…")));
}
function fileSSHEnrollment(v){
 const ids=[...new Set(parseList(v.fluxes))],actions=["read","write"].filter(a=>v[a]),key=v.public_key.trim();
 if(!ids.length||ids.some(x=>!fileID(x))||!actions.length||ids.length*actions.length>64)throw new Error("Enter SFTP Flux IDs and select at least one scope.");
 if(key.length>4096||!/^(ssh-ed25519) [A-Za-z0-9+/]+={0,2}(?: [^\r\n]*)?$/.test(key))throw new Error("Paste one plain Ed25519 public key, not a private key.");
 return {label:v.label,public_key:key,scopes:ids.flatMap(id=>actions.map(action=>({resource:"flux:"+id,action}))),expires_in_seconds:fileInt(v.days,1,365,"Expiration days")*86400};
}
function SSHKeys({api,refresh,open,client}){
 const path="/clients/"+encoded(client.id)+"/ssh-keys",list=useList(api,path,refresh);
 const enroll=()=>open({title:"Enroll SSH public key",description:"Only Ed25519 public keys are accepted. Recent password confirmation is required. The client must be enabled; share grants are separate.",fields:[field("label","Label"),field("public_key","Ed25519 public key","textarea",{maxLength:4096}),field("fluxes","SFTP Flux IDs (comma-separated)"),field("read","Read scope","checkbox",{value:true}),field("write","Write scope","checkbox",{value:false}),field("days","Expiration (days)","number",{value:30,min:1,max:365})],submit:v=>api(path,"POST",fileSSHEnrollment(v))});
 return h(Panel,{title:"SSH keys · "+client.id,actions:h(Button,{primary:true,disabled:!client.enabled,onClick:enroll},"Enroll SSH key")},h(Listing,{list,keyFor:r=>r.fingerprint,columns:[["Label",r=>r.label],["Fingerprint",r=>h(Text,{value:r.fingerprint})],["Scopes",r=>r.scopes.map(s=>s.resource+" · "+s.action).join(", ")],["Expires",r=>date(r.expires_at)],["Last used",r=>date(r.last_used_at)],["Status",r=>r.revoked_at?"Revoked":r.expires_at<=Date.now()/1000?"Expired":"Active"]],actions:r=>!r.revoked_at&&h(Button,{danger:true,onClick:()=>askConfirm(open,"Revoke SSH key","Revoke this key? Existing operations must pass live authorization.",()=>api(path+"/"+encoded(r.fingerprint),"DELETE"),true)},"Revoke")}));
}
function sshHostKeyEditor(api,open,record){
 open({title:record?"Rotate SSH host key · "+record.id:"Import SSH host key",description:"Import an unencrypted Ed25519 private host key from a local file. It is sent only to Vault over the authenticated management connection. Grant the SFTP Flux access and pin its exact version; rotation requires explicit repinning.",fields:[...(!record?[field("id","Record ID"),field("name","Name")]:[]),field("key_file","SSH host private key file","file")],submit:async v=>{
  if(!v.key_file||v.key_file.size>65536)throw new Error("Select a host key file no larger than 64 KiB.");
  const value=await v.key_file.text();if(!/^-----BEGIN (?:OPENSSH PRIVATE KEY|PRIVATE KEY)-----/.test(value))throw new Error("Select an OpenSSH or PKCS#8 private key file.");
  return record?api("/vault/"+encoded(record.id)+"/rotate","POST",{value,expected_revision:record.revision}):api("/vault","POST",{id:v.id,name:v.name,type:"ssh-host-key",value});
 }});
}
