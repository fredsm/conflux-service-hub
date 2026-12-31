// Browser smoke against deterministic mocked HTTP responses. Real service API
// and authorization are independently exercised by Go and native tests.
const { chromium } = require("playwright");
const fs = require("node:fs");
const path = require("node:path");
const assert = require("node:assert/strict");
const assets = path.join(__dirname, "../internal/management");
const csp = fs.readFileSync(path.join(assets,"server.go"),"utf8").match(/Set\("Content-Security-Policy","([^"]+)"\)/)[1];
(async () => {
 const browser = await chromium.launch({headless:true,...(process.env.CHROMIUM_PATH?{executablePath:process.env.CHROMIUM_PATH,args:["--no-sandbox"]}:{})});
 try {
  const page = await browser.newPage({viewport:{width:1250,height:850}});
  const errors=[];page.on("pageerror",e=>errors.push(e.message));
  let signedIn=false,role="administrator",draft=null,httpDraft=null,httpActive=null,cdnDraft=null,cdnActive=null,purges=0,clientCerts=[],importedPair=false,cryptoRecord=null,cryptoGrants=[],fileDraft=null,networkDraft=null,sshKeys=[],policies=[],policyIDs=[],bearerCredentials=[],managedCertificates=[],authorities=[],csrRequests=[];
  const registry=new Map([
   ["draft-root",{revision:1,definition:{id:"draft-root",name:"Unapproved root",kind:"storage",storage:{root:"/srv/draft",backend:"local"}}}],
   ["private-trust",{revision:1,definition:{id:"private-trust",name:"Private trust",kind:"trust",trust:{mode:"custom",authorities:[{ref:"vault://ca",version:1}]}}}],
   ["edge-cert",{revision:1,definition:{id:"edge-cert",name:"Edge certificate",kind:"certificate-profile",certificate:{material:{ref:"vault://pair",version:1},trust_profile_id:"private-trust",usage:"server",names:["maps.home"]}}}]
  ]);
  let blueprintRecord=null, stage12Request=null, stage12Applied=false;let softwareRegistry=null;let workerGroup=null,workerDraft=null;const workerHistory=new Map();
  let updateChecks=0,updateJob={},pipelineDraft=null,pipelinePublished=null;
  let componentStatus=null,componentScenario="both",componentUnavailable=false;
  const componentRequests=[];
  function componentFixture(scenario){
   const core=scenario==="updater-only"||scenario==="current"?"v0.0.8":"v0.0.7";
   const updater=scenario==="core-only"||scenario==="current"?"v0.0.8":"v0.0.7";
   const digest="d".repeat(64);
   const plan={id:"a".repeat(64),release:"v0.0.8",manifest_digest:digest,core_from:core,core_version:"v0.0.8",source_schema:26,target_schema:26,core_status:scenario==="requires-updater"?"requires-updater":scenario==="incompatible"?"incompatible":core==="v0.0.8"?"current":"ready",updater_from:updater,updater_version:"v0.0.8",updater_sha256:"b".repeat(64),supervisor_from:"v0.0.7",supervisor_version:"v0.0.8",supervisor_manual:true,upgrade_core:core!=="v0.0.8",upgrade_updater:updater!=="v0.0.8"};
   return {current:core,updater_version:updater,supervisor_version:"v0.0.7",component_plan_protocol:1,replacement_protocol:1,key_ready:true,channel:"stable",automatic:"disabled",update_protocol:1,migration_protocol:1,job:{action:"check-plan",phase:"completed",started:1,finished:2},history:[],plan,plan_installable:scenario!=="current"&&scenario!=="incompatible",candidate:plan.upgrade_core&&plan.core_status==="ready"?{version:plan.core_version,schema:26,channel:"stable",digest,compatibility:"same-schema",notes:"Component release"}:undefined,updater_candidate:plan.upgrade_updater?{version:plan.updater_version,release:plan.release,digest}:undefined};
  }
  const catalog=[{id:"cdn",name:"Content Delivery",category:"Content",available:true},{id:"http-proxy",name:"HTTP Proxy",category:"Network",available:true},{id:"api-relay",name:"API Relay",category:"Network",available:true},{id:"file-service",name:"HTTPS File Service",available:true},{id:"sftp",name:"SFTP",available:true},{id:"webdav",name:"WebDAV",available:true},{id:"direct-handler",name:"Direct Handler",available:true},{id:"tcp-proxy",name:"TCP Proxy",available:true},{id:"udp-proxy",name:"UDP Relay",available:true},{id:"http-forward-proxy",name:"HTTP Forward Proxy",available:true}];
  const session={id:"mock-session",expires_at:Math.floor(Date.now()/1000)+3600};
  await page.route("https://conflux.test/**",async route=>{
   const u=new URL(route.request().url()),method=route.request().method();
   const respond=(data,status=200)=>route.fulfill({status,contentType:"application/json",body:JSON.stringify(data)});
   if(u.pathname==="/")return route.fulfill({contentType:"text/html",headers:{"Content-Security-Policy":csp},body:fs.readFileSync(path.join(assets,"index.html"))});
   if(u.pathname.startsWith("/ui/")){const name=u.pathname.slice(4);return route.fulfill({contentType:name.endsWith(".css")?"text/css":"text/javascript",body:fs.readFileSync(path.join(assets,"web",name))})}
   const p=u.pathname.replace("/management/v1","");
   if(p==="/auth/login"){signedIn=true;return respond({csrf_token:"mock"})}
   if(p==="/auth/logout"){signedIn=false;return route.fulfill({status:204})}
   if(!signedIn)return respond({error:{code:"authentication_required"}},401);
   if(p==="/auth/me")return respond({user:{id:"test-admin",username:"admin",role},session,csrf_token:"mock"});
   if(p==="/system")return respond({version:"test",database:"ready",connection:"HTTPS · Trusted reverse proxy"});
   if(p==="/updates"){
    assert.equal(role,"administrator");
    if(componentStatus){
     if(componentUnavailable&&method==="GET")return respond({error:{code:"update_control_unavailable"}},503);
     if(method==="POST"){
      assert.equal(route.request().headers()["x-csrf-token"],"mock");
      const req=route.request().postDataJSON();componentRequests.push(req);
      if(req.action==="check-plan"){assert.deepEqual(req,{action:"check-plan"});componentStatus=componentFixture(componentScenario)}
      else if(req.action==="check"||req.action==="check-updater"){
       assert.deepEqual(req,{action:req.action});const discovered=componentFixture(componentScenario);
       componentStatus={...discovered,plan:undefined,plan_installable:false,candidate:req.action==="check"?discovered.candidate:undefined,updater_candidate:req.action==="check-updater"?discovered.updater_candidate:undefined};
      }else if(req.action==="install-plan"){
       const plan=componentStatus.plan;assert.deepEqual(req,{action:"install-plan",version:plan.release,plan_id:plan.id});
       componentStatus={...componentStatus,plan:undefined,plan_installable:false,job:{action:"install-plan",phase:"handoff",started:3},combined:{plan,phase:"handoff",started:3}};
      }else if(req.action==="install"||req.action==="install-updater"){
       assert.equal(req.version,"v0.0.8");assert.equal(Object.hasOwn(req,"plan_id"),false);
       componentStatus={...componentStatus,job:{action:req.action,phase:"completed",started:3,finished:4}};
      }else throw new Error("Unexpected component request: "+JSON.stringify(req));
     }
     return respond(componentStatus);
    }
    if(method==="POST"){assert.equal(route.request().headers()["x-csrf-token"],"mock");assert.deepEqual(route.request().postDataJSON(),{action:"check"});updateChecks++;updateJob={action:"check",phase:"completed",started:Math.floor(Date.now()/1000),finished:Math.floor(Date.now()/1000)};}
    return respond({current:"v0.0.3",key_ready:true,channel:"stable",automatic:"disabled",supported_schema:11,replacement_protocol:1,updater_version:"v0.0.3",job:updateJob,history:[],candidate:{version:"v0.0.4",schema:11,notes:"Test release"}});
   }
   if(p==="/blueprints")return respond({items:blueprintRecord?[blueprintRecord]:[],deployment_available:true});
   if(p==="/blueprints/smoke-blueprint"&&method==="PUT"){assert.equal(role,"administrator");assert.equal(route.request().headers()["x-csrf-token"],"mock");const b=route.request().postDataJSON();assert.equal(b.expected_revision,0);assert.equal(b.definition.api_version,"conflux/blueprint/v1alpha1");assert.equal(b.definition.services[0].definition.settings.static_body,"hello");blueprintRecord={definition:b.definition,revision:1};return respond(blueprintRecord)}
   if(p==="/blueprint-deployments/preview"){assert.equal(role,"administrator");stage12Request=route.request().postDataJSON();assert.deepEqual(stage12Request,{id:"demo",blueprint_id:"smoke-blueprint",blueprint_revision:1,parameters:{},resources:{}});return respond({services:[{definition:{id:"demo-handler"}}],token:"p".repeat(64)})}
   if(p==="/blueprint-deployments/demo/instantiate"){assert.equal(role,"administrator");assert.deepEqual(route.request().postDataJSON(),{request:stage12Request,token:"p".repeat(64)});stage12Applied=true;return respond({deployment:{id:"demo",revision:1}})}
   if(p==="/topology/agents")return respond({items:[],listener_enabled:false});
   if(p==="/topology/assignments")return respond({items:[],listener_enabled:false});
   if(p==="/library")return respond(catalog);
   if(p==="/pipeline-operations")return respond({items:[{id:"identity",preserves_format:true},{id:"hash",preserves_format:false}]});
   if(p==="/pipelines")return respond({items:pipelinePublished?[pipelinePublished]:[]});
   if(p==="/pipeline-drafts")return respond({items:pipelineDraft?[pipelineDraft]:[]});
   if(p==="/pipeline-drafts/smoke-hash"&&method==="PUT"){assert.equal(route.request().headers()["x-csrf-token"],"mock");const b=route.request().postDataJSON();assert.equal(b.base_revision,0);assert.equal(b.definition.steps[0].operation,"hash");assert.deepEqual(b.definition.steps[0].hash,{algorithm:"sha256",encoding:"hex"});pipelineDraft={definition:b.definition,token:"p".repeat(64),base_revision:0};return respond(pipelineDraft)}
   if(p==="/pipeline-drafts/smoke-hash/validate"){assert.equal(route.request().postDataJSON().token,pipelineDraft.token);return respond({valid:true,output_format:"text",output_media_type:"text/plain",requires_vault:false})}
   if(p==="/pipeline-drafts/smoke-hash/publish"){assert.equal(route.request().postDataJSON().token,pipelineDraft.token);pipelinePublished={definition:pipelineDraft.definition,revision:1};pipelineDraft=null;return respond(pipelinePublished)}
   if(p==="/pipelines/smoke-hash/history")return respond({items:[pipelinePublished]});
   if(p==="/pipelines/smoke-hash/revisions/1")return respond(pipelinePublished);
   if(p==="/pipelines/smoke-hash/revisions/1/consumers")return respond({items:[],possibly_truncated:false});
   if(p==="/fluxes")return respond([httpActive,cdnActive].filter(Boolean));
   if(p==="/observability")return respond({sampled_at:"2026-12-22T20:00:00Z",health:role==="viewer"?"unknown":"degraded",components:{core:"ready",state_disk:"degraded",workers:"disabled"},process:{rss_bytes:67108864,goroutines:12},state_disk:{available_bytes:1048576,reserve_bytes:134217728,low:true,total_bytes:1073741824},database:{open:1,wait_count:2},database_layout:{pages:100,free_pages:2,page_bytes:4096},fluxes:{ready:1,enabled:2}});
   if(p==="/diagnostics/history"){const q=u.searchParams;assert.equal(method,"GET");if(q.get("kind")==="trace")return respond({enabled:false,entries:[],latest_sequence:0,more:false,next_after:0});const next=q.get("after")==="1";return respond({enabled:true,entries:[{sequence:next?2:1,time:"2026-12-22T20:00:00Z",component:"core",action:next?"maintenance.checkpoint":"ready",success:true}],latest_sequence:2,more:!next,next_after:next?2:1,history_lost:next});}
   if(p==="/events")return respond([]);
   if(p==="/software/registries")return respond({items:softwareRegistry?[softwareRegistry]:[]});
   if(p==="/software/registries/manual"&&method==="PUT"){assert.equal(role,"administrator");assert.equal(route.request().headers()["x-csrf-token"],"mock");const b=route.request().postDataJSON();assert.equal(b.expected_revision,0);assert.deepEqual(b.definition,{id:"manual",name:"Manual registry",provider:"manual",enabled:true});softwareRegistry={revision:1,definition:b.definition};return respond(softwareRegistry)}
   if(p==="/software/definitions")return respond({items:[]});
   if(p==="/software/acquisitions")return respond({items:[],acquisition_available:false});
   if(p==="/software/targets")return respond({items:[],planning_available:false});
   if(p==="/software/deployments")return respond({items:[]});
   if(p==="/software/publications")return respond({items:[],distribution_available:false});
   if(p==="/software/diagnostics")return respond({inventory:{},repository:{},target_catalog:"disabled",observations_live:false});
   if(p==="/worker-groups")return respond({items:workerGroup?[workerGroup]:[],next_cursor:"",execution_available:false});
   if(p==="/worker-diagnostics")return respond({sampled_at:new Date().toISOString(),supervisor_configured:false,execution_available:false,reconcile_busy:false,reconcile_attempts:0,reconcile_errors:0,max_processes:64,resource_limits_enforced:false,workers:[],retries:[],dispatch:{attempts:0,active:0,completed:0,failed:0,aborted:0}});
   if(p==="/worker-groups/api"&&method==="PUT"){assert.equal(role,"administrator");assert.equal(route.request().headers()["x-csrf-token"],"mock");const b=route.request().postDataJSON();assert.equal(b.expected_revision,workerGroup?.revision||0);assert.equal(b.definition.id,"api");assert.equal(b.definition.memory_bytes,0);workerGroup={definition:b.definition,revision:b.expected_revision+1};workerHistory.set(workerGroup.revision,workerGroup);return respond(workerGroup)}
   if(p.startsWith("/worker-groups/api/revisions/"))return respond(workerHistory.get(Number(p.split("/").at(-1))));
   if(p==="/flux-drafts/worker-smoke"&&method==="PUT"){const b=route.request().postDataJSON(),d=b.definition;assert.equal(d.runtime,"shared-worker");assert.equal(d.workerGroup,"api");assert.equal(d.workerGroupRevision,workerGroup.revision);assert.equal(d.type,"direct-handler");assert.equal(d.settings.mode,"static");assert.equal(b.expected_token,workerDraft?.token||"");workerDraft={definition:d,base_revision:0,token:String(workerGroup.revision).repeat(64)};return respond(workerDraft)}
   if(p==="/flux-drafts/worker-smoke/validate"){assert.equal(route.request().postDataJSON().token,workerDraft.token);return respond({valid:false,configuration_valid:true,activatable:false,execution_available:false,supported_execution:true,code:"runtime_unavailable"})}
   if(p==="/flux-drafts")return respond({items:[draft,httpDraft,cdnDraft,fileDraft,workerDraft,networkDraft].filter(Boolean),next_cursor:""});
   if(p==="/flux-drafts/ui-sftp"&&method==="PUT"){const b=route.request().postDataJSON(),d=b.definition;assert.equal(d.type,"sftp");assert.deepEqual(d.resourceRefs,["ui-share"]);assert.deepEqual(d.secretRefs,["vault://host"]);assert.equal(d.settings.host_key_version,1);assert.ok(!d.requestPipeline);fileDraft={definition:d,base_revision:0,token:"s".repeat(64)};return respond(fileDraft)}
   if(p==="/flux-drafts/ui-tcp"&&method==="PUT"){const b=route.request().postDataJSON(),d=b.definition;assert.equal(route.request().headers()["x-csrf-token"],"mock");assert.equal(d.type,"tcp-proxy");assert.equal(d.runtime,"embedded");assert.deepEqual(d.resourceRefs,["ui-tcp-edge","ui-tcp-target","ui-net-policy"]);assert.deepEqual(d.secretRefs,[]);assert.equal(d.settings.tls_mode,"plain");assert.ok(!("allow_socks5" in d.settings));assert.ok(!("requestPipeline" in d));networkDraft={definition:d,base_revision:0,token:"n".repeat(64)};return respond(networkDraft)}
   if(p==="/flux-drafts/ui-tcp/validate")return respond({configuration_valid:true,activatable:false,network_tested:false,pins:{listener_revision:1,destination_policy_revision:1,endpoint_revision:1}});
   if(p==="/file-services/status")return respond({runtime:{enabled:true,active_operations:0,active_limit:64,protocols:[{protocol:"sftp",uploads_committed:1}]},ledger:{pending_uploads:0,dirty_shares:0}});
   if(p==="/connectivity/ui-share/file-status")return respond({code:"ready",share_revision:1,storage_revision:1,initialized:true,limits:{max_bytes:1000,max_files:10,max_pending_bytes:500},committed_bytes:10,committed_files:1,pending_bytes:0,pending_files:0});
   if(p==="/clients/watch/ssh-keys"){if(method==="GET")return respond({items:sshKeys});const b=route.request().postDataJSON();assert.equal(route.request().headers()["x-csrf-token"],"mock");assert.ok(!("scopes" in b));sshKeys=[{...b,fingerprint:"c".repeat(64),expires_at:Math.floor(Date.now()/1000)+3600}];return respond(sshKeys[0],201)}
   if(p.startsWith("/clients/watch/ssh-keys/")&&method==="DELETE"){sshKeys=sshKeys.map(x=>({...x,revoked_at:Math.floor(Date.now()/1000)}));return route.fulfill({status:204})}
   if(p==="/flux-drafts/test-draft"&&method==="PUT"){
    assert.equal(route.request().headers()["x-csrf-token"],"mock");
    const body=route.request().postDataJSON();assert.equal(body.definition.id,"test-draft");assert.equal(body.base_revision,0);
    draft={definition:body.definition,base_revision:0,token:"x".repeat(64)};return respond(draft);
   }
   if(p==="/flux-drafts/test-draft/validate")return respond({valid:false,configuration_valid:false,activatable:false,code:"flux_not_activatable",storage_tested:false,network_tested:false});
   if(p==="/flux-drafts/http-relay"&&method==="PUT"){
    assert.equal(route.request().headers()["x-csrf-token"],"mock");
    const b=route.request().postDataJSON(),d=b.definition,s=d.settings;assert.equal(d.type,"api-relay");assert.equal(d.runtime,"embedded");assert.deepEqual(d.resourceRefs,["routing"]);assert.deepEqual(d.secretRefs,["vault://routing-token"]);assert.deepEqual(s.methods,["POST"]);assert.equal(s.upstream_id,"routing");assert.equal(s.path_mode,"fixed");assert.equal(s.upstream_path,"/route");assert.equal(s.query_mode,"none");assert.equal(s.auth_mode,"bearer");assert.equal(s.auth_ref,"vault://routing-token");assert.equal(s.streaming,true);assert.equal(s.max_request_bytes,2097152);assert.equal(s.request_idle_seconds,20);assert.equal(b.base_revision,0);
    httpDraft={definition:d,base_revision:0,token:"h".repeat(64)};return respond(httpDraft);
   }
   if(p==="/flux-drafts/http-relay/validate"){assert.equal(route.request().postDataJSON().token,httpDraft.token);return respond({valid:true,configuration_valid:true,activatable:true,network_tested:false})}
   if(p==="/flux-drafts/http-relay/activate"){assert.equal(route.request().postDataJSON().token,httpDraft.token);httpActive={id:"http-relay",name:"Routing relay",type:"api-relay",enabled:true,desiredRevision:1,observed:{state:"running",revision:1}};return respond({activation:"applied",record:{revision:1,definition:httpDraft.definition}})}
   if(p==="/fluxes/http-relay/http-metrics")return respond({id:"http-relay",type:"api-relay",desired_revision:1,metrics:{observed_revision:1,state:"running",available:true,sampled_at:new Date().toISOString(),counters:{started_at:new Date().toISOString(),requests:3,active:1,peak:1,completed:2,rejected:0,aborted:0,busy:0,timeouts:0,request_limit:0,response_limit:0,upstream_failures:0,request_bytes:2048,response_bytes:4096,response_2xx:2,response_3xx:0,response_4xx:0,response_5xx:0,duration_milliseconds:20}}});
   if(p==="/flux-drafts/ui-cdn"&&method==="PUT"){
    assert.equal(route.request().headers()["x-csrf-token"],"mock");
    const b=route.request().postDataJSON(),d=b.definition,s=d.settings;
    assert.equal(d.runtime,"embedded");assert.deepEqual(d.resourceRefs,["routing","ui-maps","ui-cache"]);assert.deepEqual(d.secretRefs,["vault://origin-key"]);
    assert.deepEqual(s.sources,[{kind:"remote",resource_id:"routing",prefix:"tiles",auth_mode:"api-key",auth_ref:"vault://origin-key",auth_header:"X-API-Key"},{kind:"local",resource_id:"ui-maps",prefix:"regional"}]);
    assert.equal(s.fallback_on_not_found,true);assert.equal(s.range_requests,true);assert.equal(s.cache_policy_id,"ui-cache");assert.equal(s.max_response_bytes,1099511627776);assert.equal(d.requestPipeline,"");
    cdnDraft={definition:d,base_revision:0,token:"c".repeat(64)};return respond(cdnDraft);
   }
   if(p==="/flux-drafts/ui-cdn/validate"){assert.equal(route.request().postDataJSON().token,cdnDraft.token);return respond({valid:true,configuration_valid:true,activatable:true,storage_tested:false,network_tested:false,source_revisions:{routing:1,"ui-maps":1},cache_revision:1})}
   if(p==="/flux-drafts/ui-cdn/activate"){assert.equal(route.request().postDataJSON().token,cdnDraft.token);cdnActive={id:"ui-cdn",name:"Map CDN",type:"cdn",enabled:true,desiredRevision:1,observed:{state:"running",revision:1}};cdnDraft=null;return respond({activation:"applied"})}
   if(p==="/fluxes/ui-cdn/http-metrics")return respond({id:"ui-cdn",type:"cdn",desired_revision:1,metrics:{observed_revision:1,state:"running",available:true,sampled_at:new Date().toISOString(),counters:{requests:3,active:0,peak:1,completed:3,rejected:0,aborted:0,duration_milliseconds:30,response_bytes:123,cache_enabled:true,cache_hits:2,cache_purges:purges,cache_range_hits:1,cache_range_fills:1,cdn_sources:[{kind:"remote",resource_id:"routing",revision:1,attempts:3,misses:1,completed:2,failures:0},{kind:"local",resource_id:"ui-maps",revision:1,attempts:1,misses:0,completed:1,failures:0}]}}});
   if(p==="/fluxes/ui-cdn/cache/purge"){assert.equal(role,"administrator");assert.equal(method,"POST");assert.equal(route.request().headers()["x-csrf-token"],"mock");assert.deepEqual(route.request().postDataJSON(),{expected_revision:1});purges++;return respond({purged:true})}
   if(p.endsWith("/storage-status"))return respond({revision:1,backend:"local",available:true,code:"ready",capabilities:{read:true,seek:true,write:false},active_readers:0,reader_limit:64,global_active_readers:1,global_reader_limit:256});
   if(p==="/connectivity")return respond({items:[...registry.values()],next_cursor:"",mode:"managed_service_listeners"});
   if(p==="/connectivity-diagnostics")return respond({started_at:new Date().toISOString(),sampled_at:new Date().toISOString(),reconcile_attempts:1,reconcile_errors:0,protected_addresses:["127.0.0.1:8443","127.0.0.1:8444"],network_resources:{limits:{sessions:512,buffer_bytes:134217728,destination_setups:32},active_sessions:0,active_streams:0,active_datagrams:0,reserved_buffer_bytes:0,active_destination_setups:0},network_security:{limits:{sources:4096,handshakes:64},tracked_sources:0,active_handshakes:0},upstream:{attempts:0,configuration_rejected:0,transport_failed:0,responses_opened:0},listeners:[...registry.values()].filter(x=>x.definition.listener).map(x=>({id:x.definition.id,address:x.definition.listener.address,protocol:x.definition.listener.protocol,desired_revision:x.revision,observed_revision:x.definition.listener.enabled?x.revision:0,desired_enabled:x.definition.listener.enabled,state:x.definition.listener.enabled?"running":"disabled",code:x.definition.listener.enabled?"ready":"disabled",counters:{requests:3,admitted:0,dispatched:0,invalid_requests:0,authentication_denied:1,policy_denied:0,no_route:2,unavailable:0,active_requests:0,peak_requests:1,connections:3,active_connections:0,peak_connections:1,tls_guard_rejected:0}}))});
   if(p==="/connectivity-route-preview"&&method==="POST"){assert.equal(route.request().headers()["x-csrf-token"],"mock");const b=route.request().postDataJSON();assert.equal(b.listener_id,"maps-edge");assert.equal(b.host,"maps.home");return respond({code:"matched",matched:true,listener_enabled:true,authentication:"bearer",host_declared:true,route_id:"maps-route",route:{path_prefix:"/maps"},required_scope:{resource:"flux:maps",action:"read"},method_allowed:true,target_desired:"missing"})}
   if(p.endsWith("/tls-status"))return respond({revision:1,valid:true,code:"valid",certificate:{sha256:"a".repeat(64),not_before:Math.floor(Date.now()/1000)-10,not_after:Math.floor(Date.now()/1000)+86400,chain_length:1}});
   if(p.endsWith("/transport-status"))return respond({revision:1,valid:true,network_tested:false,code:"configuration_valid",checked_at:new Date().toISOString()});
   if(p.startsWith("/connectivity/")&&method==="PUT"){
    assert.equal(role,"administrator");assert.equal(route.request().headers()["x-csrf-token"],"mock");const b=route.request().postDataJSON(),id=p.split("/")[2],old=registry.get(id);assert.equal(b.definition.id,id);assert.equal(b.expected_revision,old?.revision||0);if(id==="ui-share"){assert.equal(b.definition.file_share.storage_id,"ui-maps");assert.deepEqual(b.definition.file_share.grants,[{client_id:"watch",prefix:"",effect:"allow",operations:["read","stat","list"]}])}if(id==="routing")assert.deepEqual(b.definition.upstream.allowed_cidrs,["192.168.20.15/32"]);if(id==="ui-cache")assert.deepEqual(b.definition.cache_policy,{mode:"disk",max_bytes:67108864,max_object_bytes:16777216,default_ttl_seconds:60,max_ttl_seconds:3600,cache_ranges:true,segment_bytes:1048576});if(id==="ui-maps")assert.deepEqual(b.definition.storage,{root:"/srv/conflux/maps",backend:"local",writable:false});if(id==="maps-edge"&&!old)assert.equal(b.definition.listener.enabled,false);const rec={definition:b.definition,revision:(old?.revision||0)+1};registry.set(id,rec);return respond(rec)
   }
   if(p==="/certificate-requests"&&method==="GET")return respond({items:csrRequests,next_cursor:""});
   if(p==="/certificate-requests/import"&&method==="POST"){assert.equal(route.request().headers()["x-csrf-token"],"mock");const b=route.request().postDataJSON();assert.deepEqual(b,{id:"ui-csr",name:"External CSR",usage:"server",csr_pem:"fixture public CSR"});const r={id:b.id,name:b.name,type:"csr-request",version:1,revision:1,created_at:1,usage:b.usage,common_name:"external.home",names:["external.home"],public_key_algorithm:"ECDSA",key_custody:"external",sha256:"a".repeat(64),csr_pem:b.csr_pem};csrRequests.push(r);return respond(r,201)}
   if(p==="/certificate-requests/ui-csr/sign"&&method==="POST"){assert.equal(route.request().headers()["x-csrf-token"],"mock");assert.deepEqual(route.request().postDataJSON(),{expected_revision:1,csr_sha256:"a".repeat(64),issuer_id:"ui-root",issuer_revision:1,days:90});const record={id:"ui-csr",name:"External CSR",type:"issued-public",enabled:true,version:2,revision:2};managedCertificates.push(record);csrRequests=[];return respond({...record,issuance:{issuer_id:"ui-root",key_custody:"external",serial:"csr01"},certificate_pem:"fixture public certificate chain"},201)}
   if(p==="/certificate-requests/ui-csr")return respond(csrRequests[0]);
   if(p==="/certificate-authorities"&&method==="GET")return respond({items:authorities,next_cursor:""});
   if(p==="/certificate-authorities"&&method==="POST"){assert.equal(route.request().headers()["x-csrf-token"],"mock");const b=route.request().postDataJSON();assert.deepEqual(b,{id:"ui-root",name:"UI root",common_name:"Home Root",days:1825});const record={id:b.id,name:b.name,type:"ca-keypair",enabled:true,version:1,revision:1};authorities.push(record);return respond(record,201)}
   if(p==="/certificate-authorities/ui-root/issue"&&method==="POST"){assert.equal(route.request().headers()["x-csrf-token"],"mock");const b=route.request().postDataJSON();assert.deepEqual(b,{id:"ui-issued",name:"Issued server",issuer_revision:1,usage:"server",common_name:"issued.home",names:["issued.home"],days:90});const record={id:b.id,name:b.name,type:"tls-keypair",enabled:true,version:1,revision:1};managedCertificates.push(record);return respond({...record,status:"current",issuance:{issuer_id:"ui-root",issuer_version:1,purpose:"server",serial:"abc1",fingerprint:"f".repeat(64),not_after:Math.floor(Date.now()/1000)+86400}},201)}
   if(p==="/certificate-authorities/ui-root/retire"&&method==="POST"){assert.equal(route.request().headers()["x-csrf-token"],"mock");assert.deepEqual(route.request().postDataJSON(),{expected_revision:1});authorities[0]={...authorities[0],enabled:false,revision:2};return respond(authorities[0])}
   if(p==="/certificate-authorities/ui-root")return respond({...authorities[0],status:"current",certificates:[{sha256:"e".repeat(64),subject:"CN=Home Root",issuer:"CN=Home Root",serial:"02",not_before:Math.floor(Date.now()/1000)-10,not_after:Math.floor(Date.now()/1000)+86400,ca:true,self_signed:true,public_key_algorithm:"ECDSA",signature_algorithm:"ECDSA-SHA256"}]});
   if(p==="/certificates")return respond({items:managedCertificates,next_cursor:""});
   if(p==="/certificates/self-signed"&&method==="POST"){assert.equal(route.request().headers()["x-csrf-token"],"mock");const b=route.request().postDataJSON();assert.deepEqual(b,{id:"ui-self-signed",name:"UI self-signed",usage:"server",common_name:"edge.home",names:["edge.home","127.0.0.1"],days:90});const record={id:b.id,name:b.name,type:"tls-keypair",enabled:true,version:1,revision:1};managedCertificates.push(record);return respond(record,201)}
   if(p==="/certificates/ui-self-signed")return respond({...managedCertificates[0],status:"current",certificates:[{sha256:"d".repeat(64),subject:"CN=edge.home",issuer:"CN=edge.home",serial:"01",not_before:Math.floor(Date.now()/1000)-10,not_after:Math.floor(Date.now()/1000)+86400,ca:false,self_signed:true,usages:["server"],dns_names:["edge.home"],ip_addresses:["127.0.0.1"],public_key_algorithm:"ECDSA",signature_algorithm:"ECDSA-SHA256"}]});
   if(p==="/vault"&&method==="POST"){assert.equal(route.request().headers()["x-csrf-token"],"mock");const b=route.request().postDataJSON();if(b.type==="encryption-key"){assert.equal(b.value,Buffer.alloc(32,7).toString("base64"));cryptoRecord={id:b.id,name:b.name,type:b.type,version:1,revision:1,enabled:true};return respond(cryptoRecord,201)}assert.equal(b.type,"tls-keypair");assert.equal(b.value.private_key_pem,"fixture private key");assert.equal(b.value.certificate_pem,"fixture chain");importedPair=true;return respond({id:b.id,version:1},201)}
   if(p==="/clients")return respond({items:[{id:"watch",name:"Watch",enabled:true,policy_ids:policyIDs}],next_cursor:""});
   if(p==="/policies")return respond({items:policies,next_cursor:""});
   if(p==="/policies/shared-read"&&method==="PUT"){const b=route.request().postDataJSON();assert.deepEqual(b,{name:"Shared read",enabled:true,rules:[{effect:"allow",resource:"management:system",action:"read",methods:["GET"]}],expected_revision:0});policies=[{...b,id:"shared-read",revision:1,assigned_clients:0}];return respond(policies[0],201)}
   if(p==="/clients/watch/policies/shared-read"&&method==="PUT"){policyIDs=["shared-read"];policies[0].assigned_clients=1;return route.fulfill({status:204})}
   if(p==="/clients/watch/credentials"){if(method==="GET")return respond({items:bearerCredentials});const b=route.request().postDataJSON();assert.deepEqual(b,{label:"UI token",expires_in_seconds:30*86400});const credential={id:"token-id",label:b.label,client_id:"watch",expires_at:Math.floor(Date.now()/1000)+30*86400};bearerCredentials=[credential];return respond({credential,token:"fixture-token"},201)}
   if(p==="/clients/watch/certificates"){if(method==="GET")return respond({items:clientCerts,next_cursor:""});assert.equal(method,"POST");assert.equal(route.request().headers()["x-csrf-token"],"mock");const b=route.request().postDataJSON();assert.equal(b.trust_profile_id,"private-trust");assert.equal(b.certificate_pem,"fixture public leaf");assert.ok(!("private_key_pem" in b));const cert={fingerprint:"b".repeat(64),label:b.label,trust_profile_id:b.trust_profile_id,expires_at:Math.floor(Date.now()/1000)+3600,certificate_not_after:Math.floor(Date.now()/1000)+3600};clientCerts=[cert];return respond(cert,201)}
   if(p.startsWith("/clients/watch/certificates/")&&method==="DELETE"){assert.equal(route.request().headers()["x-csrf-token"],"mock");clientCerts=clientCerts.map(x=>({...x,revoked_at:Math.floor(Date.now()/1000)}));return route.fulfill({status:204})}
   if(p==="/vault"&&method==="GET")return respond({items:cryptoRecord?[cryptoRecord]:[]});
   if(p==="/vault/ui-key/versions")return respond({items:[{version:1,key_version:1}]});
   if(p==="/vault/ui-key/grants")return respond({items:["processor"]});
   if(p==="/vault/ui-key/crypto-grants")return respond({items:cryptoGrants});
   if(p==="/vault/ui-key/crypto-grants/processor/encrypt"&&method==="PUT"){assert.equal(route.request().headers()["x-csrf-token"],"mock");cryptoGrants=[{flux_id:"processor",operation:"encrypt"}];return route.fulfill({status:204})}
   if(p==="/vault/status")return respond({active_key_version:1,key_versions:1});
   if(p==="/roles")return respond([{id:"administrator",name:"Administrator",permissions:["management.flux.write"]}]);
   if(p==="/auth/sessions"||["/users","/clients","/policies","/vault","/sessions","/audit"].includes(p))return respond({items:[],next_cursor:""});
   return respond({error:{code:"not_found"}},404);
  });
  await page.goto("https://conflux.test/");
  await page.getByLabel("Username").fill("admin");
  await page.getByLabel("Password",{exact:true}).fill("test password");
  await page.getByRole("button",{name:"Sign in",exact:true}).click();
  await page.getByRole("heading",{name:"Overview",exact:true}).waitFor();
  assert.equal(await page.locator(".shell").evaluate(el=>getComputedStyle(el).display),"grid");
  // Section labels must remain visually distinct from both normal and selected navigation items.
  const sidebarStyles=await page.getByRole("navigation",{name:"Workspace"}).evaluate(nav=>{const style=selector=>getComputedStyle(nav.querySelector(selector));return {section:style(".navlabel").backgroundColor,weight:style(".navlabel").fontWeight,normal:style("button:not(.active)").backgroundColor,selected:style("button.active").backgroundColor};});
  assert.equal(sidebarStyles.weight,"700");assert.notEqual(sidebarStyles.section,sidebarStyles.normal);assert.notEqual(sidebarStyles.section,sidebarStyles.selected);
  await page.getByText("HTTPS · Trusted reverse proxy",{exact:true}).waitFor();
  await page.getByRole("button",{name:"Operations",exact:true}).click();
  await page.getByRole("heading",{name:"Operations",exact:true}).waitFor();
  await page.getByText("64 MiB",{exact:true}).waitFor();
  await page.getByText("Low space",{exact:true}).waitFor();
  await page.getByRole("button",{name:"Next page",exact:true}).click();
  await page.getByRole("cell",{name:"maintenance.checkpoint",exact:true}).waitFor();
  await page.getByText("Some older history has been overwritten.",{exact:false}).waitFor();
  assert.match(await page.getByRole("link",{name:"Export filtered page"}).getAttribute("href"),/after=1/);
  await page.getByLabel("History type",{exact:true}).selectOption("trace");
  await page.getByRole("button",{name:"Apply filters",exact:true}).click();
  await page.getByText("Request tracing is disabled on this host.",{exact:true}).waitFor();
  await page.getByRole("button",{name:"Open Update Manager",exact:true}).waitFor();
  await page.getByRole("button",{name:"Update Manager",exact:true}).click();
  await page.getByRole("heading",{name:"Update Manager",exact:true}).waitFor();
  await page.getByText("v0.0.4",{exact:true}).waitFor();
  await page.getByRole("button",{name:"Install now"}).waitFor();
  await page.getByRole("button",{name:"Check updater",exact:true}).waitFor();
  await page.getByRole("button",{name:"Check for updates",exact:true}).click();
  await page.getByRole("button",{name:"Confirm",exact:true}).click();
  await page.getByRole("status").filter({hasText:"Update request accepted. Monitor the progress below."}).waitFor();
  assert.equal(updateChecks,1);
  await page.getByText("completed",{exact:true}).waitFor();
  // A newer broker advertises component planning; legacy fallback above must
  // remain usable for the first step upgrading from v0.0.7.
  componentStatus={...componentFixture("both"),plan:undefined,candidate:undefined,updater_candidate:undefined,plan_installable:false};
  await page.getByRole("heading",{name:"Component versions",exact:true}).waitFor();
  const checkComponents=async()=>{await page.getByRole("button",{name:"Check for updates",exact:true}).click();await page.getByRole("dialog",{name:"Check for updates"}).getByRole("button",{name:"Confirm",exact:true}).click();await page.getByRole("dialog").waitFor({state:"hidden"})};
  await checkComponents();
  await page.getByText("Updater first, then Core + Migrator.",{exact:false}).waitFor();
  await page.getByText("Local installer required",{exact:true}).waitFor();
  assert.equal(await page.getByRole("button",{name:/install supervisor/i}).count(),0);
  assert.equal(await page.getByRole("button",{name:"Install Core only"}).isEnabled(),true);
  assert.equal(await page.getByRole("button",{name:"Install updater only"}).isEnabled(),true);
  await page.getByRole("button",{name:"Install recommended update"}).click();
  const approved=page.getByRole("dialog",{name:"Install recommended update"});
  await approved.getByText("Updater is replaced and verified first.",{exact:false}).waitFor();
  await approved.getByRole("button",{name:"Cancel",exact:true}).click();
  assert.deepEqual(componentRequests,[{action:"check-plan"}]);
  await page.getByRole("button",{name:"Install recommended update"}).click();
  await approved.getByRole("button",{name:"Confirm",exact:true}).click();
  await page.getByText("Waiting for the supervisor to commit",{exact:false}).waitFor();
  assert.deepEqual(componentRequests.at(-1),{action:"install-plan",version:"v0.0.8",plan_id:"a".repeat(64)});
  assert.equal(await page.getByRole("button",{name:"Check for updates"}).isDisabled(),true);
  assert.equal(await page.getByRole("button",{name:"Install Core only"}).isDisabled(),true);
  assert.equal(await page.getByRole("button",{name:"Install updater only"}).isDisabled(),true);
  componentUnavailable=true;
  await page.getByRole("alert").filter({hasText:"Status will retry automatically"}).waitFor();
  assert.equal(await page.getByRole("button",{name:"Check for updates"}).isDisabled(),true);
  componentUnavailable=false;
  componentStatus={...componentStatus,current:"v0.0.8",updater_version:"v0.0.8",combined:{...componentStatus.combined,phase:"completed",finished:4},job:{...componentStatus.job,phase:"completed",finished:4},candidate:undefined,updater_candidate:undefined};
  await page.getByText("Waiting for the supervisor to commit",{exact:false}).waitFor({state:"hidden"});
  await page.getByRole("alert").filter({hasText:"Status will retry automatically"}).waitFor({state:"hidden"});
  assert.equal(await page.getByRole("button",{name:"Check for updates"}).isEnabled(),true);
  componentScenario="core-only";await checkComponents();
  await page.getByText("Core + Migrator only. Updater remains unchanged.",{exact:false}).waitFor();
  assert.equal(await page.getByRole("button",{name:"Install updater only"}).isDisabled(),true);
  await page.getByRole("button",{name:"Install Core only"}).click();
  await page.getByRole("dialog",{name:"Install Core v0.0.8"}).getByRole("button",{name:"Confirm",exact:true}).click();
  await page.getByRole("dialog").waitFor({state:"hidden"});
  assert.deepEqual(componentRequests.at(-1),{action:"install",version:"v0.0.8"});
  componentScenario="updater-only";await checkComponents();
  await page.getByText("Updater only. Core remains online.",{exact:false}).waitFor();
  assert.equal(await page.getByRole("button",{name:"Install Core only"}).isDisabled(),true);
  await page.getByRole("button",{name:"Install updater only"}).click();
  await page.getByRole("dialog",{name:"Install updater v0.0.8"}).getByRole("button",{name:"Confirm",exact:true}).click();
  await page.getByRole("dialog").waitFor({state:"hidden"});
  assert.deepEqual(componentRequests.at(-1),{action:"install-updater",version:"v0.0.8"});
  componentScenario="requires-updater";await checkComponents();
  await page.getByText("New updater required",{exact:true}).waitFor();
  assert.equal(await page.getByRole("button",{name:"Install Core only"}).isDisabled(),true);
  assert.equal(await page.getByRole("button",{name:"Install recommended update"}).isEnabled(),true);
  componentScenario="incompatible";await checkComponents();
  await page.getByText("Recommended update unavailable",{exact:true}).waitFor();
  assert.equal(await page.getByRole("button",{name:"Install recommended update"}).count(),0);
  assert.equal(await page.getByRole("button",{name:"Install updater only"}).isEnabled(),true);
  componentScenario="current";await checkComponents();
  await page.getByText("Core and Updater are up to date",{exact:true}).waitFor();
  assert.equal(await page.getByRole("button",{name:"Install recommended update"}).count(),0);
  componentScenario="core-only";
  await page.getByRole("button",{name:"Check Core only",exact:true}).click();
  await page.getByRole("dialog",{name:"Check Core only"}).getByRole("button",{name:"Confirm",exact:true}).click();
  await page.getByRole("dialog").waitFor({state:"hidden"});
  await page.getByText("Independently checked",{exact:true}).waitFor();
  assert.equal(await page.getByRole("button",{name:"Install Core only"}).isEnabled(),true);
  assert.equal(await page.getByRole("button",{name:"Install recommended update"}).count(),0);
  componentScenario="updater-only";
  await page.getByRole("button",{name:"Check updater only",exact:true}).click();
  await page.getByRole("dialog",{name:"Check updater only"}).getByRole("button",{name:"Confirm",exact:true}).click();
  await page.getByRole("dialog").waitFor({state:"hidden"});
  assert.equal(await page.getByRole("button",{name:"Install updater only"}).isEnabled(),true);
  await page.getByRole("button",{name:"Fluxes",exact:true}).click();
  await page.getByRole("button",{name:"New draft"}).click();
  await page.getByLabel("Flux ID",{exact:true}).fill("test-draft");
  await page.getByLabel("Name",{exact:true}).fill("Test draft");
  await page.getByLabel("Source 1 resource",{exact:true}).selectOption("draft-root");
  await page.getByRole("button",{name:"Save",exact:true}).click();
  await page.getByRole("cell",{name:"test-draft",exact:true}).waitFor();
  await page.getByRole("button",{name:"Validate",exact:true}).click();
  await page.getByRole("dialog",{name:"CDN validation · test-draft"}).waitFor();
  await page.getByText("Invalid configuration",{exact:true}).waitFor();
  await page.getByRole("button",{name:"Close",exact:true}).click();
  await page.getByRole("button",{name:"Resources",exact:true}).click();
  await page.getByRole("button",{name:"New upstream",exact:true}).click();
  await page.getByLabel("Upstream ID",{exact:true}).fill("routing");
  await page.getByLabel("Name",{exact:true}).fill("Routing engine");
  await page.getByLabel("Origin",{exact:true}).fill("https://routing.home:9443");
  await page.getByLabel("Allowed destination CIDRs",{exact:true}).fill("192.168.20.15/32");
  await page.getByRole("button",{name:"Save",exact:true}).click();
  await page.getByText("routing.home:9443",{exact:false}).waitFor();
  await page.getByRole("button",{name:"Check configuration"}).click();
  await page.getByText("No · DNS and connection are not attempted",{exact:true}).waitFor();
  await page.getByRole("button",{name:"Close",exact:true}).click();
  // Stage 7S: manage storage metadata and disk range cache policy.
  await page.getByRole("button",{name:"New storage root",exact:true}).click();
  await page.getByLabel("Storage root ID",{exact:true}).fill("ui-maps");
  await page.getByLabel("Name",{exact:true}).fill("UI maps");
  await page.getByLabel("Absolute storage root",{exact:true}).fill("/srv/conflux/maps");
  await page.getByRole("button",{name:"Save",exact:true}).click();
  const mapsRow=page.getByRole("row").filter({hasText:"UI maps"});
  await mapsRow.getByRole("button",{name:"Check storage",exact:true}).click();
  await page.getByRole("dialog",{name:"Storage status · ui-maps"}).waitFor();
  await page.getByText("Separate file-share and deployment approval required",{exact:true}).waitFor();
  await page.getByRole("button",{name:"Close",exact:true}).click();
  await page.getByRole("button",{name:"New cache policy",exact:true}).click();
  await page.getByLabel("Cache policy ID",{exact:true}).fill("ui-cache");
  await page.getByLabel("Name",{exact:true}).fill("UI cache");
  await page.getByLabel("Cache mode",{exact:true}).selectOption("disk");
  await page.getByLabel("Cache aligned byte ranges",{exact:true}).check();
  await page.getByRole("button",{name:"Save",exact:true}).click();
  await page.getByRole("row").filter({hasText:"UI cache"}).getByRole("button",{name:"Edit",exact:true}).click();
  assert.equal(await page.getByLabel("Range segment size (bytes)",{exact:true}).inputValue(),"1048576");
  await page.getByRole("button",{name:"Close",exact:true}).click();
  // Stage 6: build, validate and publish an immutable processing definition.
  await page.getByRole("button",{name:"Pipelines",exact:true}).click();
  await page.getByRole("button",{name:"New pipeline",exact:true}).click();
  await page.getByLabel("Pipeline ID",{exact:true}).fill("smoke-hash");
  await page.getByLabel("Pipeline name",{exact:true}).fill("Smoke hash");
  await page.getByLabel("Operation",{exact:true}).selectOption("hash");
  await page.getByLabel("Output format",{exact:true}).selectOption("text");
  await page.getByRole("button",{name:"Save pipeline draft",exact:true}).click();
  await page.getByRole("cell",{name:"Smoke hash · smoke-hash",exact:true}).waitFor();
  await page.getByRole("button",{name:"Validate",exact:true}).click();
  await page.getByRole("dialog",{name:"Pipeline validation"}).waitFor();
  await page.getByRole("button",{name:"Close",exact:true}).click();
  await page.getByRole("button",{name:"Publish",exact:true}).click();
  await page.getByRole("button",{name:"Confirm",exact:true}).click();
  await page.getByRole("button",{name:"History",exact:true}).click();
  await page.getByRole("button",{name:"Inspect",exact:true}).click();
  await page.getByRole("heading",{name:"Consumers",exact:true}).waitFor();
  await page.getByRole("button",{name:"Close",exact:true}).click();
  // Stage 5: create/edit/validate/activate a typed relay using the registry.
  await page.getByRole("button",{name:"Fluxes",exact:true}).click();
  await page.getByRole("button",{name:"New draft",exact:true}).click();
  await page.getByLabel("Flux ID",{exact:true}).fill("http-relay");
  await page.getByLabel("Name",{exact:true}).fill("Routing relay");
  await page.getByLabel("Capability",{exact:true}).selectOption("api-relay");
  assert.equal(await page.getByLabel("Path mapping",{exact:true}).inputValue(),"fixed");
  assert.equal(await page.getByLabel("Query parameters",{exact:true}).inputValue(),"none");
  await page.getByLabel("Upstream",{exact:true}).selectOption("routing");
  await page.getByLabel("Upstream path",{exact:true}).fill("/route");
  await page.getByLabel("Upstream authentication",{exact:true}).selectOption("bearer");
  await page.getByLabel("Vault credential reference",{exact:true}).fill("vault://routing-token");
  await page.getByLabel("Enable on activation",{exact:true}).check();
  await page.getByLabel("Enable large payload streaming",{exact:true}).check();
  await page.getByLabel("Maximum request bytes",{exact:true}).fill("2097152");
  await page.getByLabel("Request idle timeout (seconds)",{exact:true}).fill("20");
  await page.getByRole("button",{name:"Save",exact:true}).click();
  let relayDraftRow=page.getByRole("row").filter({has:page.getByRole("cell",{name:"http-relay",exact:true})});
  await relayDraftRow.getByRole("button",{name:"Edit",exact:true}).click();
  assert.equal(await page.getByLabel("Vault credential reference",{exact:true}).inputValue(),"vault://routing-token");
  assert.equal(await page.getByLabel("Maximum request bytes",{exact:true}).inputValue(),"2097152");
  await page.getByRole("button",{name:"Close",exact:true}).click();
  await relayDraftRow.getByRole("button",{name:"Validate",exact:true}).click();
  await page.getByRole("status").filter({hasText:"Configuration is activatable."}).waitFor();
  await relayDraftRow.getByRole("button",{name:"Activate",exact:true}).click();
  await page.getByRole("button",{name:"Confirm",exact:true}).click();
  await page.getByRole("button",{name:"HTTP activity",exact:true}).click();
  await page.getByText("4 KiB",{exact:true}).waitFor();
  await page.getByRole("button",{name:"Close",exact:true}).click();
  // Stage 7: typed source order, security references, validation and purge.
  await page.getByRole("button",{name:"New draft",exact:true}).click();
  await page.getByLabel("Flux ID",{exact:true}).fill("ui-cdn");
  await page.getByLabel("Name",{exact:true}).fill("Map CDN");
  await page.getByLabel("Capability",{exact:true}).selectOption("cdn");
  await page.getByLabel("Number of sources (ordered, fallback only on not found)",{exact:true}).selectOption("2");
  await page.getByLabel("Source 1 resource",{exact:true}).selectOption("ui-maps");
  await page.getByLabel("Source 1 relative prefix",{exact:true}).fill("regional");
  await page.getByLabel("Source 2 type",{exact:true}).selectOption("remote");
  await page.getByLabel("Source 2 resource",{exact:true}).selectOption("routing");
  await page.getByLabel("Source 2 relative prefix",{exact:true}).fill("tiles");
  await page.getByLabel("Source 2 origin authentication",{exact:true}).selectOption("api-key");
  await page.getByLabel("Source 2 Vault credential reference",{exact:true}).fill("vault://origin-key");
  await page.getByLabel("Source 2 API key header",{exact:true}).fill("X-API-Key");
  await page.getByRole("button",{name:"Move earlier",exact:true}).click();
  assert.equal(await page.getByLabel("Source 1 type",{exact:true}).inputValue(),"remote");
  assert.equal(await page.getByLabel("Source 1 Vault credential reference",{exact:true}).inputValue(),"vault://origin-key");
  await page.getByLabel("Cache policy",{exact:true}).selectOption("ui-cache");
  await page.getByLabel("Maximum response bytes",{exact:true}).fill("1099511627776");
  await page.getByLabel("Enable on activation",{exact:true}).check();
  assert.equal(await page.getByLabel("Request or direct pipeline ID",{exact:true}).count(),0);
  await page.setViewportSize({width:390,height:844});
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth),true);
  await page.setViewportSize({width:1250,height:850});
  await page.getByRole("button",{name:"Save",exact:true}).click();
  const cdnRow=page.getByRole("row").filter({has:page.getByRole("cell",{name:"ui-cdn",exact:true})});
  await cdnRow.getByRole("button",{name:"Edit",exact:true}).click();
  assert.equal(await page.getByLabel("Source 1 resource",{exact:true}).inputValue(),"routing");
  assert.equal(await page.getByLabel("Source 2 relative prefix",{exact:true}).inputValue(),"regional");
  await page.getByRole("button",{name:"Close",exact:true}).click();
  await cdnRow.getByRole("button",{name:"Validate",exact:true}).click();
  await page.getByRole("dialog",{name:"CDN validation · ui-cdn"}).waitFor();
  await page.getByText("No · origin is not contacted",{exact:true}).waitFor();
  await page.getByRole("button",{name:"Close",exact:true}).click();
  await cdnRow.getByRole("button",{name:"Activate",exact:true}).click();
  await page.getByRole("button",{name:"Confirm",exact:true}).click();
  const activeCDN=page.getByRole("row").filter({hasText:"Map CDN"});
  await activeCDN.getByRole("button",{name:"HTTP activity",exact:true}).click();
  await page.getByRole("heading",{name:"Source activity",exact:true}).waitFor();
  await page.getByRole("button",{name:"Purge cache",exact:true}).click();
  await page.getByRole("button",{name:"Confirm",exact:true}).click();
  await page.getByRole("dialog",{name:"Purge CDN cache"}).waitFor({state:"hidden"});
  assert.equal(purges,1);
  await page.getByRole("button",{name:"Listeners",exact:true}).click();
  await page.getByRole("button",{name:"New listener",exact:true}).click();
  await page.getByLabel("Listener ID",{exact:true}).fill("maps-edge");
  await page.getByLabel("Name",{exact:true}).fill("Maps edge");
  await page.getByLabel("Server certificate profile",{exact:true}).selectOption("edge-cert");
  assert.equal(await page.getByLabel("Enable listener and bind socket").isChecked(),false);
  await page.getByRole("button",{name:"Save",exact:true}).click();
  await page.getByRole("button",{name:"Enable",exact:true}).click();
  await page.getByRole("button",{name:"Confirm",exact:true}).click();
  await page.getByRole("button",{name:"Disable",exact:true}).waitFor();
  await page.getByRole("button",{name:"Routes",exact:true}).click();
  await page.getByRole("button",{name:"New route",exact:true}).click();
  await page.getByLabel("Route ID",{exact:true}).fill("maps-route");
  await page.getByLabel("Name",{exact:true}).fill("Maps route");
  await page.getByLabel("Listener",{exact:true}).selectOption("maps-edge");
  await page.getByLabel("Host (or *)",{exact:true}).fill("maps.home");
  await page.getByLabel("Path prefix",{exact:true}).fill("/maps");
  await page.getByLabel("Target Flux ID",{exact:true}).fill("maps");
  await page.getByRole("button",{name:"Save",exact:true}).click();
  await page.getByRole("button",{name:"Preview route",exact:true}).click();
  await page.getByLabel("Listener",{exact:true}).selectOption("maps-edge");
  await page.getByLabel("Host without port",{exact:true}).fill("maps.home");
  await page.getByRole("button",{name:"Preview",exact:true}).click();
  await page.getByText("flux:maps · read",{exact:true}).waitFor();
  await page.getByRole("button",{name:"Close",exact:true}).click();
  await page.getByRole("button",{name:"Certificates & trust",exact:true}).click();
  await page.getByRole("row").filter({hasText:"Edge certificate"}).getByRole("button",{name:"Check TLS"}).click();
  await page.getByText("a".repeat(64),{exact:true}).waitFor();
  await page.getByRole("button",{name:"Close",exact:true}).click();
  await page.getByRole("button",{name:"Import TLS keypair",exact:true}).click();
  await page.getByLabel("Vault record ID",{exact:true}).fill("fixture-pair");
  await page.getByLabel("Name",{exact:true}).fill("Fixture pair");
  await page.getByLabel("Public certificate chain (PEM)",{exact:true}).fill("fixture chain");
  await page.getByLabel("Private key PEM file",{exact:true}).setInputFiles({name:"fixture.key",mimeType:"text/plain",buffer:Buffer.from("fixture private key")});
  await page.getByRole("button",{name:"Import",exact:true}).click();
  await page.getByText("TLS material imported into Vault.",{exact:false}).waitFor();
  assert.equal(importedPair,true);
  assert.equal(await page.getByText("fixture private key",{exact:true}).count(),0);
  await page.getByRole("button",{name:"Clients",exact:true}).click();
  await page.getByRole("button",{name:"Certificates",exact:true}).click();
  await page.getByRole("button",{name:"Enroll certificate",exact:true}).click();
  await page.getByLabel("Label",{exact:true}).fill("Watch certificate");
  await page.getByLabel("Private trust profile",{exact:true}).selectOption("private-trust");
  await page.getByLabel("Public client certificate chain (PEM)",{exact:true}).fill("fixture public leaf");
  await page.getByRole("button",{name:"Enroll",exact:true}).click();
  await page.getByRole("cell",{name:"Watch certificate",exact:true}).waitFor();
  await page.getByRole("button",{name:"Revoke",exact:true}).click();
  await page.getByRole("button",{name:"Confirm",exact:true}).click();
  await page.getByText("Revoked",{exact:true}).waitFor();
  await page.getByRole("button",{name:"Connectivity diagnostics",exact:true}).click();
  await page.getByRole("heading",{name:"Listener activity",exact:true}).waitFor();
  await page.getByText("1 auth · 0 policy",{exact:true}).waitFor();
  await page.setViewportSize({width:390,height:844});
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth),true);
  await page.setViewportSize({width:1250,height:850});
  for(const label of ["Users & roles","Clients","Credentials","Access policies","Vault","Sessions","Audit log","My account"]){
   await page.locator("nav").getByRole("button",{name:label,exact:true}).click();
   await page.getByRole("heading",{name:label,exact:true}).first().waitFor();
  }
  await page.getByRole("button",{name:"Access policies",exact:true}).click();
  await page.getByRole("button",{name:"New policy",exact:true}).click();
  await page.getByLabel("Policy ID",{exact:true}).fill("shared-read");
  await page.getByLabel("Name",{exact:true}).fill("Shared read");
  await page.getByLabel("Resource 1",{exact:true}).selectOption("management:system");
  await page.getByText("Method conditions — all applicable",{exact:true}).click();
  await page.getByLabel("GET",{exact:true}).check();
  await page.getByRole("button",{name:"Save",exact:true}).click();
  await page.getByRole("cell",{name:"Shared read",exact:true}).waitFor();
  await page.getByRole("button",{name:"Clients",exact:true}).click();
  await page.getByRole("button",{name:"Manage policies",exact:true}).click();
  await page.getByLabel("Access policy",{exact:true}).selectOption("shared-read");
  await page.getByRole("button",{name:"Save",exact:true}).click();
  await page.getByRole("cell",{name:"shared-read",exact:true}).waitFor();
  await page.locator("nav").getByRole("button",{name:"Credentials",exact:true}).click();
  await page.getByRole("combobox",{name:"Credential type",exact:true}).waitFor();
  await page.getByLabel("Client",{exact:true}).selectOption("watch");
  await page.getByRole("button",{name:"Issue credential",exact:true}).click();
  await page.getByLabel("Label",{exact:true}).fill("UI token");
  await page.getByRole("button",{name:"Save",exact:true}).click();
  await page.getByText("fixture-token",{exact:true}).waitFor();
  await page.getByRole("button",{name:"Close",exact:true}).click();
  await page.locator("nav").getByRole("button",{name:"Certificate manager",exact:true}).click();
  await page.getByRole("button",{name:"Generate self-signed",exact:true}).click();
  await page.getByLabel("Certificate ID",{exact:true}).fill("ui-self-signed");
  await page.getByLabel("Name",{exact:true}).fill("UI self-signed");
  await page.getByLabel("Common name",{exact:true}).fill("edge.home");
  await page.getByLabel("Server DNS names or IP addresses (comma-separated)",{exact:true}).fill("edge.home,127.0.0.1");
  await page.getByRole("button",{name:"Generate",exact:true}).click();
  await page.getByRole("cell",{name:"UI self-signed",exact:true}).waitFor();
  await page.getByRole("button",{name:"Inspect",exact:true}).click();
  await page.getByRole("dialog",{name:"Certificate details · UI self-signed",exact:true}).waitFor();
  await page.getByText("ECDSA-SHA256",{exact:true}).waitFor();
  await page.getByRole("button",{name:"Close",exact:true}).click();
  await page.locator("nav").getByRole("button",{name:"Certificate authorities",exact:true}).click();
  await page.getByRole("button",{name:"Create private CA",exact:true}).click();
  await page.getByLabel("Authority ID",{exact:true}).fill("ui-root");
  await page.getByLabel("Name",{exact:true}).fill("UI root");
  await page.getByLabel("Common name",{exact:true}).fill("Home Root");
  await page.getByRole("button",{name:"Create CA",exact:true}).click();
  await page.getByRole("cell",{name:"UI root",exact:true}).waitFor();
  await page.getByRole("button",{name:"Inspect",exact:true}).click();
  await page.getByRole("dialog",{name:"Authority details · UI root",exact:true}).waitFor();
  await page.getByText("ECDSA-SHA256",{exact:true}).waitFor();
  await page.getByRole("button",{name:"Close",exact:true}).click();
  await page.getByRole("button",{name:"Issue certificate",exact:true}).click();
  await page.getByLabel("Certificate ID",{exact:true}).fill("ui-issued");
  await page.getByLabel("Name",{exact:true}).fill("Issued server");
  await page.getByLabel("Common name",{exact:true}).fill("issued.home");
  await page.getByLabel("Server DNS names or IP addresses (comma-separated)",{exact:true}).fill("issued.home");
  await page.getByRole("button",{name:"Issue",exact:true}).click();
  await page.getByRole("dialog",{name:"Certificate issued · Issued server",exact:true}).waitFor();
  await page.getByText("abc1",{exact:true}).waitFor();
  await page.getByRole("button",{name:"Close",exact:true}).click();
  await page.locator("nav").getByRole("button",{name:"Certificate requests",exact:true}).click();
  await page.getByRole("button",{name:"Import CSR",exact:true}).click();
  await page.getByLabel("Request ID",{exact:true}).fill("ui-csr");
  await page.getByLabel("Name",{exact:true}).fill("External CSR");
  await page.getByLabel("Public CSR (PEM)",{exact:true}).fill("fixture public CSR");
  await page.getByRole("dialog").getByRole("button",{name:"Import CSR",exact:true}).click();
  await page.getByRole("dialog",{name:"Certificate request · External CSR",exact:true}).waitFor();
  await page.getByRole("button",{name:"Close",exact:true}).click();
  await page.getByRole("cell",{name:"External CSR",exact:true}).waitFor();
  await page.getByRole("button",{name:"Sign CSR",exact:true}).click();
  await page.getByLabel("Issuing authority",{exact:true}).selectOption("ui-root");
  await page.getByRole("dialog").getByRole("button",{name:"Sign CSR",exact:true}).click();
  await page.getByRole("dialog",{name:"CSR signed · External CSR",exact:true}).waitFor();
  assert.equal(await page.getByLabel("Public certificate chain (PEM)",{exact:true}).inputValue(),"fixture public certificate chain");
  await page.getByRole("button",{name:"Close",exact:true}).click();
  await page.locator("nav").getByRole("button",{name:"Certificate authorities",exact:true}).click();
  await page.getByRole("button",{name:"Retire",exact:true}).click();
  await page.getByRole("button",{name:"Retire CA",exact:true}).click();
  await page.getByRole("cell",{name:"Retired",exact:true}).waitFor();
  await page.locator("nav").getByRole("button",{name:"Certificate manager",exact:true}).click();
  await page.getByRole("cell",{name:"Issued server",exact:true}).waitFor();
  await page.getByRole("button",{name:"Vault",exact:true}).click();
  await page.getByRole("button",{name:"New secret",exact:true}).click();
  await page.getByLabel("Record ID",{exact:true}).fill("ui-key");
  await page.getByLabel("Name",{exact:true}).fill("UI key");
  await page.getByLabel("Type",{exact:true}).selectOption("encryption-key");
  await page.getByLabel("Secret value",{exact:true}).fill(Buffer.alloc(32,7).toString("base64"));
  await page.getByRole("button",{name:"Save",exact:true}).click();
  await page.getByRole("cell",{name:"UI key",exact:true}).waitFor();
  await page.getByRole("button",{name:"Versions & grants",exact:true}).click();
  await page.getByRole("button",{name:"Grant operation",exact:true}).click();
  await page.getByLabel("Flux ID",{exact:true}).fill("processor");
  await page.getByRole("button",{name:"Save",exact:true}).click();
  await page.getByRole("cell",{name:"encrypt",exact:true}).waitFor();
  // Stage 8: typed share, protocol draft and public-key enrollment.
  await page.getByRole("button",{name:"File services",exact:true}).click();
  await page.getByRole("heading",{name:"Transfer runtime",exact:true}).waitFor();
  await page.getByRole("button",{name:"New file share",exact:true}).click();
  await page.getByLabel("File share ID",{exact:true}).fill("ui-share");
  await page.getByLabel("Name",{exact:true}).fill("UI share");
  await page.getByLabel("Storage root",{exact:true}).selectOption("ui-maps");
  await page.getByRole("button",{name:"Add grant",exact:true}).click();
  await page.getByLabel("Grant 1 client ID",{exact:true}).fill("watch");
  await page.getByRole("button",{name:"Save",exact:true}).click();
  await page.getByText("UI share",{exact:true}).waitFor();
  await page.getByRole("row").filter({hasText:"UI share"}).getByRole("button",{name:"Status",exact:true}).click();
  await page.getByText("Ledger initialized",{exact:true}).waitFor();
  await page.getByRole("button",{name:"Close",exact:true}).click();
  await page.getByRole("button",{name:"New SFTP draft",exact:true}).click();
  await page.getByLabel("Flux ID",{exact:true}).fill("ui-sftp");
  await page.getByLabel("Name",{exact:true}).fill("UI SFTP");
  await page.getByLabel("File share",{exact:true}).selectOption("ui-share");
  await page.getByLabel("Vault SSH host key reference",{exact:true}).fill("vault://host");
  await page.getByRole("button",{name:"Save",exact:true}).click();
  await page.getByRole("dialog").waitFor({state:"hidden"});
  assert.equal(fileDraft.definition.id,"ui-sftp");
  // Stage 11: typed endpoint, destination policy, listener and TCP draft.
  await page.getByRole("button",{name:"Network services",exact:true}).click();
  await page.getByRole("heading",{name:"Network runtime and security",exact:true}).waitFor();
  await page.getByRole("button",{name:"New network endpoint",exact:true}).click();
  await page.getByLabel("Network endpoint ID",{exact:true}).fill("ui-tcp-target");
  await page.getByLabel("Name",{exact:true}).fill("TCP target");
  await page.getByLabel("Destination host (canonical DNS name or IP)",{exact:true}).fill("127.0.0.1");
  await page.getByLabel("Destination port",{exact:true}).fill("19004");
  await page.getByRole("button",{name:"Save",exact:true}).click();
  await page.getByText("TCP target",{exact:true}).waitFor();
  await page.getByRole("button",{name:"New destination policy",exact:true}).click();
  await page.getByLabel("Destination policy ID",{exact:true}).fill("ui-net-policy");
  await page.getByLabel("Name",{exact:true}).fill("Network policy");
  await page.getByLabel("Allow exact hosts",{exact:true}).fill("127.0.0.1");
  await page.getByLabel("Allow exact ports",{exact:true}).fill("19004");
  await page.getByLabel("Allow cidrs",{exact:true}).fill("127.0.0.1/32");
  await page.getByLabel("Allow explicitly listed loopback destinations",{exact:true}).check();
  await page.getByRole("button",{name:"Add destination route",exact:true}).click();
  await page.getByLabel("Destination route 1 ID",{exact:true}).fill("local");
  await page.getByLabel("Destination route 1 Exact hosts",{exact:true}).fill("127.0.0.1");
  await page.getByLabel("Destination route 1 Exact ports",{exact:true}).fill("19004");
  await page.getByLabel("Destination route 1 CIDRs",{exact:true}).fill("127.0.0.1/32");
  await page.getByRole("button",{name:"Save",exact:true}).click();
  await page.getByText("Network policy",{exact:true}).waitFor();
  assert.deepEqual(registry.get("ui-net-policy").definition.destination_policy.routes,[{id:"local",protocol:"tcp",hosts:["127.0.0.1"],ports:[19004],cidrs:["127.0.0.1/32"]}]);
  await page.getByRole("button",{name:"New listener",exact:true}).click();
  await page.getByLabel("Listener ID",{exact:true}).fill("ui-tcp-edge");
  await page.getByLabel("Name",{exact:true}).fill("TCP edge");
  await page.getByLabel("Bind address and port",{exact:true}).fill("127.0.0.1:19001");
  await page.getByLabel("Exclusive network Flux ID",{exact:true}).fill("ui-tcp");
  await page.getByLabel("Allowed source CIDRs",{exact:true}).fill("127.0.0.1/32");
  await page.getByRole("button",{name:"Save",exact:true}).click();
  await page.getByText("TCP edge",{exact:true}).waitFor();
  assert.deepEqual(registry.get("ui-tcp-edge").definition.listener.network,{flux_id:"ui-tcp",source_cidrs:["127.0.0.1/32"]});
  await page.getByRole("button",{name:"New TCP Proxy draft",exact:true}).click();
  await page.getByLabel("Flux ID",{exact:true}).fill("ui-tcp");
  await page.getByLabel("Name",{exact:true}).fill("UI TCP");
  await page.getByLabel("Network listener",{exact:true}).selectOption("ui-tcp-edge");
  await page.getByLabel("Network endpoint",{exact:true}).selectOption("ui-tcp-target");
  await page.getByLabel("Destination policy",{exact:true}).selectOption("ui-net-policy");
  assert.equal(await page.getByLabel("Runtime",{exact:true}).count(),0);
  assert.equal(await page.getByLabel("Request or direct pipeline ID",{exact:true}).count(),0);
  await page.getByRole("button",{name:"Save",exact:true}).click();
  await page.getByRole("dialog").waitFor({state:"hidden"});
  assert.equal(networkDraft.definition.id,"ui-tcp");
  await page.getByRole("button",{name:"Fluxes",exact:true}).click();
  await page.getByRole("row").filter({hasText:"UI TCP"}).getByRole("button",{name:"Validate",exact:true}).click();
  await page.getByRole("heading",{name:"Network validation · ui-tcp",exact:true}).waitFor();
  await page.getByRole("button",{name:"Close",exact:true}).click();

  await page.getByRole("button",{name:"Clients",exact:true}).click();
  await page.getByRole("button",{name:"SSH keys",exact:true}).click();
  await page.getByRole("button",{name:"Enroll SSH key",exact:true}).click();
  await page.getByLabel("Label",{exact:true}).fill("Watch SSH");
  await page.getByLabel("Ed25519 public key",{exact:true}).fill("ssh-ed25519 AAAA fixture");
  await page.getByRole("button",{name:"Save",exact:true}).click();
  await page.getByRole("cell",{name:"Watch SSH",exact:true}).waitFor();
  await page.getByRole("button",{name:"Revoke",exact:true}).click();
  await page.getByRole("button",{name:"Confirm",exact:true}).click();
  await page.getByText("Revoked",{exact:true}).waitFor();
  await page.getByRole("button",{name:"Overview",exact:true}).click();
  // Stage 9: typed group revision, placement draft, validation and repinning.
  await page.getByRole("button",{name:"Worker groups",exact:true}).click();
  await page.getByText("Worker execution unavailable",{exact:true}).waitFor();
  await page.getByRole("heading",{name:"Worker processes",exact:true}).waitFor();
  await page.getByRole("button",{name:"New worker group",exact:true}).click();
  await page.getByLabel("Worker group ID",{exact:true}).fill("api");
  await page.getByLabel("Group name",{exact:true}).fill("API group");
  await page.getByLabel("Enable group",{exact:true}).check();
  await page.getByRole("button",{name:"Save",exact:true}).click();
  await page.getByText("API group",{exact:true}).waitFor();
  await page.getByRole("button",{name:"New Direct Handler draft",exact:true}).click();
  await page.getByLabel("Flux ID",{exact:true}).fill("worker-smoke");
  await page.getByLabel("Name",{exact:true}).fill("Worker smoke");
  await page.getByLabel("Runtime",{exact:true}).selectOption("shared-worker");
  await page.getByLabel("Worker group revision",{exact:true}).selectOption("api@1");
  await page.getByRole("button",{name:"Save",exact:true}).click();
  await page.getByRole("dialog").waitFor({state:"hidden"});
  await page.getByRole("button",{name:"Fluxes",exact:true}).click();
  const workerRow=page.getByRole("row").filter({hasText:"Worker smoke"});
  await workerRow.waitFor();
  assert.equal(await workerRow.getByRole("button",{name:"Activate",exact:true}).isDisabled(),true);
  await workerRow.getByRole("button",{name:"Validate",exact:true}).click();
  await page.getByRole("dialog",{name:"Worker validation · worker-smoke"}).waitFor();
  await page.getByText("Runtime activation unavailable",{exact:true}).waitFor();
  await page.getByRole("button",{name:"Close",exact:true}).click();
  await page.getByRole("button",{name:"Worker groups",exact:true}).click();
  await page.getByRole("row").filter({hasText:"API group"}).getByRole("button",{name:"Edit",exact:true}).click();
  await page.getByLabel("Maximum Fluxes",{exact:true}).fill("12");
  await page.getByRole("button",{name:"Save",exact:true}).click();
  await page.getByRole("cell",{name:"r2",exact:true}).waitFor();
  await page.getByRole("button",{name:"Revision lookup",exact:true}).click();
  await page.getByLabel("Revision",{exact:true}).fill("1");
  await page.getByRole("button",{name:"View revision",exact:true}).click();
  await page.getByRole("dialog",{name:"Worker group · r1"}).waitFor();
  await page.getByRole("button",{name:"Close",exact:true}).click();
  await page.getByRole("button",{name:"Fluxes",exact:true}).click();
  await workerRow.getByRole("button",{name:"Edit",exact:true}).click();
  assert.equal(await page.getByLabel("Runtime",{exact:true}).inputValue(),"shared-worker");
  assert.equal(await page.getByLabel("Worker group revision",{exact:true}).inputValue(),"api@1");
  await page.getByLabel("Worker group revision",{exact:true}).selectOption("api@2");
  await page.getByRole("button",{name:"Save",exact:true}).click();
  await workerRow.getByText(/Shared · api @r2/).waitFor();
  await page.getByRole("button",{name:"Overview",exact:true}).click();
  // Stage 10: typed registry creation, disabled runtime and diagnostics.
  await page.getByRole("button",{name:"Software management",exact:true}).click();
  await page.getByRole("button",{name:"New registry",exact:true}).click();
  await page.getByLabel("ID",{exact:true}).fill("manual");
  await page.getByLabel("Name",{exact:true}).fill("Manual registry");
  await page.getByLabel("Enabled",{exact:true}).check();
  await page.getByRole("button",{name:"Save",exact:true}).click();
  await page.getByText("Manual registry · manual",{exact:true}).waitFor();
  await page.getByRole("button",{name:"Deployments",exact:true}).click();
  await page.getByText("Planning unavailable or disabled.",{exact:true}).waitFor();
  assert.equal(await page.getByRole("button",{name:"New deployment",exact:true}).count(),0);
  await page.getByRole("button",{name:"Diagnostics",exact:true}).click();
  await page.getByText("Last reported, not live",{exact:true}).waitFor();
  await page.getByRole("button",{name:"Overview",exact:true}).click();
  // Stage 12: typed Blueprint creation and explicit preview/approval, no automatic apply.
  await page.getByRole("button",{name:"Blueprints",exact:true}).click();
  await page.getByRole("button",{name:"New Blueprint",exact:true}).click();
  await page.getByLabel("Blueprint ID",{exact:true}).fill("smoke-blueprint");
  await page.getByLabel("Blueprint name",{exact:true}).fill("Smoke Blueprint");
  await page.getByLabel("Static response",{exact:true}).fill("hello");
  await page.getByRole("button",{name:"Save",exact:true}).click();
  await page.getByRole("cell",{name:"Smoke Blueprint",exact:true}).waitFor();
  await page.getByRole("button",{name:"Instantiate",exact:true}).click();
  await page.getByLabel("Deployment ID",{exact:true}).fill("demo");
  await page.getByRole("button",{name:"Preview",exact:true}).click();
  await page.getByRole("dialog",{name:"Deployment preview"}).waitFor();
  assert.equal(stage12Applied,false);
  await page.getByRole("button",{name:"Approve and apply",exact:true}).click();
  await page.getByRole("dialog").waitFor({state:"hidden"});
  assert.equal(stage12Applied,true);
  await page.getByRole("button",{name:"Remote agents",exact:true}).click();
  await page.getByText("Remote-agent listener is not enabled.",{exact:false}).waitFor();
  assert.equal(await page.getByRole("button",{name:"Approve assignment",exact:true}).isDisabled(),true);
  await page.getByRole("button",{name:"Overview",exact:true}).click();
  if(process.env.UI_SCREENSHOT)await page.screenshot({path:process.env.UI_SCREENSHOT});
  await page.getByRole("button",{name:"Sign out",exact:true}).click();
  await page.getByRole("heading",{name:"Sign in",exact:true}).waitFor();
  role="operator";
  await page.getByLabel("Username").fill("operator");await page.getByLabel("Password",{exact:true}).fill("test password");
  await page.getByRole("button",{name:"Sign in",exact:true}).click();
  await page.getByRole("heading",{name:"Overview",exact:true}).waitFor();
  await page.getByRole("button",{name:"Listeners",exact:true}).click();
  await page.getByText("Maps edge",{exact:true}).waitFor();
  assert.equal(await page.getByRole("button",{name:"New listener",exact:true}).count(),0);
  assert.equal(await page.getByRole("button",{name:"Disable",exact:true}).count(),0);
  await page.getByRole("button",{name:"File services",exact:true}).click();
  await page.getByText("UI share",{exact:true}).waitFor();
  assert.equal(await page.getByRole("button",{name:"New file share",exact:true}).count(),0);
  assert.equal(await page.getByRole("button",{name:"Check inventory",exact:true}).count(),0);
  assert.equal(await page.getByRole("button",{name:"New SFTP draft",exact:true}).count(),1);
  await page.getByRole("button",{name:"Network services",exact:true}).click();
  await page.getByText("TCP target",{exact:true}).waitFor();
  assert.equal(await page.getByRole("button",{name:"New network endpoint",exact:true}).count(),0);
  assert.equal(await page.getByRole("button",{name:"New TCP Proxy draft",exact:true}).count(),1);
  await page.getByRole("button",{name:"Worker groups",exact:true}).click();
  await page.getByText("API group",{exact:true}).waitFor();
  assert.equal(await page.getByRole("button",{name:"New worker group",exact:true}).count(),0);
  await page.getByRole("button",{name:"Sign out",exact:true}).click();
  await page.getByRole("heading",{name:"Sign in",exact:true}).waitFor();
  role="security-administrator";
  await page.getByLabel("Username").fill("security");await page.getByLabel("Password",{exact:true}).fill("test password");
  await page.getByRole("button",{name:"Sign in",exact:true}).click();
  await page.getByRole("heading",{name:"Overview",exact:true}).waitFor();
  await page.getByRole("button",{name:"Certificates & trust",exact:true}).click();
  await page.getByText("Edge certificate",{exact:true}).waitFor();
  assert.equal(await page.getByRole("button",{name:"New certificate profile",exact:true}).count(),0);
  assert.equal(await page.getByRole("button",{name:"Import TLS keypair",exact:true}).count(),1);
  await page.getByRole("button",{name:"Sign out",exact:true}).click();
  await page.getByRole("heading",{name:"Sign in",exact:true}).waitFor();
  role="viewer";
  await page.getByLabel("Username").fill("viewer");await page.getByLabel("Password",{exact:true}).fill("test password");
  await page.getByRole("button",{name:"Sign in",exact:true}).click();
  await page.getByRole("heading",{name:"Overview",exact:true}).waitFor();
  await page.getByRole("button",{name:"Operations",exact:true}).click();
  await page.getByRole("heading",{name:"Operations",exact:true}).waitFor();
  await page.getByRole("heading",{name:"Component health",exact:true}).waitFor();
  assert.equal(await page.getByRole("button",{name:"Open Update Manager",exact:true}).count(),0);
  assert.equal(await page.getByRole("button",{name:"Git repositories",exact:true}).count(),0);
  await page.getByRole("button",{name:"Blueprints",exact:true}).click();
  await page.getByRole("cell",{name:"Smoke Blueprint",exact:true}).waitFor();
  assert.equal(await page.getByRole("button",{name:"New Blueprint",exact:true}).count(),0);
  assert.equal(await page.getByRole("button",{name:"Instantiate",exact:true}).count(),0);
  assert.equal(await page.getByRole("button",{name:"Vault",exact:true}).count(),0);
  assert.equal(await page.getByRole("button",{name:"Update Manager",exact:true}).count(),0);
  assert.equal(await page.getByRole("button",{name:"Listeners",exact:true}).count(),0);
  assert.equal(await page.getByRole("button",{name:"File services",exact:true}).count(),0);
  assert.equal(await page.getByRole("button",{name:"Network services",exact:true}).count(),0);
  await page.getByRole("button",{name:"Fluxes",exact:true}).click();
  assert.equal(await page.getByRole("button",{name:"New draft",exact:true}).count(),0);
  await page.getByRole("row").filter({hasText:"Map CDN"}).getByRole("button",{name:"HTTP activity",exact:true}).click();
  await page.getByRole("heading",{name:"Source activity",exact:true}).waitFor();
  assert.equal(await page.getByRole("button",{name:"Purge cache",exact:true}).count(),0);
  await page.getByRole("button",{name:"Close",exact:true}).click();
  await page.getByRole("row").filter({hasText:"Routing relay"}).getByRole("button",{name:"HTTP activity",exact:true}).click();
  await page.getByText("4 KiB",{exact:true}).waitFor();
  await page.getByRole("button",{name:"Close",exact:true}).click();
  await page.getByRole("button",{name:"Pipelines",exact:true}).click();
  await page.getByRole("cell",{name:"Smoke hash · smoke-hash",exact:true}).waitFor();
  assert.equal(await page.getByRole("button",{name:"New pipeline",exact:true}).count(),0);
  await page.getByRole("button",{name:"Software management",exact:true}).click();
  await page.getByText("Manual registry · manual",{exact:true}).waitFor();
  assert.equal(await page.getByRole("button",{name:"New registry",exact:true}).count(),0);
  assert.deepEqual(errors,[]);
  console.log("Management React browser smoke passed.");
 } finally {await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1});
