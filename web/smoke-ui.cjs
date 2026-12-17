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
  let signedIn=false,role="administrator",draft=null,clientCerts=[],importedPair=false;
  const registry=new Map([
   ["private-trust",{revision:1,definition:{id:"private-trust",name:"Private trust",kind:"trust",trust:{mode:"custom",authorities:[{ref:"vault://ca",version:1}]}}}],
   ["edge-cert",{revision:1,definition:{id:"edge-cert",name:"Edge certificate",kind:"certificate-profile",certificate:{material:{ref:"vault://pair",version:1},trust_profile_id:"private-trust",usage:"server",names:["maps.home"]}}}]
  ]);
  let updateChecks=0,updateJob={};
  const catalog=[{id:"cdn",name:"Content Delivery",category:"Content",available:false}];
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
   if(p==="/updates"){assert.equal(role,"administrator");if(method==="POST"){assert.equal(route.request().headers()["x-csrf-token"],"mock");assert.deepEqual(route.request().postDataJSON(),{action:"check"});updateChecks++;updateJob={action:"check",phase:"completed",started:Math.floor(Date.now()/1000),finished:Math.floor(Date.now()/1000)};}return respond({current:"v0.0.3",key_ready:true,channel:"stable",automatic:"disabled",supported_schema:11,job:updateJob,history:[],candidate:{version:"v0.0.4",schema:11,notes:"Test release"}})}
   if(p==="/library")return respond(catalog);
   if(p==="/fluxes"||p==="/events")return respond([]);
   if(p==="/flux-drafts")return respond({items:draft?[draft]:[],next_cursor:""});
   if(p==="/flux-drafts/test-draft"&&method==="PUT"){
    assert.equal(route.request().headers()["x-csrf-token"],"mock");
    const body=route.request().postDataJSON();assert.equal(body.definition.id,"test-draft");assert.equal(body.base_revision,0);
    draft={definition:body.definition,base_revision:0,token:"x".repeat(64)};return respond(draft);
   }
   if(p==="/flux-drafts/test-draft/validate")return respond({valid:false,code:"flux_not_activatable"});
   if(p==="/connectivity")return respond({items:[...registry.values()],next_cursor:"",mode:"managed_service_listeners"});
   if(p==="/connectivity-diagnostics")return respond({started_at:new Date().toISOString(),sampled_at:new Date().toISOString(),reconcile_attempts:1,reconcile_errors:0,protected_addresses:["127.0.0.1:8443","127.0.0.1:8444"],upstream:{attempts:0,configuration_rejected:0,transport_failed:0,responses_opened:0},listeners:[...registry.values()].filter(x=>x.definition.listener).map(x=>({id:x.definition.id,address:x.definition.listener.address,protocol:x.definition.listener.protocol,desired_revision:x.revision,observed_revision:x.definition.listener.enabled?x.revision:0,desired_enabled:x.definition.listener.enabled,state:x.definition.listener.enabled?"running":"disabled",code:x.definition.listener.enabled?"ready":"disabled",counters:{requests:3,admitted:0,dispatched:0,invalid_requests:0,authentication_denied:1,policy_denied:0,no_route:2,unavailable:0,active_requests:0,peak_requests:1,connections:3,active_connections:0,peak_connections:1,tls_guard_rejected:0}}))});
   if(p==="/connectivity-route-preview"&&method==="POST"){assert.equal(route.request().headers()["x-csrf-token"],"mock");const b=route.request().postDataJSON();assert.equal(b.listener_id,"maps-edge");assert.equal(b.host,"maps.home");return respond({code:"matched",matched:true,listener_enabled:true,authentication:"bearer",host_declared:true,route_id:"maps-route",route:{path_prefix:"/maps"},required_scope:{resource:"flux:maps",action:"read"},method_allowed:true,target_desired:"missing"})}
   if(p.endsWith("/tls-status"))return respond({revision:1,valid:true,code:"valid",certificate:{sha256:"a".repeat(64),not_before:Math.floor(Date.now()/1000)-10,not_after:Math.floor(Date.now()/1000)+86400,chain_length:1}});
   if(p.endsWith("/transport-status"))return respond({revision:1,valid:true,network_tested:false,code:"configuration_valid",checked_at:new Date().toISOString()});
   if(p.startsWith("/connectivity/")&&method==="PUT"){
    assert.equal(role,"administrator");assert.equal(route.request().headers()["x-csrf-token"],"mock");const b=route.request().postDataJSON(),id=p.split("/")[2],old=registry.get(id);assert.equal(b.definition.id,id);assert.equal(b.expected_revision,old?.revision||0);if(id==="routing")assert.deepEqual(b.definition.upstream.allowed_cidrs,["192.168.20.15/32"]);if(id==="maps-edge"&&!old)assert.equal(b.definition.listener.enabled,false);const rec={definition:b.definition,revision:(old?.revision||0)+1};registry.set(id,rec);return respond(rec)
   }
   if(p==="/vault"&&method==="POST"){assert.equal(route.request().headers()["x-csrf-token"],"mock");const b=route.request().postDataJSON();assert.equal(b.type,"tls-keypair");assert.equal(b.value.private_key_pem,"fixture private key");assert.equal(b.value.certificate_pem,"fixture chain");importedPair=true;return respond({id:b.id,version:1},201)}
   if(p==="/clients")return respond({items:[{id:"watch",name:"Watch",enabled:true}],next_cursor:""});
   if(p==="/clients/watch/certificates"){if(method==="GET")return respond({items:clientCerts,next_cursor:""});assert.equal(method,"POST");assert.equal(route.request().headers()["x-csrf-token"],"mock");const b=route.request().postDataJSON();assert.equal(b.trust_profile_id,"private-trust");assert.equal(b.certificate_pem,"fixture public leaf");assert.ok(!("private_key_pem" in b));const cert={fingerprint:"b".repeat(64),label:b.label,trust_profile_id:b.trust_profile_id,scopes:b.scopes,expires_at:Math.floor(Date.now()/1000)+3600,certificate_not_after:Math.floor(Date.now()/1000)+3600};clientCerts=[cert];return respond(cert,201)}
   if(p.startsWith("/clients/watch/certificates/")&&method==="DELETE"){assert.equal(route.request().headers()["x-csrf-token"],"mock");clientCerts=clientCerts.map(x=>({...x,revoked_at:Math.floor(Date.now()/1000)}));return route.fulfill({status:204})}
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
  await page.getByText("HTTPS · Trusted reverse proxy",{exact:true}).waitFor();
  await page.getByRole("button",{name:"Update Manager",exact:true}).click();
  await page.getByRole("heading",{name:"Update Manager",exact:true}).waitFor();
  await page.getByText("v0.0.4",{exact:true}).waitFor();
  await page.getByRole("button",{name:"Install now"}).waitFor();
  await page.getByRole("button",{name:"Check for updates",exact:true}).click();
  await page.getByRole("button",{name:"Confirm",exact:true}).click();
  await page.getByRole("status").filter({hasText:"Update request accepted. Monitor the progress below."}).waitFor();
  assert.equal(updateChecks,1);
  await page.getByText("completed",{exact:true}).waitFor();
  await page.getByRole("button",{name:"Fluxes",exact:true}).click();
  await page.getByRole("button",{name:"New draft"}).click();
  await page.getByLabel("Flux ID",{exact:true}).fill("test-draft");
  await page.getByLabel("Name",{exact:true}).fill("Test draft");
  await page.getByRole("button",{name:"Save",exact:true}).click();
  await page.getByRole("cell",{name:"test-draft",exact:true}).waitFor();
  await page.getByRole("button",{name:"Validate",exact:true}).click();
  await page.getByText("This configuration cannot activate yet.",{exact:false}).waitFor();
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
  for(const label of ["Users & roles","Clients","Access policies","Vault","Sessions","Audit log","My account"]){
   await page.getByRole("button",{name:label,exact:true}).click();
   await page.getByRole("heading",{name:label,exact:true}).first().waitFor();
  }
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
  assert.equal(await page.getByRole("button",{name:"Vault",exact:true}).count(),0);
  assert.equal(await page.getByRole("button",{name:"Update Manager",exact:true}).count(),0);
  assert.equal(await page.getByRole("button",{name:"Listeners",exact:true}).count(),0);
  await page.getByRole("button",{name:"Fluxes",exact:true}).click();
  assert.equal(await page.getByRole("button",{name:"New draft",exact:true}).count(),0);
  assert.deepEqual(errors,[]);
  console.log("Management React browser smoke passed.");
 } finally {await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1});
