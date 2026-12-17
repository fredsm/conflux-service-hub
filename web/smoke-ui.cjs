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
  let signedIn=false,role="administrator",draft=null;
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
  for(const label of ["Users & roles","Clients","Access policies","Vault","Sessions","Audit log","My account"]){
   await page.getByRole("button",{name:label,exact:true}).click();
   await page.getByRole("heading",{name:label,exact:true}).first().waitFor();
  }
  await page.getByRole("button",{name:"Overview",exact:true}).click();
  if(process.env.UI_SCREENSHOT)await page.screenshot({path:process.env.UI_SCREENSHOT});
  await page.getByRole("button",{name:"Sign out",exact:true}).click();
  await page.getByRole("heading",{name:"Sign in",exact:true}).waitFor();
  role="viewer";
  await page.getByLabel("Username").fill("viewer");await page.getByLabel("Password",{exact:true}).fill("test password");
  await page.getByRole("button",{name:"Sign in",exact:true}).click();
  await page.getByRole("heading",{name:"Overview",exact:true}).waitFor();
  assert.equal(await page.getByRole("button",{name:"Vault",exact:true}).count(),0);
  assert.equal(await page.getByRole("button",{name:"Update Manager",exact:true}).count(),0);
  await page.getByRole("button",{name:"Fluxes",exact:true}).click();
  assert.equal(await page.getByRole("button",{name:"New draft",exact:true}).count(),0);
  assert.deepEqual(errors,[]);
  console.log("Management React browser smoke passed.");
 } finally {await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1});
