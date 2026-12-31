// Typed certificate manager requests do not assign trust, expose a key, or
// carry client permissions. Actual mutation authorization is tested in Go.
const assert=require("node:assert/strict"),fs=require("node:fs"),vm=require("node:vm"),path=require("node:path");
const ctx=vm.createContext({React:{
 createElement(type,props,...children){return {type,props:props||{},children}},
 Fragment:Symbol("Fragment"),useState(v){return [v,()=>{}]},useEffect(){},useRef(v){return {current:v}}
},ReactDOM:{createRoot(){return {render(){}}}},document:{getElementById(){}}});
for(const f of ["connectivity.js","app.js"])vm.runInContext(fs.readFileSync(path.join(__dirname,"../internal/management/web",f),"utf8"),ctx);
const CertificateManager=vm.runInContext("CertificateManager",ctx);
const plain=o=>JSON.parse(JSON.stringify(o));
(async()=>{
 let dialog,requests=[];
 const view=CertificateManager({api:async(...args)=>requests.push(plain(args)),refresh:0,open:s=>dialog=s,run(){}});
 const actions=view.children[0].props.actions;
 const click=name=>{const action=actions.find(x=>x.children[0]===name);assert.ok(action);action.props.onClick();assert.ok(dialog)};
 click("Generate self-signed");
 let data={id:"edge",name:"Edge",usage:"server",common_name:"edge.home",names:"edge.home,127.0.0.1",days:"90"};
 await dialog.submit(data);
 assert.deepEqual(requests.pop(),["/certificates/self-signed","POST",{id:"edge",name:"Edge",usage:"server",common_name:"edge.home",names:["edge.home","127.0.0.1"],days:90}]);
 await dialog.submit({...data,usage:"client"});
 assert.deepEqual(requests.pop()[2].names,[]);
 click("Import CA certificate");
 await dialog.submit({id:"ca",name:"CA",certificate_pem:"public fixture"});
 assert.deepEqual(requests.pop(),["/certificates/import","POST",{id:"ca",name:"CA",kind:"certificate",certificate_pem:"public fixture"}]);
 click("Import certificate and key");
 await assert.rejects(dialog.submit({id:"edge",name:"Edge",certificate_pem:"public fixture"}));
 await dialog.submit({id:"edge",name:"Edge",certificate_pem:"public fixture",key_file:{size:12,text:async()=>"test fixture"}});
 assert.deepEqual(requests.pop(),["/certificates/import","POST",{id:"edge",name:"Edge",kind:"tls-keypair",certificate_pem:"public fixture",private_key_pem:"test fixture"}]);
 const CA=vm.runInContext("CertificateAuthorities",ctx);
 const caView=CA({api:async(...args)=>requests.push(plain(args)),refresh:0,open:s=>dialog=s,run(){}});
 caView.children[0].props.actions[0].props.onClick();
 assert.equal(dialog.fields.find(f=>f.name==="days").value,1825);
 await dialog.submit({id:"root",name:"Root",common_name:"Home Root",days:"1825"});
 assert.deepEqual(requests.pop(),["/certificate-authorities","POST",{id:"root",name:"Root",common_name:"Home Root",days:1825}]);
 const listing=caView.children[1].children[0];
 const row=listing.props.actions({id:"root",name:"Home Root",revision:1,enabled:true});
 row.children[1].props.onClick();
 assert.equal(dialog.title,"Issue certificate · Home Root"); // row identity is explicit
 await dialog.submit(data);
 assert.deepEqual(requests.pop(),["/certificate-authorities/root/issue","POST",{id:"edge",name:"Edge",issuer_revision:1,usage:"server",common_name:"edge.home",names:["edge.home","127.0.0.1"],days:90}]);
 await dialog.submit({...data,usage:"client"});
 assert.deepEqual(requests.pop()[2].names,[]);
 row.children[2].props.onClick();
 await dialog.submit();
 assert.deepEqual(requests.pop(),["/certificate-authorities/root/retire","POST",{expected_revision:1}]);
 assert.equal(listing.props.actions({id:"root",revision:2,enabled:false}).children[1],false);
 assert.equal(listing.props.actions({id:"root",revision:2,enabled:false}).children[2],false);
 const Requests=vm.runInContext("CertificateRequests",ctx);
 const requestView=Requests({api:async(...args)=>{requests.push(plain(args));if(args[0]==="/certificate-requests/local")return {id:"local",name:"Local",common_name:"edge.home",usage:"server",names:["edge.home"],sha256:"a".repeat(64),revision:1};if(args[0].startsWith("/certificate-authorities?"))return {items:[{id:"root",name:"Root",enabled:true,revision:1}],next_cursor:""}},refresh:0,open:s=>dialog=s,run:async fn=>fn()});
 const csrActions=requestView.children[0].props.actions;
 csrActions[1].props.onClick();
 await dialog.submit({...data,id:"local"});
 assert.deepEqual(requests.pop(),["/certificate-requests/generate","POST",{id:"local",name:"Edge",usage:"server",common_name:"edge.home",names:["edge.home","127.0.0.1"]}]);
 csrActions[0].props.onClick();
 await dialog.submit({id:"external",name:"External",usage:"client",csr_pem:"public fixture"});
 assert.deepEqual(requests.pop(),["/certificate-requests/import","POST",{id:"external",name:"External",usage:"client",csr_pem:"public fixture"}]);
 const csrRow=requestView.children[1].children[0].props.actions({id:"local"});
 await csrRow.children[1].props.onClick();
 await assert.rejects(async()=>dialog.submit({issuer_id:"wrong",days:30}));
 await dialog.submit({issuer_id:"root",days:30});
 assert.deepEqual(requests.pop(),["/certificate-requests/local/sign","POST",{expected_revision:1,csr_sha256:"a".repeat(64),issuer_id:"root",issuer_revision:1,days:30}]);
 console.log("Certificate Manager typed generation, issuance and import form checks passed.");
})().catch(e=>{console.error(e);process.exitCode=1});
