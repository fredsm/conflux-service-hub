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
 console.log("Certificate Manager typed generation and import form checks passed.");
})().catch(e=>{console.error(e);process.exitCode=1});
