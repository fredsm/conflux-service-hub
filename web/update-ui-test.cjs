// Deterministic component rendering/approval checks without a browser.
const assert=require("node:assert/strict"),vm=require("node:vm"),fs=require("node:fs"),path=require("node:path");
let status=null,statusError="",hook=0,dialog=null,requests=[];
const ctx=vm.createContext({React:{
 createElement(type,props,...children){return {type,props:props||{},children}},
 Fragment:Symbol("Fragment"),
 useState(initial){const i=hook++;return [i===0?status:i===1?statusError:initial,()=>{}]},
 useEffect(){},useRef(value){return {current:value}}
},ReactDOM:{createRoot(){return {render(){}}}},document:{getElementById(){}}});
vm.runInContext(fs.readFileSync(path.join(__dirname,"../internal/management/web/app.js"),"utf8"),ctx);
const Updates=vm.runInContext("Updates",ctx);
function flatten(x,out=[]){
 if(Array.isArray(x)){for(const v of x)flatten(v,out)}
 else if(x&&typeof x==="object"&&Array.isArray(x.children)){out.push(x);flatten(x.props?.actions,out);flatten(x.children,out)}
 return out;
}
function render(fixture,error=""){
 status=fixture;statusError=error;hook=0;dialog=null;
 const nodes=flatten(Updates({api:async(path,method,body)=>{requests.push({path,method,body:JSON.parse(JSON.stringify(body))});return status},refresh:0,open:spec=>{dialog=spec}}));
 const button=name=>nodes.find(x=>x.type?.name==="Button"&&x.children[0]===name);
 const click=name=>{const b=button(name);assert.ok(b&&!b.props.disabled,"expected available "+name);b.props.onClick();assert.ok(dialog)};
 return {button,click,nodes}
}
function fixture(core="v0.0.7",updater="v0.0.7",coreStatus="ready"){
 const digest="a".repeat(64);
 const plan={id:"b".repeat(64),manifest_digest:digest,release:"v0.0.8",core_from:core,core_version:"v0.0.8",core_status:core==="v0.0.8"?"current":coreStatus,source_schema:26,target_schema:26,updater_from:updater,updater_version:"v0.0.8",supervisor_from:"v0.0.7",supervisor_version:"v0.0.8",supervisor_manual:true,upgrade_core:core!=="v0.0.8",upgrade_updater:updater!=="v0.0.8"};
 return {component_plan_protocol:1,current:core,updater_version:updater,supervisor_version:"v0.0.7",replacement_protocol:1,channel:"stable",key_ready:true,automatic:"disabled",plan,plan_installable:(plan.upgrade_core||plan.upgrade_updater)&&coreStatus!=="incompatible",candidate:plan.upgrade_core&&coreStatus==="ready"?{version:"v0.0.8",digest,compatibility:"same-schema",schema:26}:undefined,updater_candidate:plan.upgrade_updater?{version:"v0.0.8",release:"v0.0.8",digest}:undefined,history:[],job:{}}
}
(async()=>{
 let view=render(fixture());
 view.click("Check for updates");await dialog.submit();
 assert.deepEqual(requests.pop(),{path:"/updates",method:"POST",body:{action:"check-plan"}});
 view.click("Install recommended update");assert.match(dialog.description,/Updater is replaced and verified first/);await dialog.submit();
 assert.deepEqual(requests.pop(),{path:"/updates",method:"POST",body:{action:"install-plan",version:"v0.0.8",plan_id:"b".repeat(64)}});
 view.click("Install Core only");await dialog.submit();assert.deepEqual(requests.pop().body,{action:"install",version:"v0.0.8"});
 view.click("Install updater only");await dialog.submit();assert.deepEqual(requests.pop().body,{action:"install-updater",version:"v0.0.8"});
 assert.equal(view.button("Install supervisor"),undefined);
 view=render(fixture("v0.0.7","v0.0.8"));assert.ok(view.button("Install updater only").props.disabled);
 view.click("Install recommended update");assert.doesNotMatch(dialog.description,/Updater is replaced and verified first/);
 view=render(fixture("v0.0.8","v0.0.7"));assert.ok(view.button("Install Core only").props.disabled);
 view.click("Install recommended update");assert.doesNotMatch(dialog.description,/Conflux will restart/);
 view=render(fixture("v0.0.7","v0.0.7","requires-updater"));assert.ok(view.button("Install Core only").props.disabled);assert.ok(view.button("Install recommended update"));
 view=render(fixture("v0.0.7","v0.0.7","incompatible"));assert.equal(view.button("Install recommended update"),undefined);assert.equal(view.button("Install updater only").props.disabled,false);
 view=render(fixture("v0.0.8","v0.0.8"));assert.equal(view.button("Install recommended update"),undefined);
 const stale=fixture();stale.supervisor_version="v0.0.8";view=render(stale);assert.equal(view.button("Install recommended update"),undefined);assert.ok(view.button("Install Core only").props.disabled);
 const handoff=fixture();handoff.combined={plan:handoff.plan,phase:"handoff",started:1};handoff.plan=undefined;handoff.job={action:"install-plan",phase:"handoff",started:1};
 view=render(handoff);assert.ok(view.button("Check for updates").props.disabled);assert.ok(view.button("Install updater only").props.disabled);
 view=render(fixture(),"control unavailable");assert.ok(view.button("Install recommended update").props.disabled);assert.ok(view.button("Check for updates").props.disabled);
 const legacy=fixture();delete legacy.component_plan_protocol;delete legacy.plan;view=render(legacy);
 view.click("Check for updates");await dialog.submit();assert.deepEqual(requests.pop().body,{action:"check"});assert.ok(view.button("Install now"));assert.ok(view.button("Check updater"));assert.equal(view.button("Install recommended update"),undefined);
 const preview=fixture();preview.channel="development";view=render(preview);
 view.click("Check for updates");await dialog.submit();assert.deepEqual(requests.pop().body,{action:"check"});assert.equal(view.button("Install updater"),undefined);
 console.log("Update Manager component planning, explicit approval, fencing and legacy fallback checks passed.");
})().catch(e=>{console.error(e);process.exitCode=1});
