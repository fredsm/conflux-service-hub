// Pure UI serialization and reference derivation regression tests.
const assert=require("node:assert/strict"),vm=require("node:vm"),fs=require("node:fs"),path=require("node:path");
const ctx=vm.createContext({atob,btoa,number:v=>{const n=Number(v);if(!Number.isSafeInteger(n)||n<0)throw Error("invalid");return n},encoded:encodeURIComponent});
vm.runInContext(fs.readFileSync(path.join(__dirname,"../internal/management/web/pipelines.js"),"utf8"),ctx);
(async()=>{
 const original='{"large":900719925474099312345,"decimal":0.000000000000000000123456789,"exp":1e999,"string":"900719925474099312345","marker":"\\u005f_conflux_exact_number__"}';
 const roundtrip=vm.runInContext("source=>pipelineStringify(pipelineParseExact(source))",ctx);
 assert.equal(roundtrip(original),original.replace("\\u005f","_"));
 const make=vm.runInContext("()=>{const d=pipelineDefault();d.steps=[pipelineEditorStep({id:'map',operation:'json-map',mapping:{mode:'construct',rules:pipelineParseExact('[{\"action\":\"literal\",\"path\":\"/value\",\"value\":900719925474099312345}]')}})];return pipelineStringify(pipelineAssemble(d))}",ctx);
 assert.ok(make().includes("900719925474099312345"));
 const key=vm.runInContext("pipelineKeyValue",ctx);
 assert.equal(key("encryption-key",Buffer.alloc(32,5).toString("base64")),Buffer.alloc(32,5).toString("base64"));
 assert.throws(()=>key("mac-key","AAAA"));assert.throws(()=>key("signing-key",Buffer.alloc(64).toString("base64")));
 const refs=vm.runInContext("pipelineFluxRefs",ctx),calls=[];
 const union=await refs(async p=>{calls.push(p);return {definition:{steps:[{crypto:{key_ref:"vault://key"}},{crypto:{key_ref:"vault://key"}}]}}},{secretRefs:["vault://upstream"],requestPipeline:"protect",requestPipelineRevision:3,responsePipeline:"open",responsePipelineRevision:2});
 assert.deepEqual(Array.from(union),["vault://key","vault://upstream"]);assert.deepEqual(calls,["/pipelines/protect/revisions/3","/pipelines/open/revisions/2"]);
 console.log("Pipeline UI serialization, key validation and pin tests passed.");
})().catch(e=>{console.error(e);process.exitCode=1});
