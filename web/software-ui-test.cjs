const assert=require("node:assert/strict"),fs=require("node:fs"),vm=require("node:vm");
const ctx=vm.createContext({number:v=>{const n=Number(v);if(!Number.isSafeInteger(n)||n<0)throw Error("bad number");return n},encoded:encodeURIComponent,btoa,Uint8Array,Error});
vm.runInContext(fs.readFileSync("internal/management/web/software.js","utf8"),ctx);
const run=code=>vm.runInContext(code,ctx);
const plain=v=>JSON.parse(JSON.stringify(v));
assert.deepEqual(plain(run('swRegistry({id:"manual",name:"Manual",provider:"manual",enabled:true,credential:"secret",endpoint:"https://example.org"})')),{id:"manual",name:"Manual",provider:"manual",enabled:true});
assert.deepEqual(plain(run('swDefinition({id:"app",name:"App",enabled:true,registry_id:"manual",registry_revision:"2",channel:"stable",mode:"pinned-digest",digest:"abc"})')),{id:"app",name:"App",enabled:true,registry_id:"manual",registry_revision:2,channel:"stable",trust:{mode:"pinned-digest",sha256:"abc"}});
assert.equal(run('swAdmin("operator")'),false);assert.equal(run('swTrust("security-administrator")'),true);
assert.equal(run('swPublication({id:"p",enabled:true},{id:"job",request:{software_id:"app",revision:1,release_id:"r",asset_id:"a"},digest:"d"}).revision'),1);
(async()=>{
 const bytes=new Uint8Array(1048580);
 const file=new Blob([bytes]);let calls=[];
 ctx.file=file;ctx.api=async(path,method,body,headers)=>{calls.push([path,method,body?.size,headers]);if(!method)return {manual:true,state:"running",expected_size:file.size,received:1};return {received:Number(new URL("https://x"+path).searchParams.get("offset"))+body.size}};
 await run('swUpload(api,"job",file)');
 assert.equal(calls.length,3);assert.equal(calls[1][0],"/software/acquisitions/job/chunk?offset=1");assert.equal(calls[1][2],1048576);assert.equal(calls[2][2],3);assert.equal(calls[1][3]["Content-Type"],"application/octet-stream");
 ctx.api=async()=>({manual:true,state:"running",expected_size:99,received:0});await assert.rejects(run('swUpload(api,"job",file)'),/exact expected size/);
 console.log("Software UI contract tests passed");
})().catch(e=>{console.error(e);process.exitCode=1});
