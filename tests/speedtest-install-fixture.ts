/** Disposable Linux container only. No daemon, system service or real speed test is started. */
import assert from 'node:assert/strict';
import { chmod, lstat, readFile, unlink, writeFile, symlink } from 'node:fs/promises';
import { createHash } from 'node:crypto';
assert.equal(process.platform, 'linux');
assert.equal(process.env.CELETIX_NETWORK_INSTALL_FIXTURE, '1');
assert.equal(process.getuid!(), 0);
const binary='/opt/celetix/bin/speedtest', expected='31f1124c5ab8acdae6b9fe1741e704df420f9f2e7d429679fabe62075453c051';
const digest=(bytes:Buffer)=>createHash('sha256').update(bytes).digest('hex');
const exists=async(path:string)=>lstat(path).then(()=>true,error=>{if(error.code==='ENOENT')return false;throw error;});
assert.equal(await exists(binary),false,'Use a fresh disposable container');
let confirmations=0;
const server=Bun.serve({hostname:'127.0.0.1',port:0,async fetch(request){
 if(new URL(request.url).pathname!=='/machine/enrollment/confirm')return new Response(null,{status:404});
 assert.equal(digest(await readFile(binary)),expected,'Binary must be verified/published before the code is consumed');
 confirmations++;return Response.json({machineId:'abcdefgh'});
}});
const env={...Bun.env,CELETIX_ENDPOINT:`http://127.0.0.1:${server.port}`,CELETIX_ALLOW_HTTP:'true'};
async function enroll(directory:string){
 const child=Bun.spawn(['/usr/local/bin/cx','enroll','ABCDEFGH','--no-service','--state-dir',directory],{env,stdin:'ignore',stdout:'pipe',stderr:'pipe'});
 const [code,out,err]=await Promise.all([child.exited,new Response(child.stdout).text(),new Response(child.stderr).text()]);
 assert.ok(!out.includes('ABCDEFGH')&&!err.includes('ABCDEFGH'));
 if(code===0)assert.equal(err,'Warning: HTTP traffic is not encrypted.\n','Successful preparation must be quiet');
 return{code,out,err};
}
try{
 const first=await enroll('/tmp/registration-first');
 if(process.env.TEST_DOWNLOAD_OFFLINE==='1'){
  assert.equal(first.code,1);assert.equal(confirmations,0);
  assert.equal(await exists('/tmp/registration-first/state.json'),false);
  assert.equal(await exists(binary),false,'Failed download must not publish an executable');
  const bytes=await readFile('/fixture-ookla');assert.equal(digest(bytes),expected);
  await writeFile(binary,bytes);await chmod(binary,0o755);
  assert.equal((await enroll('/tmp/registration-first')).code,0);
 }else{
  assert.equal(first.code,0,first.err);
  assert.ok((await readFile('/opt/celetix/bin/speedtest.md','utf8')).length>1000);
  assert.ok((await readFile('/opt/celetix/bin/speedtest.5','utf8')).length>1000);
 }
 assert.equal(confirmations,1);const original=await lstat(binary);
 assert.equal(original.uid,0);assert.equal(original.mode&0o7777,0o755);
 assert.equal((await enroll('/tmp/registration-second')).code,0);
 assert.equal(confirmations,2);assert.equal((await lstat(binary)).ino,original.ino,'Valid installation must be reused');
 await writeFile(binary,'operator-owned replacement');
 const modified=await enroll('/tmp/registration-invalid');
 assert.equal(modified.code,1);assert.equal(confirmations,2);
 assert.equal(await readFile(binary,'utf8'),'operator-owned replacement');
 assert.equal(await exists('/tmp/registration-invalid/state.json'),false);
 await unlink(binary);await writeFile('/tmp/operator-tool','do not change');await symlink('/tmp/operator-tool',binary);
 assert.equal((await enroll('/tmp/registration-symlink')).code,1);
 assert.equal(confirmations,2);assert.equal(await readFile('/tmp/operator-tool','utf8'),'do not change');
 console.log('PASS: '+(process.env.TEST_DOWNLOAD_OFFLINE==='1'?'offline failure before registration, retry with prepared binary':'official HTTPS download via unprivileged helper, pinned archive/binary, manuals and atomic publication before registration')+'; cached reuse; modified/symlink refusal; no speedtest execution');
}finally{server.stop(true);}
