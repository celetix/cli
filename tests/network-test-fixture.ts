import assert from 'node:assert/strict';
import { readFile, mkdir, writeFile, chmod } from 'node:fs/promises';
import { randomBytes, randomUUID } from 'node:crypto';
// Only run inside the isolated Docker recipe in README.md. Never execute a real engine.
assert.equal(process.platform, 'linux');
assert.equal(process.env.CELETIX_NETWORK_FIXTURE_ONLY, '1');
assert.ok((await readFile('/fixture-speedtest', 'utf8')).startsWith('#!/bin/sh\n'));
// Enrollment checks the genuine pinned binary as data only. Replace it with the
// synthetic executable BEFORE starting any daemon; the real engine is never run.
await mkdir('/opt/celetix/bin', { recursive: true });
await writeFile('/opt/celetix/bin/speedtest', await readFile('/fixture-ookla'));
await chmod('/opt/celetix/bin/speedtest', 0o755);
const binary='/usr/local/bin/cx', directory='/tmp/celetix-fixture-state';
let latest:any=null, networkProfile:any=null, welcomes=0, heartbeats=0, profiles=0, networkMetrics=0, reconnect=false, daemon:any;
const sends = new Map<string, number>();
const reports:any[]=[];
const server=Bun.serve<{connectionId:string}>({hostname:'127.0.0.1',port:0,
 async fetch(request,server){
  const path=new URL(request.url).pathname;
  if(path==='/machine/enrollment/confirm')return Response.json({machineId:'abcdefgh'});
  if(path==='/machine/ws'){
   assert.equal(request.headers.get('X-Machine-Version'),'2');assert.equal(request.headers.get('X-Machine-Features'),'network-profile-v1');
   if(server.upgrade(request,{data:{connectionId:randomUUID()}}))return;
  }
  return new Response(null,{status:404});
 },
 websocket:{
  open(ws){ws.send(JSON.stringify({type:'authChallenge',version:2,challenge:Buffer.from(`celetix:machine:connect:v1\nabcdefgh\n${ws.data.connectionId}\n${randomBytes(32).toString('base64url')}`).toString('base64url'),timeoutSeconds:30}));},
  message(ws,raw){const m=JSON.parse(String(raw));const send=(value:unknown)=>ws.send(JSON.stringify(value));
   switch(m.type){
    case 'authResponse': welcomes++;send({type:'welcome',version:2,connectionId:ws.data.connectionId,heartbeatIntervalSeconds:10,heartbeatTimeoutSeconds:30,features:['network-profile-v1'],networkProfile});break;
    case 'profile': {
      const now=Date.now(), previous=sends.get(ws.data.connectionId);
      if(previous!==undefined)assert.ok(now-previous>=240,'Profile lane exceeded 4Hz');
      sends.set(ws.data.connectionId,now);
      profiles++;
      if(m.source==='network'&&m.profile.benchmark){
        latest=m.profile.benchmark;networkProfile=m.profile;reports.push(latest);
        if(!reconnect&&latest.stage==='download'){reconnect=true;setTimeout(()=>ws.close(1012,'fixture reconnect'),100);}
      }
      send({type:'profileAccepted',id:m.id,profileRevision:String(profiles),changed:true});break;
    }
    case 'metric':if(m.source==='network'&&latest?.status==='running')networkMetrics++;send({type:'metricAccepted',id:m.id});break;
    case 'heartbeat':heartbeats++;send({type:'ack',id:m.id});break;
    default:throw new Error('Unexpected message '+m.type);
   }
  }
 }
});
const env={...Bun.env,CELETIX_ENDPOINT:`http://127.0.0.1:${server.port}`,CELETIX_ALLOW_HTTP:'true',FIXTURE_SECRET:'must-not-reach-benchmark'};
const sleep=(ms:number)=>new Promise(r=>setTimeout(r,ms));
async function until(check:()=>boolean,label:string){const end=Date.now()+45000;while(Date.now()<end){if(check())return;if(daemon&&daemon.exitCode!==null)throw new Error('Daemon exited: '+await Bun.file('/tmp/celetix-fixture-daemon.log').text());await sleep(50);}throw new Error(label+'; '+await Bun.file('/tmp/celetix-fixture-daemon.log').text());}
const start=()=>Bun.spawn([binary,'daemon','--state-dir',directory],{env,stdin:'ignore',stdout:Bun.file('/tmp/celetix-fixture-daemon.log'),stderr:Bun.file('/tmp/celetix-fixture-daemon.log')});
function diagnosticEvents(log:string){
 return log.split('\n').flatMap(line=>{try{const event=JSON.parse(line);return event.component==='network_test'?[event]:[];}catch{return [];}});
}
try{
 const enroll=Bun.spawn([binary,'enroll','ABCDEFGH','--no-service','--state-dir',directory],{env,stdin:'ignore',stdout:'pipe',stderr:'pipe'});
 assert.equal(await enroll.exited,0,await new Response(enroll.stderr).text());
 await writeFile('/opt/celetix/bin/speedtest',await readFile('/fixture-speedtest'));
 await chmod('/opt/celetix/bin/speedtest',0o755);
 daemon=start();await until(()=>latest?.status==='complete','No final benchmark');
 assert.equal(latest.downloadBps,'1000000000');assert.equal(latest.uploadBps,'200000000');assert.equal(latest.latencyMs,2.5);
 assert.ok(welcomes>=2);assert.ok(heartbeats>=2);assert.ok(profiles>0);assert.ok(networkMetrics>0,'Network metrics starved during benchmark progress');assert.ok(reports.filter(r=>r.stage==='download').length>=4);assert.ok(reports.some(r=>r.stage==='download'));assert.ok(reports.some(r=>r.stage==='upload'));
 assert.ok(reports.some(report=>report.status==='running'&&report.stage==='upload'&&report.uploadBps===null),'Negative provisional upload must be unknown, not zero or terminal failure');
 assert.ok(!reports.some(report=>report.status==='unavailable'));
 assert.ok(!/192\.0\.2|198\.51\.100|private-result|externalIp|private fixture/.test(JSON.stringify(reports)));
 const log=await readFile('/tmp/celetix-fixture-daemon.log','utf8');
 const events=diagnosticEvents(log);
 assert.ok(events.length>5&&events.length<40,'Diagnostics must be bounded, not per-progress-frame');
 assert.ok(events.every(event=>event.runId===latest.runId&&typeof event.at==='string'));
 for(const event of ['prepared','started','provider_log','result_received','completed'])assert.ok(events.some(record=>record.event===event),`Missing ${event} diagnostic`);
 assert.deepEqual(events.filter(event=>event.event==='stage').map(event=>event.detail.stage),['latency','download','upload','finished']);
 assert.deepEqual(events.filter(event=>event.event==='provisional_rate_unavailable').map(event=>event.detail.data.field),['download.bandwidth','upload.bandwidth']);
 assert.ok(events.some(event=>event.event==='process_exit'&&event.detail.phase==='measurement'&&event.detail.data.exitCode===0&&event.detail.data.success===true));
 assert.ok(!/192\.0\.2|198\.51\.100|private-result|externalIp|private fixture|must-not-reach-benchmark/.test(log),'Private provider contents leaked into daemon logs');
 assert.equal(await readFile('/tmp/celetix-fixture-invocations','utf8'),'version\ntest\n');
 daemon.kill('SIGTERM');await daemon.exited;const previous=welcomes;daemon=start();await until(()=>welcomes>previous,'No restart welcome');await sleep(1500);
 assert.equal(await readFile('/tmp/celetix-fixture-invocations','utf8'),'version\ntest\n');
 const restored=diagnosticEvents(await readFile('/tmp/celetix-fixture-daemon.log','utf8'));
 assert.ok(restored.some(event=>event.event==='restored'&&event.detail.execute===false&&event.runId===latest.runId));
 assert.ok(!restored.some(event=>event.event==='started'));
 console.log('PASS: bounded/redacted persisted lifecycle diagnostics; isolated Linux root daemon → UID/GID 65534 + empty groups/capabilities + no-new-privs + private HOME + scrubbed environment → JSONL progress/final bps; profile/profileAccepted at ≤4Hz; heartbeat/metric lanes continue; reconnect/restart do not rerun; private provider fields discarded');
}finally{if(daemon&&daemon.exitCode===null){daemon.kill('SIGTERM');await daemon.exited;}server.stop(true);}
