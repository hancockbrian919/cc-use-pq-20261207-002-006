import { createPrivateKey } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { ticks } from './main.js';
import { must, numeric, shape } from './input.js';
import { connect } from './transport/client.js';
import { roundOperator } from './edge/round-operator.js';
import { station } from './edge/station.js';
import { terminal } from './edge/terminal.js';
import { routeFirst } from './edge/route-client.js';
import { verifyArchive,verifyBundle,verifyRouteEvidence } from './authority/bundle.js';

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

const json=async name=>JSON.parse(await readFile(resolve(name),'utf8'));
function requireArgs(args,length){
  must(args.length===length,422,'INVALID_ARGUMENTS');
}
async function keyFile(){
  must(process.env.CHRONICLE_CLIENT_KEY,422,'CLIENT_KEY_REQUIRED');
  const key=createPrivateKey(await readFile(process.env.CHRONICLE_CLIENT_KEY));
  must(key.asymmetricKeyType==='ed25519',422,'INVALID_CLIENT_KEY');
  return key;
}
async function run([action,...args]){
  if(action==='verify'){
    must(args.length===3 || args.length===4,422,'INVALID_ARGUMENTS');
    const [bundlePath,authorityPath,rosterPath,archivePath]=args;
    const [bundle,authority,roster]=await Promise.all([json(bundlePath),json(authorityPath),json(rosterPath)]);
    shape(authority,['publicKey']);
    const pins=new Map(Object.entries(roster));
    return archivePath? verifyArchive(await json(archivePath),bundle,authority.publicKey,pins)
      :verifyBundle(bundle,authority.publicKey,pins);
  }
  if(action==='verify-route'){
    requireArgs(args,3);
    const [evidencePath,authorityPath,rosterPath]=args;
    const [evidence,authority,roster]=await Promise.all([json(evidencePath),json(authorityPath),json(rosterPath)]);
    shape(authority,['publicKey']);
    const pins=new Map(Object.entries(roster));
    return verifyRouteEvidence(evidence,authority.publicKey,pins);
  }
  const client=connect(process.env.CHRONICLE_URL??'http://127.0.0.1:8080',process.env.CHRONICLE_TOKEN);
  const operator=roundOperator(client);
  if(action==='route-propose'){
    requireArgs(args,1);
    const input=shape(await json(args[0]),['id','firstTerminal','secondTerminal','firstTask','service',
      'firstStarts','firstEnds','secondStarts','secondEnds','maxGapMs']);
    return client.request('/v1/routes','POST',input);
  }
  if(action==='route-approve' || action==='route-revoke'){
    requireArgs(args,1);
    const verb=action==='route-approve'?'approve':'revoke';
    return client.request('/v1/routes/'+args[0]+'/'+verb,'POST');
  }
  if(action==='route-status'){
    requireArgs(args,1);
    return client.request('/v1/routes/'+args[0]);
  }
  if(action==='route-evidence'){
    requireArgs(args,1);
    return client.request('/v1/routes/'+args[0]+'/evidence');
  }
  if(action==='route-complete'){
    requireArgs(args,1);
    const input=shape(await json(args[0]),['id','authority','route','task','taskRef','round'],['maxWidth']);
    const bench=routeFirst({client,key:await keyFile(),authority:input.authority,id:input.id});
    return bench.complete({route:input.route,task:input.task,taskRef:input.taskRef,
      round:input.round,maxWidth:input.maxWidth??70});
  }
  if(action==='route-admit'){
    requireArgs(args,1);
    const input=shape(await json(args[0]),['id','authority','round','maxWidth','route','service','request'],
      ['pollTries','pollDelayMs']);
    const device=terminal({client,key:await keyFile(),id:input.id,authority:input.authority,clock:ticks});
    const proof=await device.time(input.round,input.maxWidth);
    let result=await device.useRoute(input.route,input.service,input.request,proof.id);
    // The completion confirmation may still be in flight. Retry the SAME signed
    // request (the device keeps its plan) until the center settles it or the
    // local poll budget is exhausted; the route's own windows/gap are the deadline.
    const tries=numeric(input.pollTries??30,'pollTries',1,300);
    const delay=numeric(input.pollDelayMs??100,'pollDelayMs',1,5000);
    for(let attempt=1;result.status==='pending' && attempt<tries;attempt++){
      await sleep(delay);
      result=await device.useRoute(input.route,input.service,input.request,proof.id);
    }
    if(result.status!=='pending'){
      // Best-effort delivery confirmation so review can tell a decided route
      // request whose workstation received the reply from one still unconfirmed.
      try {
        result.ack=await device.ackRoute(input.route,input.request,result.digest);
      } catch (error) {
        result.ack={acknowledged:false,error:error.message};
      }
    }
    return result;
  }
  if(action==='open'){
    requireArgs(args,1);
    const input=shape(await json(args[0]),['options','stations']);
    return operator.open(input.options,input.stations);
  }
  if(action==='status' || action==='seal'){
    requireArgs(args,1);
    return operator[action](args[0]);
  }
  if(action==='station'){
    requireArgs(args,2);
    const clock=station({client,key:await keyFile(),id:args[0],error:numeric(Number(args[1]),'error',1,2000)});
    const result=await clock.drain();
    if(result.errors.length)process.exitCode=2;
    return result;
  }
  must(action==='admit',422,'UNKNOWN_ACTION');
  requireArgs(args,1);
  const input=shape(await json(args[0]),['id','authority','round','maxWidth','exercise','service','request']);
  const device=terminal({client,key:await keyFile(),id:input.id,authority:input.authority,clock:ticks});
  const proof=await device.time(input.round,input.maxWidth);
  return device.use(input.exercise,input.service,input.request,proof.id);
}
run(process.argv.slice(2)).then(result=>console.log(JSON.stringify(result,null,2))).catch(error=>{
  console.error(error.message);
  process.exitCode=1;
});
