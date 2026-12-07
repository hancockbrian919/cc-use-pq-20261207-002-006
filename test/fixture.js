import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtemp,rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { credential,encodePublic,randomId,signed } from '../chronicle/crypto.js';
import { start } from '../chronicle/main.js';
import { connect } from '../chronicle/transport/client.js';
import { sample,station } from '../chronicle/edge/station.js';
import { terminal } from '../chronicle/edge/terminal.js';
import { routeFirst } from '../chronicle/edge/route-client.js';
import { roundOperator } from '../chronicle/edge/round-operator.js';

export const keys=()=>generateKeyPairSync('ed25519').privateKey;

export function fails(promise,status,code){
  return assert.rejects(promise,error=>{
    assert.equal(error.status,status);
    assert.equal(error.message,code);
    return true;
  });
}

export async function fixture(t){
  const root=await mkdtemp(join(tmpdir(),'chronicle-'));
  const location=join(root,'control.sqlite');
  const auditSecret=credential();
  const admin=credential();
  const authority=keys();
  const authorityPublic=encodePublic(authority);
  const tokens={admin};
  const endpoints={};
  const roster=new Map();
  const errors=[];
  const base=1_800_000_000_000;
  let tick=10000;
  let service;
  async function launch(){
    service=await start({location,authority,auditSecret,admin,clock:()=>tick,wall:()=>base,
      onUnexpected:error=>errors.push(error)});
  }
  await launch();
  t.after(async()=>{
    await service.close();
    await rm(root,{recursive:true,force:true});
    assert.deepEqual(errors,[]);
  });
  const link=name=>connect(service.url,tokens[name]);
  const req=(name,path,method,payload)=>link(name).request('/v1/'+path,method,payload);
  for(const [id,role] of [['watch','operator'],['review','reviewer'],['audit','auditor']]){
    tokens[id]=(await req('admin','staff','POST',{id,role})).token;
  }
  async function enroll(id,kind,domain,precision=2){
    const key=keys();
    const publicKey=encodePublic(key);
    const body={id,kind,publicKey,...(kind==='station'?{domain,maxError:precision}:{})};
    const result=await req('admin','endpoints','POST',body);
    tokens[id]=result.token;
    endpoints[id]={key,publicKey};
    if(kind==='station')roster.set(id,{publicKey,domain,maxError:precision});
    return result;
  }
  for(const [id,domain] of [['north','rack-a'],['south','rack-b'],['east','rack-c']]){
    await enroll(id,'station',domain);
  }
  await enroll('bench','terminal');
  await enroll('spare','terminal');
  await enroll('measure','terminal');
  const create=(changes={})=>req('watch','rounds','POST',{
    quorum:2,windowMs:3000,maxRtt:100,maxWidth:70,...changes
  });
  const challenge=(round,station)=>req('watch','rounds/'+round.id+'/challenge','POST',{station});
  const reading=(target,utc=base+tick,error=2)=>
    sample(endpoints[target.station].key,target.station,target,utc,error);
  const submit=(target,utc,error)=>req(target.station,'station/readings','POST',reading(target,utc,error));
  const seal=round=>req('watch','rounds/'+round.id+'/seal','POST');
  const disabled=name=>req('admin','endpoints/'+name+'/disable','POST');
  async function setClock(changes={},sources=['north','south']){
    const round=await create(changes);
    const samples=[];
    for(const source of sources) samples.push(await challenge(round,source));
    for(const item of samples){
      tick+=3;
      await submit(item);
    }
    const result=await seal(round);
    return {round,result,samples};
  }
  const requestProof=(round,name='bench',nonce=randomId(),maxWidth=70)=>
    signed(endpoints[name].key,'proof-request',{terminal:name,round:round.id,nonce,maxWidth});
  const proof=(round,name='bench',nonce,maxWidth)=>
    req(name,'terminal/proofs','POST',requestProof(round,name,nonce,maxWidth));
  const propose=(name='reading',range={},device='bench')=>req('watch','exercises','POST',{
    id:name,terminal:device,service:'log-view',starts:base+tick-200,ends:base+tick+200,...range
  });
  const approve=id=>req('review','exercises/'+id+'/approve','POST');
  const requestAccess=(proof,exercise='reading',request='run-a',name='bench',service='log-view')=>
    signed(endpoints[name].key,'exercise-access',{exercise,service,request,proof});
  const access=(proof,exercise,request,name='bench',service)=>
    req(name,'terminal/access','POST',requestAccess(proof,exercise,request,name,service));
  const edge=(name='bench',client=link(name),opts={})=>terminal({
    id:name,key:endpoints[name].key,authority:authorityPublic,client,clock:()=>tick,...opts
  });
  const stationClient=(name,utc=()=>base+tick)=>station({
    id:name,key:endpoints[name].key,client:link(name),clock:utc,error:roster.get(name).maxError
  });
  const routeWindow=(shift=0,pad=5000)=>({
    firstStarts:base+tick+shift-pad,firstEnds:base+tick+shift+pad,
    secondStarts:base+tick+shift-pad,secondEnds:base+tick+shift+pad
  });
  const proposeRoute=(id='route-one',range={})=>req('watch','routes','POST',{
    id,firstTerminal:'measure',secondTerminal:'bench',firstTask:'baseline',service:'control',
    maxGapMs:5000,...routeWindow(),...range
  });
  const approveRoute=id=>req('review','routes/'+id+'/approve','POST');
  const routeStatus=id=>req('watch','routes/'+id);
  const routeRequests=id=>req('watch','routes/'+id+'/requests');
  const routeEvidence=id=>req('audit','routes/'+id+'/evidence');
  const routeCompletionEnvelope=(route,proof,{task='baseline',taskRef=randomId(),nonce=randomId(),name='measure'}={})=>
    signed(endpoints[name].key,'route-complete',{route,terminal:name,task,taskRef,nonce,proof});
  const submitCompletion=(envelope,name='measure')=>
    req(name,'routes/'+envelope.body.route+'/complete','POST',envelope);
  const routeAccessEnvelope=(proof,{route='route-one',request='ctrl-a',service='control',name='bench'}={})=>
    signed(endpoints[name].key,'route-access',{route,service,request,proof});
  const routeAccess=(proof,options={})=>{
    const env=routeAccessEnvelope(proof,options);
    return req(options.name??'bench','routes/'+env.body.route+'/access','POST',env);
  };
  const routeAckEnvelope=(route,request,digest,name='bench')=>
    signed(endpoints[name].key,'route-ack',{route,request,digest});
  const routeAck=(route,request,digest,name='bench')=>
    req(name,'routes/'+route+'/ack','POST',routeAckEnvelope(route,request,digest,name));
  const routeFirstEdge=(name='measure',client=link(name))=>routeFirst({
    id:name,key:endpoints[name].key,authority:authorityPublic,client,clock:()=>tick
  });
  const routeTrust=()=>{
    const trust=new Map(roster);
    for(const [name,entry] of Object.entries(endpoints)){
      if(!trust.has(name)) trust.set(name,{publicKey:entry.publicKey});
    }
    return trust;
  };
  const audit=async()=>{
    const entries=[];
    let cursor=0;
    do{
      const page=await req('audit','audit?after='+cursor+'&limit=5');
      entries.push(...page.entries);
      cursor=page.next;
    }while(cursor!==null);
    return entries;
  };
  return {root,location,admin,auditSecret,authority,authorityPublic,base,tokens,endpoints,roster,enroll,
    req,link,create,challenge,reading,submit,seal,disabled,setClock,requestProof,proof,propose,approve,
    requestAccess,access,edge,stationClient,audit,
    proposeRoute,approveRoute,routeStatus,routeRequests,routeEvidence,routeWindow,
    routeCompletionEnvelope,submitCompletion,routeAccessEnvelope,routeAccess,routeAckEnvelope,routeAck,
    routeFirstEdge,routeTrust,
    operator:()=>roundOperator(link('watch')),tick:()=>tick,advance:time=>{tick+=time;},
    stop:()=>service.close(),address:()=>service.url,epoch:()=>service.epoch,
    async reopen(){await service.close();tick=10000;await launch();}};
}
