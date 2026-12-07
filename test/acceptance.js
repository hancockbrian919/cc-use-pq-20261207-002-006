import assert from 'node:assert/strict';
import { fixture,fails } from './fixture.js';
import { verifyArchive,verifyRouteEvidence } from '../chronicle/authority/bundle.js';

let cleanup;
const f=await fixture({after(fn){cleanup=fn;}});
try{
  const first=await f.operator().open({quorum:2,windowMs:2000,maxWidth:90,maxRtt:100},['north','south']);
  assert.equal(first.errors.length,0);
  assert.equal(first.challenged.length,2);
  f.advance(4);
  await f.stationClient('north').drain();
  f.advance(4);
  await f.stationClient('south').drain();
  const {estimate}=await f.operator().seal(first.round.id);
  const now=f.base+f.tick();
  await f.propose('open',{starts:now-100,ends:now+120});
  await f.propose('border',{starts:now-120,ends:now});
  await f.approve('open');
  await f.approve('border');
  const device=f.edge();
  const p=await device.time(first.round.id,100);
  const ok=await device.use('open','log-view','entry',p.id);
  assert.equal(ok.outcome,'admitted');
  const p2=await device.time(first.round.id,100);
  assert.equal((await device.use('border','log-view','other',p2.id)).outcome,'uncertain_overlap');
  const historical=(await f.proof(first.round)).proof;
  await f.disabled('north');
  await fails(f.access(historical,'open','blocked'),410,'ESTIMATE_SOURCE_RETIRED');
  await f.reopen();
  await fails(f.proof(first.round),410,'ESTIMATE_EXPIRED');
  const archive=await f.req('audit','proofs/'+p.id+'/archive');
  const evidence=await f.req('audit','rounds/'+first.round.id+'/evidence');
  const checked=verifyArchive(archive,evidence,f.authorityPublic,f.roster);
  assert.equal(checked.decision.outcome,'admitted');
  const current=await f.setClock({},['south','east']);
  const next=(await f.proof(current.round)).proof;
  assert.equal((await f.access(next,'open','after-restart')).outcome,'admitted');
  const report=await f.req('audit','integrity');
  assert.equal(report.state.decisions,3);
  console.log(JSON.stringify({previousEpoch:estimate.body.epoch,currentEpoch:f.epoch(),
    original:checked.decision.outcome,boundary:'uncertain_overlap',historical:checked.status,
    ledger:report},null,2));

  // ===== Two-segment route: formal approval, station-certified completion,
  // different timing rounds per leg, and out-of-order network delivery. =====
  const routeRoundA=await f.setClock({},['south','east']);
  const routeRoundB=await f.setClock({},['south','east']);
  const routeNow=f.base+f.tick();
  await f.proposeRoute('chain-demo',{
    firstStarts:routeNow-60000,firstEnds:routeNow+60000,
    secondStarts:routeNow-60000,secondEnds:routeNow+60000,maxGapMs:8000
  });
  await f.approveRoute('chain-demo');
  const measureProof=(await f.proof(routeRoundA.round,'measure')).proof;
  const completionEnv=f.routeCompletionEnvelope('chain-demo',measureProof);
  f.advance(120);
  const controlProof=(await f.proof(routeRoundB.round)).proof;
  const accessEnv=f.routeAccessEnvelope(controlProof,{route:'chain-demo',request:'control-demo'});
  // Second request reaches the center before the completion confirmation.
  const pending=await f.req('bench','routes/chain-demo/access','POST',accessEnv);
  assert.equal(pending.status,'pending');
  assert.equal(pending.outcome,'awaiting_completion');
  f.advance(300);
  // Completion confirmation arrives late; the original request is settled
  // from the signed completion interval, not the confirmation receipt time.
  const completionReply=await f.submitCompletion(completionEnv,'measure');
  assert.equal(completionReply.repeated,false);
  assert.equal(completionReply.settlement.request,'control-demo');
  assert.equal(completionReply.settlement.outcome,'admitted');
  assert.equal(completionReply.settlement.observedAt,pending.observedAt);
  const retried=await f.req('bench','routes/chain-demo/access','POST',accessEnv);
  assert.equal(retried.repeated,true);
  assert.equal(retried.observedAt,pending.observedAt);
  await f.routeAck('chain-demo','control-demo',pending.digest);
  const routeDetail=await f.routeStatus('chain-demo');
  assert.equal(routeDetail.linkage.admittedRequest,'control-demo');
  assert.equal(routeDetail.requests[0].status,'decided');
  assert.ok(routeDetail.requests[0].acknowledgedAt!==null);
  const routeEvidence=await f.routeEvidence('chain-demo');
  const routeChecked=verifyRouteEvidence(routeEvidence,f.authorityPublic,f.routeTrust());
  assert.equal(routeChecked.status,'historically_verified');
  assert.equal(routeChecked.decisions[0].outcome,'admitted');
  // The single completion receipt cannot back a second distinct access.
  const extraProof=(await f.proof(routeRoundB.round)).proof;
  await fails(f.routeAccess(extraProof,{route:'chain-demo',request:'control-second'}),
    409,'COMPLETION_ALREADY_REDEEMED');

  // A route whose real completion-to-request gap exceeds the approved cap is
  // refused as gap_exceeded even when the confirmation is delivered late.
  const lateNow=f.base+f.tick();
  await f.proposeRoute('chain-late',{
    firstStarts:lateNow-100000,firstEnds:lateNow+100000,
    secondStarts:lateNow-100000,secondEnds:lateNow+100000,maxGapMs:50
  });
  await f.approveRoute('chain-late');
  const lateRoundA=await f.setClock({},['south','east']);
  const lateProof1=(await f.proof(lateRoundA.round,'measure')).proof;
  const lateEnv=f.routeCompletionEnvelope('chain-late',lateProof1);
  f.advance(5000);
  const lateRoundB=await f.setClock({},['south','east']);
  const lateProof2=(await f.proof(lateRoundB.round)).proof;
  const lateAccess=f.routeAccessEnvelope(lateProof2,{route:'chain-late',request:'late-1'});
  await f.req('bench','routes/chain-late/access','POST',lateAccess);
  f.advance(1000);
  const lateDone=await f.submitCompletion(lateEnv,'measure');
  assert.equal(lateDone.settlement.outcome,'gap_exceeded');
  const lateChecked=verifyRouteEvidence(await f.routeEvidence('chain-late'),
    f.authorityPublic,f.routeTrust());
  assert.equal(lateChecked.decisions[0].outcome,'gap_exceeded');
  const routeReport=await f.req('audit','integrity');
  console.log(JSON.stringify({
    route:{
      admitted:{route:'chain-demo',completion:routeDetail.completion.digest,
        request:routeDetail.linkage.admittedRequest,rounds:[routeRoundA.round.id,routeRoundB.round.id],
        delivery:'acknowledged',verified:routeChecked.status},
      gapRefused:{route:'chain-late',outcome:lateDone.settlement.outcome,
        gapMax:lateDone.settlement.gap.max}
    },
    integrity:routeReport.state
  },null,2));
}finally{
  await cleanup();
}
