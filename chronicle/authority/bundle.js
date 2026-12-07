import { authenticate, canonical, commitment } from '../crypto.js';
import { existing, hex, must, numeric, shape, word } from '../input.js';
import { elapsed, evidenceInterval, forward, quorumEnvelope, validateInterval } from './intervals.js';
import { verdict } from './exercises.js';
import { proofBody } from './proofs.js';
import { evaluateRoute } from './route-policy.js';

export function exportBundle(db,id) {
  const e=existing(db.one(`SELECT est.*,r.epoch,r.quorum,r.max_width,r.max_rtt,r.expires AS round_end
    FROM estimates est JOIN rounds r ON r.id=est.round WHERE round=?`,hex(id,'round')),404,'ESTIMATE_UNKNOWN');
  const estimate=JSON.parse(e.envelope);
  const samples=estimate.body.evidence.map(source=>{
    const row=db.one(`SELECT c.station,c.domain,c.sent,e.public_key,e.max_error,r.received,r.signed_body,r.signature
      FROM readings r JOIN challenges c ON c.challenge=r.challenge JOIN endpoints e ON e.id=c.station
      WHERE c.round=? AND r.digest=?`,id,source.digest);
    must(row,500,'EVIDENCE_MISSING');
    return {
      station:row.station,domain:row.domain,publicKey:row.public_key,maxError:row.max_error,
      sent:row.sent,received:row.received,reading:{body:JSON.parse(row.signed_body),signature:row.signature}
    };
  });
  return {estimate,limits:{maxRtt:e.max_rtt,maxWidth:e.max_width},sealedAt:e.sealed,
    roundEndsAt:e.round_end,samples};
}

function verifySample(source,ref,estimate,limits,sealedAt,roster) {
  shape(source,['station','domain','publicKey','maxError','sent','received','reading']);
  word(source.station,'station');
  word(source.domain,'domain');
  const pin=existing(roster.get(source.station),403,'EVIDENCE_UNPINNED');
  must(pin.publicKey===source.publicKey && pin.domain===source.domain && pin.maxError===source.maxError,
    403,'EVIDENCE_ROSTER_MISMATCH');
  shape(source.reading,['body','signature']);
  const body=shape(source.reading.body,['round','station','challenge','utc','error','epoch']);
  hex(body.challenge,'challenge');
  numeric(body.utc,'utc');
  numeric(body.error,'error',pin.maxError,2000);
  authenticate(pin.publicKey,'sample',source.reading);
  must(body.round===estimate.round && body.epoch===estimate.epoch && body.station===source.station &&
    ref.station===source.station && ref.domain===source.domain && ref.digest===commitment(source.reading) &&
    ref.sent===source.sent && ref.received===source.received,
  403,'EVIDENCE_MISMATCH');
  numeric(source.sent,'sent');
  numeric(source.received,'received',source.sent,sealedAt);
  const duration=elapsed(source.sent,source.received);
  must(duration<=limits.maxRtt,409,'EVIDENCE_ROUND_TRIP');
  return forward(evidenceInterval(body.utc,body.error,duration),elapsed(source.received,sealedAt));
}

export function verifyBundle(bundle,authority,roster) {
  shape(bundle,['estimate','limits','sealedAt','roundEndsAt','samples']);
  shape(bundle.estimate,['body','signature']);
  const body=shape(bundle.estimate.body,['round','epoch','lower','upper','quorum','maxRtt','maxWidth','sealedAt','roundEndsAt','evidence']);
  shape(bundle.limits,['maxRtt','maxWidth']);
  hex(body.round,'round');
  numeric(body.epoch,'epoch',1);
  validateInterval(body);
  numeric(body.quorum,'quorum',2,9);
  numeric(bundle.limits.maxRtt,'maxRtt',10,5000);
  numeric(bundle.limits.maxWidth,'maxWidth',10,20000);
  numeric(bundle.sealedAt,'sealedAt');
  numeric(bundle.roundEndsAt,'roundEndsAt',bundle.sealedAt+1);
  must(body.maxRtt===bundle.limits.maxRtt && body.maxWidth===bundle.limits.maxWidth &&
    body.sealedAt===bundle.sealedAt && body.roundEndsAt===bundle.roundEndsAt,403,'BUNDLE_LIMIT_BINDING');
  must(roster instanceof Map,422,'ROSTER_REQUIRED');
  authenticate(authority,'estimate',bundle.estimate);
  must(Array.isArray(bundle.samples) && Array.isArray(body.evidence) &&
    bundle.samples.length===body.evidence.length && bundle.samples.length<=15,409,'EVIDENCE_COUNT');
  const intervals=bundle.samples.map((sample,index)=>{
    const reference=shape(body.evidence[index],['station','domain','digest','sent','received']);
    return verifySample(sample,reference,body,bundle.limits,bundle.sealedAt,roster);
  });
  must(new Set(bundle.samples.map(item=>item.domain)).size===bundle.samples.length,
    409,'EVIDENCE_DOMAIN_DUPLICATE');
  const result=quorumEnvelope(intervals,body.quorum,bundle.limits.maxWidth);
  must(result.ok && result.lower===body.lower && result.upper===body.upper,409,'ESTIMATE_RECONSTRUCTION');
  return {round:body.round,epoch:body.epoch,lower:body.lower,upper:body.upper,status:'historically_verified'};
}

export function proofArchive(db,id) {
  const row=existing(db.one('SELECT * FROM time_proofs WHERE id=?',hex(id,'proof')),404,'PROOF_UNKNOWN');
  const verification=db.one('SELECT certificate FROM accesses WHERE proof=?',id);
  return {
    proof:JSON.parse(row.envelope),issuedAt:row.issued,expiresAt:row.expires,
    decision:verification?JSON.parse(verification.certificate):null
  };
}

export function verifyArchive(archive,bundle,authority,roster) {
  shape(archive,['proof','issuedAt','expiresAt','decision']);
  const estimate=verifyBundle(bundle,authority,roster);
  const proof=proofBody(archive.proof);
  authenticate(authority,'time-proof',archive.proof);
  must(proof.estimate===commitment(bundle.estimate) && proof.round===estimate.round && proof.epoch===estimate.epoch,
    403,'ARCHIVE_ANCESTOR_MISMATCH');
  numeric(archive.issuedAt,'issuedAt',bundle.sealedAt);
  numeric(archive.expiresAt,'expiresAt',archive.issuedAt+1);
  const bounds=forward(estimate,elapsed(bundle.sealedAt,archive.issuedAt));
  must(bounds.lower===proof.lower && bounds.upper===proof.upper &&
    archive.expiresAt-archive.issuedAt===proof.lifetime,409,'ARCHIVE_TIME_MISMATCH');
  const decision=archive.decision===null?null:verifyDecision(archive.decision,proof,archive,authority);
  return {proof:proof.id,round:proof.round,epoch:proof.epoch,terminal:proof.terminal,
    status:'historically_verified',interval:bounds,decision};
}

function verifyDecision(envelope,proof,archive,authority) {
  shape(envelope,['body','signature']);
  const body=shape(envelope.body,['exercise','terminal','service','request','digest','proof',
    'interval','outcome','epoch','observedAt','window','approvedBy']);
  authenticate(authority,'decision',envelope);
  for (const key of ['exercise','terminal','service','request','approvedBy']) word(body[key],key);
  hex(body.digest,'digest');
  must(body.proof===proof.id && body.terminal===proof.terminal && body.epoch===proof.epoch,
    403,'ARCHIVE_DECISION_BINDING');
  numeric(body.observedAt,'observedAt',archive.issuedAt,archive.expiresAt-1);
  shape(body.window,['starts','ends']);
  numeric(body.window.starts,'starts');
  numeric(body.window.ends,'ends',body.window.starts+1);
  shape(body.interval,['lower','upper']);
  validateInterval(body.interval);
  const interval=forward(proof,elapsed(archive.issuedAt,body.observedAt));
  must(canonical(body.interval)===canonical(interval) && body.outcome===verdict(interval,body.window),
    409,'ARCHIVE_DECISION_INTERVAL');
  return {exercise:body.exercise,service:body.service,request:body.request,outcome:body.outcome,interval};
}

const routeFields = ['id','firstTerminal','secondTerminal','firstTask','service',
  'firstStarts','firstEnds','secondStarts','secondEnds','maxGapMs','author','approvedBy','revokedBy','created'];
const routeDecisionFields = ['route','request','terminal','service','digest','proof','completion',
  'completionInterval','interval','gap','maxGapMs','stage','outcome','epoch','observedAt','decidedAt'];

function routePin(roster,id) {
  must(roster instanceof Map,422,'ROSTER_REQUIRED');
  const pin=roster.get(id);
  must(pin && typeof pin.publicKey==='string',403,'EVIDENCE_UNPINNED',{id});
  return pin.publicKey;
}

// Offline recomputation for a two-segment route evidence export. It replays
// the quorum round bundles behind both legs' proofs, checks every signature,
// reconstructs the completion interval C and each request interval N, and
// re-derives the window and gap decisions. It proves historical consistency,
// not current authorization.
export function verifyRouteEvidence(evidence,authority,roster) {
  shape(evidence,['route','completion','requests']);
  const route=shape(evidence.route,routeFields);
  word(route.id,'route');
  for (const key of ['firstStarts','firstEnds','secondStarts','secondEnds','maxGapMs','created']) {
    numeric(route[key],key);
  }
  must(route.firstEnds>route.firstStarts && route.secondEnds>route.secondStarts && route.maxGapMs>0,
    403,'ROUTE_WINDOW_INVALID');
  let completion=null;
  let C=null;
  if (evidence.completion!==null) {
    const item=shape(evidence.completion,['digest','receivedAt','interval','firstOutcome',
      'redeemedRequest','envelope','proofArchive','roundEvidence']);
    numeric(item.receivedAt,'receivedAt');
    const envelope=shape(item.envelope,['body','signature']);
    const body=shape(envelope.body,['route','terminal','task','taskRef','nonce','proof']);
    word(body.route,'route'); word(body.terminal,'terminal'); word(body.task,'task');
    hex(body.taskRef,'taskRef'); hex(body.nonce,'nonce');
    must(body.route===route.id && body.terminal===route.firstTerminal && body.task===route.firstTask,
      403,'ROUTE_COMPLETION_BINDING');
    authenticate(routePin(roster,body.terminal),'route-complete',envelope);
    must(item.digest===commitment(envelope),403,'ROUTE_COMPLETION_DIGEST');
    const proofCheck=verifyArchive(item.proofArchive,item.roundEvidence,authority,roster);
    const proof=item.proofArchive.proof;
    must(proof.body.id===body.proof.body.id && proof.body.terminal===body.terminal &&
      proof.body.round===proofCheck.round,403,'ROUTE_COMPLETION_PROOF_BINDING');
    C={lower:proof.body.lower,upper:proof.body.upper};
    validateInterval(C);
    must(canonical(item.interval)===canonical(C),409,'ROUTE_COMPLETION_INTERVAL');
    const policy=evaluateRoute(route,C,C);
    const expectedFirst=policy.stage==='first-window'?policy.outcome:'admitted';
    must(item.firstOutcome===expectedFirst,409,'ROUTE_COMPLETION_FIRST_WINDOW');
    completion={digest:item.digest,interval:C,firstOutcome:item.firstOutcome,
      redeemedRequest:item.redeemedRequest};
  }
  const decisions=[];
  let redeemed=false;
  for (const item of evidence.requests) {
    shape(item,['request','terminal','status','digest','envelope','observedAt','interval',
      'completionDigest','decidedAt','acknowledgedAt','response','certificate','proofArchive','roundEvidence']);
    word(item.request,'request'); word(item.terminal,'terminal');
    numeric(item.observedAt,'observedAt');
    const envelope=shape(item.envelope,['body','signature']);
    const body=shape(envelope.body,['route','service','request','proof']);
    must(body.route===route.id && body.request===item.request && body.service===route.service &&
      item.terminal===route.secondTerminal,403,'ROUTE_ACCESS_BINDING');
    authenticate(routePin(roster,item.terminal),'route-access',envelope);
    must(item.digest===commitment(envelope),403,'ROUTE_ACCESS_DIGEST');
    const proofCheck=verifyArchive(item.proofArchive,item.roundEvidence,authority,roster);
    const proof=item.proofArchive.proof;
    must(proof.body.id===body.proof.body.id && proof.body.terminal===route.secondTerminal &&
      proof.body.round===proofCheck.round,403,'ROUTE_ACCESS_PROOF_BINDING');
    const N=forward(proof.body,elapsed(item.proofArchive.issuedAt,item.observedAt));
    validateInterval(N);
    must(canonical(item.interval)===canonical(N),409,'ROUTE_ACCESS_INTERVAL');
    if (item.status==='pending') {
      must(item.response===null && item.certificate===null,409,'PENDING_HAS_DECISION');
      decisions.push({request:item.request,status:'pending'});
      continue;
    }
    must(item.status==='decided' && item.response && item.certificate,409,'ROUTE_REQUEST_STATUS');
    const decision=shape(item.response,routeDecisionFields);
    const certificate=shape(item.certificate,['body','signature']);
    authenticate(authority,'route-decision',certificate);
    must(canonical(certificate.body)===canonical(decision),403,'ROUTE_DECISION_CERTIFICATE');
    must(decision.route===route.id && decision.request===item.request && decision.digest===item.digest &&
      decision.proof===proof.body.id && decision.terminal===route.secondTerminal &&
      decision.epoch===proof.body.epoch,403,'ROUTE_DECISION_BINDING');
    must(canonical(decision.interval)===canonical(N),409,'ROUTE_DECISION_INTERVAL');
    if (completion) {
      must(decision.completion===completion.digest && item.completionDigest===completion.digest,
        403,'ROUTE_DECISION_COMPLETION');
      const expected=evaluateRoute(route,C,N);
      must(decision.outcome===expected.outcome && decision.stage===expected.stage &&
        canonical(decision.gap)===canonical(expected.gap) && decision.maxGapMs===expected.maxGapMs,
        409,'ROUTE_DECISION_POLICY');
      if (decision.outcome==='admitted') {
        must(completion.redeemedRequest===item.request && !redeemed,409,'ROUTE_REDEMPTION_LINK');
        redeemed=true;
      }
    }
    decisions.push({request:item.request,status:'decided',outcome:decision.outcome,
      completion:decision.completion,acknowledgedAt:item.acknowledgedAt});
  }
  return {status:'historically_verified',route:route.id,completion,decisions};
}
