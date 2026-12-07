import { authenticate, canonical, commitment } from '../crypto.js';
import { must } from '../input.js';
import { verdict } from './exercises.js';
import { elapsed, evidenceInterval, forward, quorumEnvelope } from './intervals.js';
import { proofBody } from './proofs.js';
import { evaluateRoute } from './route-policy.js';

function check(condition, kind, subject) {
  must(condition,500,'INTEGRITY_FAILURE',{kind,subject});
}

function verifySample(db,item) {
  const station=db.one('SELECT * FROM endpoints WHERE id=?',item.station);
  const envelope={body:JSON.parse(item.signed_body),signature:item.signature};
  const body=envelope.body;
  authenticate(station.public_key,'sample',envelope);
  check(body.round===item.round && body.challenge===item.challenge && body.station===item.station &&
    body.epoch===item.epoch && body.error>=station.max_error && station.domain===item.domain &&
    commitment(envelope)===item.digest,'reading_binding',item.challenge);
  const duration=elapsed(item.sent,item.received);
  const bounds=evidenceInterval(body.utc,body.error,duration);
  check(item.received<item.expires && duration<=item.max_rtt &&
    bounds.lower===item.low && bounds.upper===item.high,'reading_interval',item.challenge);
}
function verifyEstimate(db,publicMaterial,item) {
  const envelope=JSON.parse(item.envelope);
  const body=envelope.body;
  authenticate(publicMaterial,'estimate',envelope);
  check(body.round===item.round && body.epoch===item.epoch &&
    body.lower===item.low && body.upper===item.high &&
    body.quorum===item.quorum && body.maxRtt===item.max_rtt && body.maxWidth===item.max_width &&
    body.sealedAt===item.sealed && body.roundEndsAt===item.round_expiry && commitment(envelope)===item.digest &&
    item.sealed<item.round_expiry && item.expires===item.sealed+15000,'estimate_binding',item.round);
  const samples=body.evidence.map(source=>{
    const row=db.one(`SELECT c.station,c.domain,c.sent,r.received,r.low,r.high FROM readings r
      JOIN challenges c ON c.challenge=r.challenge WHERE c.round=? AND r.digest=?`,item.round,source.digest);
    check(row?.station===source.station && row.domain===source.domain && row.sent===source.sent && row.received===source.received,'estimate_evidence',item.round);
    return forward({lower:row.low,upper:row.high},elapsed(row.received,item.sealed));
  });
  check(new Set(body.evidence.map(source=>source.domain)).size===samples.length,
    'estimate_diversity',item.round);
  const envelopeBounds=quorumEnvelope(samples,item.quorum,item.max_width);
  check(envelopeBounds.ok && envelopeBounds.lower===item.low && envelopeBounds.upper===item.high,
    'estimate_interval',item.round);
}

function verifyProof(db,material,item) {
  const envelope=JSON.parse(item.envelope);
  const body=envelope.body;
  authenticate(material,'time-proof',envelope);
  const ancestor=db.one(`SELECT e.*,r.epoch FROM estimates e JOIN rounds r ON r.id=e.round
    WHERE e.round=?`,item.round);
  check(body.id===item.id && body.nonce===item.nonce && body.terminal===item.terminal &&
    body.round===item.round && body.estimate===ancestor.digest && body.epoch===ancestor.epoch &&
    item.issued<item.expires && item.expires<=ancestor.expires &&
    item.expires-item.issued===body.lifetime,'proof_binding',item.id);
  const bound=forward({lower:ancestor.low,upper:ancestor.high},elapsed(ancestor.sealed,item.issued));
  check(body.lower===bound.lower && body.upper===bound.upper,'proof_interval',item.id);
}

function verifyAccess(material,row) {
  const decision=JSON.parse(row.response);
  const evidence=JSON.parse(row.envelope).body;
  const certificate=JSON.parse(row.certificate);
  authenticate(material,'decision',certificate);
  check(canonical(certificate.body)===canonical({...decision,
    window:{starts:row.starts,ends:row.ends},approvedBy:row.approved_by}),'access_certificate',row.proof);
  check(decision.proof===row.proof && decision.exercise===row.exercise && decision.request===row.request &&
    decision.terminal===row.terminal && decision.terminal===evidence.terminal &&
    decision.service===row.service && decision.epoch===evidence.epoch &&
    decision.observedAt>=row.issued && decision.observedAt<row.expires,'access_binding',row.proof);
  const bound=forward(evidence,elapsed(row.issued,decision.observedAt));
  check(decision.interval.lower===bound.lower && decision.interval.upper===bound.upper,'access_interval',row.proof);
  check(decision.outcome===verdict(bound,row),'access_outcome',row.proof);
}

function verifyRouteCompletion(db,material,row) {
  const route=db.one('SELECT * FROM routes WHERE id=?',row.route);
  check(route,'route_binding',row.route);
  const device=db.one('SELECT * FROM endpoints WHERE id=?',row.terminal);
  check(device && device.kind==='terminal' && route.first_terminal===row.terminal,
    'completion_endpoint',row.route);
  const envelope=JSON.parse(row.envelope);
  authenticate(device.public_key,'route-complete',envelope);
  check(commitment(envelope)===row.digest && canonical(envelope)===row.envelope,
    'completion_digest',row.route);
  const body=envelope.body;
  check(body.route===row.route && body.terminal===row.terminal && body.task===row.task &&
    body.task===route.first_task && body.taskRef===row.task_ref && body.nonce===row.nonce,
    'completion_body',row.route);
  const proof=body.proof;
  const pbody=proofBody(proof);
  authenticate(material,'time-proof',proof);
  const proofRow=db.one('SELECT * FROM time_proofs WHERE id=?',row.proof);
  check(proofRow && proofRow.envelope===canonical(proof) && pbody.id===row.proof &&
    pbody.terminal===row.terminal,'completion_proof_chain',row.route);
  const ancestor=db.one(`SELECT e.digest,r.epoch FROM estimates e JOIN rounds r ON r.id=e.round
    WHERE e.round=?`,pbody.round);
  check(ancestor && pbody.estimate===ancestor.digest && pbody.epoch===ancestor.epoch &&
    row.epoch===ancestor.epoch,'completion_ancestor',row.route);
  check(row.low===pbody.lower && row.high===pbody.upper,'completion_interval',row.route);
  const policy=evaluateRoute(route,{lower:row.low,upper:row.high},{lower:row.low,upper:row.high});
  const expectedFirst=policy.stage==='first-window'?policy.outcome:'admitted';
  check(row.first_outcome===expectedFirst,'completion_first_window',row.route);
  if (row.redeemed_request!==null) {
    const target=db.one('SELECT * FROM route_accesses WHERE route=? AND request=?',
      row.route,row.redeemed_request);
    check(target && target.status==='decided' && target.completion_digest===row.digest,
      'completion_redemption_target',row.route);
  }
}

function verifyRouteAccess(db,material,row) {
  const route=db.one('SELECT * FROM routes WHERE id=?',row.route);
  check(route,'route_binding',row.route+'/'+row.request);
  const device=db.one('SELECT * FROM endpoints WHERE id=?',row.terminal);
  check(device && device.kind==='terminal' && route.second_terminal===row.terminal,
    'route_access_endpoint',row.request);
  const envelope=JSON.parse(row.envelope);
  authenticate(device.public_key,'route-access',envelope);
  check(commitment(envelope)===row.digest && canonical(envelope)===row.envelope,
    'route_access_digest',row.request);
  const body=envelope.body;
  check(body.route===row.route && body.request===row.request && body.service===route.service &&
    body.proof.body.id===row.proof,'route_access_body',row.request);
  const proof=body.proof;
  const pbody=proofBody(proof);
  authenticate(material,'time-proof',proof);
  const proofRow=db.one('SELECT * FROM time_proofs WHERE id=?',row.proof);
  check(proofRow && proofRow.envelope===canonical(proof) && pbody.id===row.proof &&
    pbody.terminal===row.terminal && row.epoch===pbody.epoch,'route_access_proof',row.request);
  const bound=forward(pbody,elapsed(proofRow.issued,row.observed_at));
  check(row.observed_at===row.created && row.interval_low===bound.lower && row.interval_high===bound.upper,
    'route_access_interval',row.request);
  if (row.status==='pending') {
    check(row.response===null && row.certificate===null && row.completion_digest===null,
      'pending_payload',row.request);
    return;
  }
  check(row.status==='decided' && row.response && row.certificate && row.decided_at!==null,
    'route_access_status',row.request);
  const decision=JSON.parse(row.response);
  const certificate=JSON.parse(row.certificate);
  authenticate(material,'route-decision',certificate);
  check(canonical(certificate.body)===row.response,'route_decision_certificate',row.request);
  check(decision.route===row.route && decision.request===row.request && decision.digest===row.digest &&
    decision.proof===row.proof && decision.terminal===row.terminal && decision.epoch===row.epoch &&
    decision.observedAt===row.observed_at && decision.decidedAt===row.decided_at,
    'route_decision_binding',row.request);
  check(decision.interval.lower===row.interval_low && decision.interval.upper===row.interval_high,
    'route_decision_interval',row.request);
  const completion=row.completion_digest
    ? db.one('SELECT * FROM route_completions WHERE digest=?',row.completion_digest) : null;
  check(completion!==null && decision.completion===completion.digest,
    'route_decision_completion',row.request);
  const policy=evaluateRoute(route,{lower:completion.low,upper:completion.high},bound);
  check(decision.outcome===policy.outcome && decision.stage===policy.stage &&
    canonical(decision.gap)===canonical(policy.gap) && decision.maxGapMs===policy.maxGapMs,
    'route_decision_policy',row.request);
}

function verifyRoutes(db,material) {
  for (const row of db.rows('SELECT * FROM route_completions')) verifyRouteCompletion(db,material,row);
  for (const row of db.rows('SELECT * FROM route_accesses')) verifyRouteAccess(db,material,row);
}

export function integrity(db,material) {
  check(db.rows('PRAGMA foreign_key_check').length===0,'foreign_keys','db');
  const readings=db.rows(`SELECT x.*,c.station,c.round,c.domain,c.sent,r.epoch,r.expires,r.max_rtt FROM readings x
    JOIN challenges c ON c.challenge=x.challenge JOIN rounds r ON r.id=c.round`);
  for (const row of readings) verifySample(db,row);
  const estimates=db.rows(`SELECT e.*,r.epoch,r.quorum,r.max_width,r.max_rtt,r.expires AS round_expiry FROM estimates e
    JOIN rounds r ON r.id=e.round`);
  for (const row of estimates) verifyEstimate(db,material,row);
  const proofs=db.rows('SELECT * FROM time_proofs');
  for (const row of proofs) verifyProof(db,material,row);
  const accesses=db.rows(`SELECT a.*,p.envelope,p.issued,p.expires,e.service,e.terminal,e.starts,e.ends,e.approved_by
    FROM accesses a JOIN time_proofs p ON p.id=a.proof JOIN exercises e ON e.id=a.exercise`);
  for (const row of accesses) verifyAccess(material,row);
  verifyRoutes(db,material);
  return {readings:readings.length,estimates:estimates.length,proofs:proofs.length,decisions:accesses.length};
}
