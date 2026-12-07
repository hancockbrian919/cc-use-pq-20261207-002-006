import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { fixture, fails } from './fixture.js';
import { start } from '../chronicle/main.js';
import { verifyRouteEvidence } from '../chronicle/authority/bundle.js';

const wide = (f, pad = 120000) => {
  const now = f.base + f.tick();
  return {
    firstStarts: now - pad, firstEnds: now + pad,
    secondStarts: now - pad, secondEnds: now + pad, maxGapMs: 10000
  };
};

async function sealedRound(f, sources = ['north', 'south']) {
  return (await f.setClock({}, sources)).round;
}

async function completeFirstLeg(f, routeId, round, { advance = 0, envelopeOnly = false, taskRef } = {}) {
  if (advance) f.advance(advance);
  const p1 = (await f.proof(round, 'measure')).proof;
  const env = f.routeCompletionEnvelope(routeId, p1, { taskRef });
  if (envelopeOnly) return { env, p1 };
  const reply = await f.submitCompletion(env, 'measure');
  return { reply, env, p1 };
}

test('a formally approved two-leg route links the certified completion to exactly one admission', async t => {
  const f = await fixture(t);
  const roundA = await sealedRound(f);
  const route = await f.proposeRoute('route-a', wide(f));
  await fails(f.req('watch', 'routes/route-a/approve', 'POST'), 403, 'ROLE_DENIED');
  await f.approveRoute('route-a');
  assert.equal((await f.routeStatus('route-a')).status, 'approved');

  const { reply: completion } = await completeFirstLeg(f, 'route-a', roundA);
  assert.equal(completion.repeated, false);
  assert.equal(completion.completion.firstOutcome, 'admitted');
  assert.equal(completion.settlement, null);

  const roundB = await sealedRound(f);
  const p2 = (await f.proof(roundB)).proof;
  const access = await f.routeAccess(p2, { route: 'route-a', request: 'ctrl-1' });
  assert.equal(access.outcome, 'admitted');
  assert.equal(access.repeated, false);
  assert.equal(access.completion, completion.completion.digest);
  assert.ok(access.gap.max <= 10000);
  assert.ok(access.interval.lower >= route.secondWindow.starts);
  assert.ok(access.interval.upper < route.secondWindow.ends);
  const detail = await f.routeStatus('route-a');
  assert.equal(detail.completion.digest, completion.completion.digest);
  assert.equal(detail.linkage.supportedRequest, 'ctrl-1');
  assert.equal(detail.linkage.admittedRequest, 'ctrl-1');
  assert.equal(detail.linkage.admitted, true);
  assert.equal(detail.requests[0].status, 'decided');
  assert.equal(detail.requests[0].outcome, 'admitted');
  assert.equal(detail.requests[0].delivery, 'awaiting_reply');
  assert.equal(detail.requests[0].acknowledgedAt, null);

  const ack = await f.routeAck('route-a', 'ctrl-1', access.digest);
  assert.equal(ack.repeated, false);
  const afterAck = await f.routeRequests('route-a');
  assert.ok(afterAck.requests[0].acknowledgedAt !== null);
  assert.equal(afterAck.requests[0].delivery, 'acknowledged');
  assert.equal((await f.routeAck('route-a', 'ctrl-1', access.digest)).repeated, true);

  const retryEnv = f.routeAccessEnvelope(p2, { route: 'route-a', request: 'ctrl-1' });
  const retry = await f.req('bench', 'routes/route-a/access', 'POST', retryEnv);
  assert.equal(retry.repeated, true);
  assert.equal(retry.observedAt, access.observedAt);
  assert.equal((await f.routeRequests('route-a')).requests[0].retries, 1);

  const evidence = await f.routeEvidence('route-a');
  const checked = verifyRouteEvidence(evidence, f.authorityPublic, f.routeTrust());
  assert.equal(checked.status, 'historically_verified');
  assert.equal(checked.completion.digest, completion.completion.digest);
  assert.deepEqual(checked.decisions.map(d => [d.request, d.outcome]), [['ctrl-1', 'admitted']]);
  const integrityReport = await f.req('audit', 'integrity');
  assert.equal(integrityReport.state.decisions, 0);
  const decided = (await f.routeRequests('route-a')).requests.filter(r => r.status === 'decided');
  assert.equal(decided.length, 1);
});

test('out-of-order second request stays pending and is settled from the real completion interval', async t => {
  const f = await fixture(t);
  const roundA = await sealedRound(f);
  await f.proposeRoute('route-reorder', { ...wide(f), maxGapMs: 2000 });
  await f.approveRoute('route-reorder');

  const held = await completeFirstLeg(f, 'route-reorder', roundA, { envelopeOnly: true });
  f.advance(300);
  const roundB = await sealedRound(f);
  const p2 = (await f.proof(roundB)).proof;
  const env2 = f.routeAccessEnvelope(p2, { route: 'route-reorder', request: 'ctrl-r' });

  const pending = await f.req('bench', 'routes/route-reorder/access', 'POST', env2);
  assert.equal(pending.status, 'pending');
  assert.equal(pending.outcome, 'awaiting_completion');
  const pendingAt = pending.observedAt;
  let detail = await f.routeStatus('route-reorder');
  assert.equal(detail.completion, null);
  assert.equal(detail.requests[0].status, 'pending');
  assert.equal(detail.requests[0].delivery, 'not_decided');

  f.advance(500); // completion confirmation is only delivered now
  const done = await f.submitCompletion(held.env, 'measure');
  assert.equal(done.repeated, false);
  assert.equal(done.settlement.request, 'ctrl-r');
  assert.equal(done.settlement.outcome, 'admitted');
  assert.equal(done.settlement.observedAt, pendingAt);
  assert.ok(done.settlement.decidedAt >= pendingAt);

  const retry = await f.req('bench', 'routes/route-reorder/access', 'POST', env2);
  assert.equal(retry.repeated, true);
  assert.equal(retry.outcome, 'admitted');
  assert.equal(retry.observedAt, pendingAt);

  detail = await f.routeStatus('route-reorder');
  assert.equal(detail.requests.length, 1);
  assert.equal(detail.requests[0].status, 'decided');
  assert.equal(detail.linkage.admittedRequest, 'ctrl-r');
  const evidence = await f.routeEvidence('route-reorder');
  const checked = verifyRouteEvidence(evidence, f.authorityPublic, f.routeTrust());
  assert.equal(checked.decisions[0].outcome, 'admitted');
});

test('the gap cap uses worst-case intervals and never the confirmation receipt time', async t => {
  const f = await fixture(t);
  const roundA = await sealedRound(f);
  const now = f.base + f.tick();
  await f.proposeRoute('route-gap', {
    firstStarts: now - 100000, firstEnds: now + 100000,
    secondStarts: now - 100000, secondEnds: now + 100000, maxGapMs: 100
  });
  await f.approveRoute('route-gap');

  const held = await completeFirstLeg(f, 'route-gap', roundA, { envelopeOnly: true });
  f.advance(5000); // real completion -> second request gap is ~5s, far over the 100ms cap
  const roundB = await sealedRound(f);
  const p2 = (await f.proof(roundB)).proof;
  const env2 = f.routeAccessEnvelope(p2, { route: 'route-gap', request: 'ctrl-late' });
  const pending = await f.req('bench', 'routes/route-gap/access', 'POST', env2);
  assert.equal(pending.status, 'pending');
  f.advance(1000); // confirmation receipt arrives even later
  const done = await f.submitCompletion(held.env, 'measure');
  assert.equal(done.settlement.outcome, 'gap_exceeded');
  assert.equal(done.settlement.stage, 'gap');
  assert.ok(done.settlement.gap.max > 100);
  const requests = await f.routeRequests('route-gap');
  assert.equal(requests.requests[0].status, 'decided');
  const detail = await f.routeStatus('route-gap');
  assert.equal(detail.requests[0].status, 'decided');
  const evidence = await f.routeEvidence('route-gap');
  const checked = verifyRouteEvidence(evidence, f.authorityPublic, f.routeTrust());
  assert.equal(checked.decisions[0].outcome, 'gap_exceeded');
});

test('one completion redeems at most one second access and retries stay idempotent', async t => {
  const f = await fixture(t);
  const roundA = await sealedRound(f);
  await f.proposeRoute('route-once', wide(f));
  await f.approveRoute('route-once');
  const firstLeg = await completeFirstLeg(f, 'route-once', roundA);
  const roundB = await sealedRound(f);
  const p2 = (await f.proof(roundB)).proof;
  const first = await f.routeAccess(p2, { route: 'route-once', request: 'only-one' });
  assert.equal(first.outcome, 'admitted');

  const p3 = (await f.proof(roundB)).proof;
  await fails(f.routeAccess(p3, { route: 'route-once', request: 'second-request' }),
    409, 'COMPLETION_ALREADY_REDEEMED');

  const sameEnv = f.routeAccessEnvelope(p2, { route: 'route-once', request: 'only-one' });
  const again = await f.req('bench', 'routes/route-once/access', 'POST', sameEnv);
  assert.equal(again.repeated, true);
  assert.equal(again.observedAt, first.observedAt);

  // A different completion body for the same route conflicts; replaying the
  // exact original completion envelope is the safe idempotent path.
  const otherCompletion = f.routeCompletionEnvelope('route-once',
    (await f.proof(roundA, 'measure')).proof);
  await fails(f.submitCompletion(otherCompletion, 'measure'), 409, 'COMPLETION_CONFLICT');
  const replay = await f.submitCompletion(firstLeg.env, 'measure');
  assert.equal(replay.repeated, true);
  assert.equal(replay.completion.digest, firstLeg.reply.completion.digest);
});

test('route identities, signatures and approvals cannot be crossed or forged', async t => {
  const f = await fixture(t);
  const roundA = await sealedRound(f);
  await f.proposeRoute('route-a', wide(f));
  await f.proposeRoute('route-b', wide(f));
  // Proposed routes are not active until the reviewer approves.
  const p1 = (await f.proof(roundA, 'measure')).proof;
  const unapproved = f.routeCompletionEnvelope('route-a', p1);
  await fails(f.submitCompletion(unapproved, 'measure'), 409, 'ROUTE_INACTIVE');
  await fails(f.routeAccess(p1, { route: 'route-a', request: 'x' }), 409, 'ROUTE_INACTIVE');
  await f.approveRoute('route-a');
  await f.approveRoute('route-b');

  // The second workstation key cannot certify the first leg.
  const wrongSigner = f.routeCompletionEnvelope('route-a', p1, { name: 'bench' });
  await fails(f.submitCompletion(wrongSigner, 'bench'), 403, 'ROUTE_FIRST_TERMINAL_BINDING');

  // A completion envelope for route-a cannot be posted to route-b's path.
  const envA = f.routeCompletionEnvelope('route-a', p1);
  await fails(f.req('measure', 'routes/route-b/complete', 'POST', envA), 404, 'ROUTE_UNKNOWN');

  // Tampered signature is rejected (flip one signature byte, keep encoding canonical).
  const tampered = structuredClone(envA);
  const sigBytes = Buffer.from(tampered.signature, 'base64url');
  sigBytes[0] ^= 0x01;
  tampered.signature = sigBytes.toString('base64url');
  await fails(f.submitCompletion(tampered, 'measure'), 403, 'INVALID_SIGNATURE');

  // The first workstation cannot play the second leg, and the service must match.
  const p2 = (await f.proof(roundA, 'bench')).proof;
  await fails(f.routeAccess(p2, { route: 'route-a', request: 'y', name: 'measure' }),
    404, 'ROUTE_UNKNOWN');
  await fails(f.routeAccess(p2, { route: 'route-a', request: 'y', service: 'other' }),
    404, 'ROUTE_UNKNOWN');

  // Role boundaries on review queries and evidence.
  await fails(f.req('bench', 'routes/route-a'), 403, 'ROLE_DENIED');
  await fails(f.req('measure', 'routes/route-a/evidence'), 403, 'ROLE_DENIED');
  const evidence = await f.req('audit', 'routes/route-a/evidence');
  assert.equal(evidence.route.id, 'route-a');
});

test('second-leg windows use the whole current proof interval and stale proofs are refused', async t => {
  const f = await fixture(t);
  const roundA = await sealedRound(f);
  const center = f.base + f.tick();
  await f.proposeRoute('route-win', {
    firstStarts: center - 100000, firstEnds: center + 100000,
    secondStarts: center - 100, secondEnds: center + 100, maxGapMs: 100000
  });
  await f.approveRoute('route-win');
  await completeFirstLeg(f, 'route-win', roundA);
  const roundB = await sealedRound(f);
  const safe = (await f.proof(roundB)).proof;
  assert.equal((await f.routeAccess(safe, { route: 'route-win', request: 'win-safe' })).outcome, 'admitted');

  const boundary = (await f.proof(roundB)).proof;
  f.advance(1000);
  const beforeRoute = await f.proposeRoute('route-before', {
    ...wide(f), secondStarts: f.base + f.tick() + 20000, secondEnds: f.base + f.tick() + 40000
  });
  await f.approveRoute('route-before');
  // route-before has no completion; its access stays pending rather than deciding.
  const pending = await f.routeAccess(boundary, { route: 'route-before', request: 'q' });
  assert.equal(pending.status, 'pending');

  const stale = (await f.proof(roundB)).proof;
  f.advance(5000);
  await fails(f.routeAccess(stale, { route: 'route-win', request: 'stale' }), 410, 'PROOF_EXPIRED');
});

test('edge client retries the same route request after a lost reply and can acknowledge', async t => {
  const f = await fixture(t);
  const roundA = await sealedRound(f);
  await f.proposeRoute('route-edge', wide(f));
  await f.approveRoute('route-edge');
  await completeFirstLeg(f, 'route-edge', roundA);
  const roundB = await sealedRound(f);

  const actual = f.link('bench');
  let lost = false;
  const unreliable = {
    async request(path, method, payload) {
      const received = await actual.request(path, method, payload);
      if (path.endsWith('/routes/route-edge/access') && !lost) {
        lost = true;
        throw new Error('response lost');
      }
      return received;
    }
  };
  const device = f.edge('bench', unreliable);
  const ticket = await device.time(roundB.id, 100);
  await assert.rejects(device.useRoute('route-edge', 'control', 'edge-1', ticket.id), /response lost/);
  const confirmed = await device.useRoute('route-edge', 'control', 'edge-1', ticket.id);
  assert.equal(confirmed.repeated, true);
  assert.equal(confirmed.outcome, 'admitted');
  const ack = await device.ackRoute('route-edge', 'edge-1', confirmed.digest);
  assert.equal(ack.acknowledgedAt !== null, true);
  const detail = await f.routeStatus('route-edge');
  assert.equal(detail.requests[0].acknowledgedAt, ack.acknowledgedAt);
  assert.equal((await f.audit()).filter(e => e.kind === 'route.decided').length, 1);
});

test('a new process epoch keeps route history and can run a fresh route with new rounds', async t => {
  const f = await fixture(t);
  const roundA = await sealedRound(f);
  await f.proposeRoute('route-restart', wide(f));
  await f.approveRoute('route-restart');
  await completeFirstLeg(f, 'route-restart', roundA);
  const roundB = await sealedRound(f);
  const p2 = (await f.proof(roundB)).proof;
  const access = await f.routeAccess(p2, { route: 'route-restart', request: 'restart-1' });
  assert.equal(access.outcome, 'admitted');
  const previousEpoch = f.epoch();

  await f.reopen();
  assert.equal(f.epoch(), previousEpoch + 1);
  const old = await f.routeStatus('route-restart');
  assert.equal(old.requests[0].status, 'decided');
  assert.equal(old.linkage.admittedRequest, 'restart-1');
  const replayEnv = f.routeAccessEnvelope(p2, { route: 'route-restart', request: 'restart-1' });
  const replay = await f.req('bench', 'routes/route-restart/access', 'POST', replayEnv);
  assert.equal(replay.repeated, true);
  assert.equal(replay.observedAt, access.observedAt);

  const nextRound = await sealedRound(f, ['south', 'east']);
  await f.proposeRoute('route-new-epoch', wide(f));
  await f.approveRoute('route-new-epoch');
  await completeFirstLeg(f, 'route-new-epoch', nextRound);
  const p3 = (await f.proof(nextRound)).proof;
  const next = await f.routeAccess(p3, { route: 'route-new-epoch', request: 'new-1' });
  assert.equal(next.outcome, 'admitted');
  assert.equal(next.epoch, f.epoch());
});

test('tampered route decision evidence prevents the authority from starting', async t => {
  const f = await fixture(t);
  const roundA = await sealedRound(f);
  await f.proposeRoute('route-tamper', wide(f));
  await f.approveRoute('route-tamper');
  await completeFirstLeg(f, 'route-tamper', roundA);
  const roundB = await sealedRound(f);
  const p2 = (await f.proof(roundB)).proof;
  await f.routeAccess(p2, { route: 'route-tamper', request: 'tamper-1' });
  await f.stop();
  const db = new DatabaseSync(f.location);
  try {
    db.prepare("UPDATE route_accesses SET response=json_set(response,'$.outcome','before_window')").run();
  } finally {
    db.close();
  }
  const args = { location: f.location, authority: f.authority, auditSecret: f.auditSecret, admin: f.admin };
  await fails(start(args), 500, 'INTEGRITY_FAILURE');
});
