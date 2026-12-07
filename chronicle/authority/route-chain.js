import { authenticate, canonical, commitment, signed } from '../crypto.js';
import { Fault, existing, hex, must, numeric, shape, timestamp, word } from '../input.js';
import { validateInterval } from './intervals.js';
import { log } from './audit.js';
import { endpoint } from './registry.js';
import { inspectProof, proofBody } from './proofs.js';
import { evaluateRoute } from './route-policy.js';

export function loadRoute(db, id) {
  return existing(db.one('SELECT * FROM routes WHERE id=?', word(id, 'route')), 404, 'ROUTE_UNKNOWN');
}

export function routeView(row) {
  const status = row.revoked_by ? 'revoked' : row.approved_by ? 'approved' : 'pending';
  return {
    id: row.id, status,
    firstTerminal: row.first_terminal, secondTerminal: row.second_terminal,
    firstTask: row.first_task, service: row.service,
    firstWindow: { starts: row.first_starts, ends: row.first_ends },
    secondWindow: { starts: row.second_starts, ends: row.second_ends },
    maxGapMs: row.max_gap,
    requestedBy: row.author, approvedBy: row.approved_by, revokedBy: row.revoked_by,
    createdAt: row.created
  };
}

function completionView(row) {
  return {
    route: row.route, terminal: row.terminal, task: row.task, taskRef: row.task_ref,
    nonce: row.nonce, digest: row.digest, proof: row.proof, receivedAt: row.received,
    interval: { lower: row.low, upper: row.high }, firstOutcome: row.first_outcome,
    redeemedRequest: row.redeemed_request ?? null, redeemedAt: row.redeemed_at ?? null
  };
}

function requestView(row) {
  let outcome = null;
  if (row.response) {
    try { outcome = JSON.parse(row.response).outcome ?? null; } catch { outcome = null; }
  }
  // Review-facing lifecycle: pending means the route request is not yet
  // approved/decided; decided with acknowledgedAt null means the center issued
  // the decision but the workstation has not confirmed receiving the reply.
  const delivery = row.status === 'pending'
    ? 'not_decided'
    : row.acknowledged === null ? 'awaiting_reply' : 'acknowledged';
  return {
    route: row.route, request: row.request, terminal: row.terminal, proof: row.proof,
    digest: row.digest, status: row.status, outcome, delivery, epoch: row.epoch,
    observedAt: row.observed_at,
    interval: row.interval_low === null ? null : { lower: row.interval_low, upper: row.interval_high },
    completionDigest: row.completion_digest ?? null, decidedAt: row.decided_at ?? null,
    acknowledgedAt: row.acknowledged ?? null, retries: row.retries
  };
}

export function proposeRoute(ctx, actor, input, at) {
  const { db, auditKey } = ctx;
  shape(input, ['id', 'firstTerminal', 'secondTerminal', 'firstTask', 'service',
    'firstStarts', 'firstEnds', 'secondStarts', 'secondEnds', 'maxGapMs']);
  const id = word(input.id, 'route');
  const first = endpoint(db, input.firstTerminal, 'terminal');
  const second = endpoint(db, input.secondTerminal, 'terminal');
  must(first.disabled === null && second.disabled === null, 409, 'TERMINAL_DISABLED');
  must(first.id !== second.id, 422, 'ROUTE_SEGMENTS_SAME_TERMINAL');
  const firstTask = word(input.firstTask, 'firstTask');
  const service = word(input.service, 'service');
  const firstStarts = timestamp(input.firstStarts, 'firstStarts');
  const firstEnds = timestamp(input.firstEnds, 'firstEnds');
  const secondStarts = timestamp(input.secondStarts, 'secondStarts');
  const secondEnds = timestamp(input.secondEnds, 'secondEnds');
  must(firstEnds > firstStarts && firstEnds - firstStarts <= 3600000, 422, 'INVALID_FIRST_WINDOW');
  must(secondEnds > secondStarts && secondEnds - secondStarts <= 3600000, 422, 'INVALID_SECOND_WINDOW');
  const maxGap = numeric(input.maxGapMs, 'maxGapMs', 1, 3600000);
  must(!db.one('SELECT 1 FROM routes WHERE id=?', id), 409, 'ROUTE_EXISTS');
  db.write(`INSERT INTO routes(id,first_terminal,second_terminal,first_task,service,
      first_starts,first_ends,second_starts,second_ends,max_gap,author,created)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
    id, first.id, second.id, firstTask, service,
    firstStarts, firstEnds, secondStarts, secondEnds, maxGap, actor.id, at);
  log(db, auditKey, at, actor.id, 'route.proposed', id, {
    firstTerminal: first.id, secondTerminal: second.id, firstTask, service,
    firstWindow: { starts: firstStarts, ends: firstEnds },
    secondWindow: { starts: secondStarts, ends: secondEnds }, maxGapMs: maxGap
  });
  return routeView(loadRoute(db, id));
}

export function approveRoute(ctx, actor, id, at) {
  const { db, auditKey } = ctx;
  const row = loadRoute(db, id);
  must(row.revoked_by === null, 409, 'ROUTE_REVOKED');
  if (row.approved_by) {
    must(row.approved_by === actor.id, 409, 'ROUTE_ALREADY_APPROVED');
    return { ...routeView(row), repeated: true };
  }
  endpoint(db, row.first_terminal, 'terminal');
  endpoint(db, row.second_terminal, 'terminal');
  db.write('UPDATE routes SET approved_by=? WHERE id=?', actor.id, id);
  log(db, auditKey, at, actor.id, 'route.approved', id);
  return { ...routeView(loadRoute(db, id)), repeated: false };
}

export function revokeRoute(ctx, actor, id, at) {
  const { db, auditKey } = ctx;
  const row = loadRoute(db, id);
  if (row.revoked_by) return { ...routeView(row), repeated: true };
  db.write('UPDATE routes SET revoked_by=? WHERE id=?', actor.id, id);
  log(db, auditKey, at, actor.id, 'route.revoked', id);
  return { ...routeView(loadRoute(db, id)), repeated: false };
}

export function listRoutes(ctx, limit = 100) {
  numeric(limit, 'limit', 1, 100);
  const rows = ctx.db.rows('SELECT * FROM routes ORDER BY created DESC,id DESC LIMIT ?', limit);
  return { routes: rows.map(routeView) };
}

export function routeDetail(ctx, id) {
  const { db } = ctx;
  const route = routeView(loadRoute(db, id));
  const completionRow = db.one('SELECT * FROM route_completions WHERE route=?', id);
  const requests = db.rows('SELECT * FROM route_accesses WHERE route=? ORDER BY created,rowid', id).map(requestView);
  const admitted = requests.find(item => item.status === 'decided' && item.outcome === 'admitted') ?? null;
  return {
    ...route,
    completion: completionRow ? completionView(completionRow) : null,
    requests,
    linkage: completionRow ? {
      completionDigest: completionRow.digest,
      supportedRequest: completionRow.redeemed_request,
      admittedRequest: admitted?.request ?? null,
      admitted: admitted !== null
    } : null
  };
}

export function routeRequests(ctx, id, limit = 100) {
  loadRoute(ctx.db, id);
  numeric(limit, 'limit', 1, 100);
  const rows = ctx.db.rows('SELECT * FROM route_accesses WHERE route=? ORDER BY created,rowid LIMIT ?', id, limit);
  return { route: id, requests: rows.map(requestView) };
}

function parseCompletion(input) {
  shape(input, ['body', 'signature']);
  const body = shape(input.body, ['route', 'terminal', 'task', 'taskRef', 'nonce', 'proof']);
  word(body.route, 'route');
  word(body.terminal, 'terminal');
  word(body.task, 'task');
  hex(body.taskRef, 'taskRef');
  hex(body.nonce, 'nonce');
  shape(body.proof, ['body', 'signature']);
  return body;
}

// Verify the embedded timing proof as the signed chain it is. The completion
// interval C is the proof's own conservative UTC interval at issuance; the
// completion receipt clock (`received`) is stored for audit only and never
// participates in the route gap decision.
export function submitCompletion(ctx, actor, input, at) {
  const { db, auditKey, authorityPublic } = ctx;
  const body = parseCompletion(input);
  const route = loadRoute(db, body.route);
  must(route.revoked_by === null && route.approved_by !== null, 409, 'ROUTE_INACTIVE');
  must(body.terminal === actor.id && route.first_terminal === actor.id, 403, 'ROUTE_FIRST_TERMINAL_BINDING');
  must(body.task === route.first_task, 422, 'ROUTE_TASK_MISMATCH');
  authenticate(actor.public_key, 'route-complete', input);
  const digest = commitment(input);
  const prior = db.one('SELECT * FROM route_completions WHERE route=?', route.id);
  if (prior) {
    must(prior.digest === digest, 409, 'COMPLETION_CONFLICT');
    const settled = settleOldestPending(ctx, route, prior, at);
    return { completion: completionView(prior), repeated: true, settlement: settled ? publicDecision(settled) : null };
  }
  const show = proofBody(body.proof);
  authenticate(authorityPublic, 'time-proof', body.proof);
  must(show.terminal === actor.id, 403, 'COMPLETION_PROOF_TERMINAL_BINDING');
  must(show.epoch === db.epoch, 403, 'EPOCH_BINDING');
  const proofRow = existing(db.one('SELECT * FROM time_proofs WHERE id=?', show.id), 404, 'PROOF_UNKNOWN');
  must(proofRow.envelope === canonical(body.proof), 409, 'PROOF_ARCHIVE_MISMATCH');
  const ancestor = db.one(`SELECT e.digest,r.epoch FROM estimates e JOIN rounds r ON r.id=e.round
    WHERE e.round=?`, show.round);
  must(ancestor && show.estimate === ancestor.digest && show.epoch === ancestor.epoch,
    409, 'COMPLETION_PROOF_ANCESTOR_MISMATCH');
  must(!db.one('SELECT 1 FROM route_completions WHERE proof=?', show.id), 409, 'COMPLETION_PROOF_REUSED');
  must(!db.one('SELECT 1 FROM route_accesses WHERE proof=?', show.id), 409, 'PROOF_ALREADY_USED');
  must(!db.one('SELECT 1 FROM accesses WHERE proof=?', show.id), 409, 'PROOF_ALREADY_USED');
  const completionInterval = { lower: show.lower, upper: show.upper };
  validateInterval(completionInterval);
  const policy = evaluateRoute(route, completionInterval, completionInterval);
  // The first leg is adjudicated against its own approved window now; the
  // cross-leg gap is evaluated once a second request interval exists.
  const firstOutcome = policy.stage === 'first-window' ? policy.outcome : 'admitted';
  db.write(`INSERT INTO route_completions(route,terminal,task,task_ref,nonce,envelope,proof,digest,
      received,low,high,first_outcome,epoch)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
    route.id, actor.id, body.task, body.taskRef, body.nonce, canonical(input), show.id, digest,
    at, completionInterval.lower, completionInterval.upper, firstOutcome, db.epoch);
  log(db, auditKey, at, actor.id, 'route.completed', route.id, {
    digest, proof: show.id, round: show.round, task: body.task, taskRef: body.taskRef,
    firstOutcome, interval: completionInterval
  });
  const row = db.one('SELECT * FROM route_completions WHERE route=?', route.id);
  const settled = settleOldestPending(ctx, route, row, at);
  return { completion: completionView(row), repeated: false, settlement: settled ? publicDecision(settled) : null };
}

function pendingResult(route, row) {
  return {
    route: route.id, request: row.request, terminal: route.second_terminal, service: route.service,
    digest: row.digest, proof: row.proof, status: 'pending', outcome: 'awaiting_completion',
    epoch: row.epoch, observedAt: row.observed_at,
    interval: row.interval_low === null ? null : { lower: row.interval_low, upper: row.interval_high }
  };
}

function publicDecision(row) {
  return JSON.parse(row.response);
}

// Evaluate one stored second-segment request against the completion and sign
// the route decision. The request interval N was captured when the original
// request arrived; later confirmation receipt times never move it.
function settleRow(ctx, route, row, completion, at) {
  const { db, auditKey, authority } = ctx;
  if (completion.redeemed_request !== null && completion.redeemed_request !== row.request) {
    throw new Fault(409, 'COMPLETION_ALREADY_REDEEMED');
  }
  const C = { lower: completion.low, upper: completion.high };
  const N = { lower: row.interval_low, upper: row.interval_high };
  validateInterval(C);
  validateInterval(N);
  const policy = evaluateRoute(route, C, N);
  const decision = {
    route: route.id, request: row.request, terminal: route.second_terminal, service: route.service,
    digest: row.digest, proof: row.proof, completion: completion.digest,
    completionInterval: C, interval: N,
    gap: policy.gap, maxGapMs: policy.maxGapMs, stage: policy.stage,
    outcome: policy.outcome, epoch: row.epoch, observedAt: row.observed_at, decidedAt: at
  };
  const certificate = signed(authority, 'route-decision', decision);
  db.write(`UPDATE route_accesses SET status='decided',completion_digest=?,decided_at=?,
      response=?,certificate=? WHERE route=? AND request=?`,
    completion.digest, at, canonical(decision), canonical(certificate), route.id, row.request);
  db.write('UPDATE route_completions SET redeemed_request=?,redeemed_at=? WHERE route=?',
    row.request, at, route.id);
  log(db, auditKey, at, row.terminal, 'route.decided', route.id, {
    request: row.request, outcome: policy.outcome, stage: policy.stage,
    completion: completion.digest, proof: row.proof, gapMax: policy.gap.max
  });
  return db.one('SELECT * FROM route_accesses WHERE route=? AND request=?', route.id, row.request);
}

function settleOldestPending(ctx, route, completion, at) {
  const row = ctx.db.one(`SELECT * FROM route_accesses WHERE route=? AND status='pending'
    ORDER BY created,rowid LIMIT 1`, route.id);
  if (!row) return null;
  return settleRow(ctx, route, row, completion, at);
}

function parseAccess(input) {
  shape(input, ['body', 'signature']);
  const body = shape(input.body, ['route', 'service', 'request', 'proof']);
  word(body.route, 'route');
  word(body.service, 'service');
  word(body.request, 'request');
  shape(body.proof, ['body', 'signature']);
  return body;
}

export function requestRouteAccess(ctx, actor, input, at) {
  const { db, auditKey, authorityPublic } = ctx;
  const body = parseAccess(input);
  const route = loadRoute(db, body.route);
  // Bind to the route's second workstation and service without revealing
  // route existence to other credentials.
  must(route.second_terminal === actor.id && route.service === body.service, 404, 'ROUTE_UNKNOWN');
  authenticate(actor.public_key, 'route-access', input);
  const digest = commitment(input);
  const existing = db.one('SELECT * FROM route_accesses WHERE route=? AND request=?', route.id, body.request);
  if (existing) {
    must(existing.digest === digest, 409, 'REQUEST_CONFLICT');
    if (existing.status === 'decided') {
      db.write('UPDATE route_accesses SET retries=retries+1 WHERE route=? AND request=?', route.id, body.request);
      return { ...publicDecision(existing), repeated: true };
    }
    const completion = db.one('SELECT * FROM route_completions WHERE route=?', route.id);
    if (!completion) return { ...pendingResult(route, existing), repeated: false };
    const settled = settleRow(ctx, route, existing, completion, at);
    return { ...publicDecision(settled), repeated: false };
  }
  must(route.revoked_by === null && route.approved_by !== null, 409, 'ROUTE_INACTIVE');
  const show = proofBody(body.proof);
  const bound = inspectProof(ctx, actor, body.proof, at);
  must(!db.one('SELECT 1 FROM route_accesses WHERE proof=?', show.id), 409, 'PROOF_ALREADY_USED');
  must(!db.one('SELECT 1 FROM accesses WHERE proof=?', show.id), 409, 'PROOF_ALREADY_USED');
  must(!db.one('SELECT 1 FROM route_completions WHERE proof=?', show.id), 409, 'PROOF_ALREADY_USED');
  const completion = db.one('SELECT * FROM route_completions WHERE route=?', route.id);
  if (completion && completion.redeemed_request !== null) {
    throw new Fault(409, 'COMPLETION_ALREADY_REDEEMED');
  }
  db.write(`INSERT INTO route_accesses(route,request,terminal,proof,digest,envelope,status,epoch,
      created,observed_at,interval_low,interval_high)
    VALUES (?,?,?,?,?,?, 'pending',?,?,?,?,?)`,
    route.id, body.request, actor.id, show.id, digest, canonical(input), db.epoch,
    at, at, bound.lower, bound.upper);
  log(db, auditKey, at, actor.id, 'route.requested', route.id, {
    request: body.request, digest, proof: show.id, interval: bound
  });
  const row = db.one('SELECT * FROM route_accesses WHERE route=? AND request=?', route.id, body.request);
  if (!completion) return { ...pendingResult(route, row), repeated: false };
  const settled = settleRow(ctx, route, row, completion, at);
  return { ...publicDecision(settled), repeated: false };
}

export function ackRoute(ctx, actor, id, input, at) {
  const { db, auditKey } = ctx;
  shape(input, ['body', 'signature']);
  const body = shape(input.body, ['route', 'request', 'digest']);
  word(body.route, 'route');
  word(body.request, 'request');
  hex(body.digest, 'digest');
  const route = loadRoute(db, body.route);
  must(route.id === id && route.second_terminal === actor.id, 404, 'ROUTE_UNKNOWN');
  authenticate(actor.public_key, 'route-ack', input);
  const row = existing(db.one('SELECT * FROM route_accesses WHERE route=? AND request=?', body.route, body.request),
    404, 'ROUTE_REQUEST_UNKNOWN');
  must(row.digest === body.digest, 409, 'ACK_CONFLICT');
  if (row.acknowledged !== null) {
    return { route: route.id, request: row.request, acknowledgedAt: row.acknowledged, repeated: true };
  }
  db.write('UPDATE route_accesses SET acknowledged=? WHERE route=? AND request=?', at, route.id, row.request);
  log(db, auditKey, at, actor.id, 'route.acknowledged', route.id, { request: row.request });
  return { route: route.id, request: row.request, acknowledgedAt: at, repeated: false };
}
