import { existing, word } from '../input.js';
import { exportBundle, proofArchive } from './bundle.js';

function routeRow(db, id) {
  return existing(db.one('SELECT * FROM routes WHERE id=?', word(id, 'route')), 404, 'ROUTE_UNKNOWN');
}

function routeFields(row) {
  return {
    id: row.id,
    firstTerminal: row.first_terminal,
    secondTerminal: row.second_terminal,
    firstTask: row.first_task,
    service: row.service,
    firstStarts: row.first_starts,
    firstEnds: row.first_ends,
    secondStarts: row.second_starts,
    secondEnds: row.second_ends,
    maxGapMs: row.max_gap,
    author: row.author,
    approvedBy: row.approved_by,
    revokedBy: row.revoked_by,
    created: row.created
  };
}

function requestEvidence(db, row) {
  const proof = proofArchive(db, row.proof);
  const roundEvidence = exportBundle(db, proof.proof.body.round);
  return {
    request: row.request,
    terminal: row.terminal,
    status: row.status,
    digest: row.digest,
    envelope: JSON.parse(row.envelope),
    observedAt: row.observed_at,
    interval: row.interval_low === null ? null : { lower: row.interval_low, upper: row.interval_high },
    completionDigest: row.completion_digest,
    decidedAt: row.decided_at,
    acknowledgedAt: row.acknowledged,
    response: row.response ? JSON.parse(row.response) : null,
    certificate: row.certificate ? JSON.parse(row.certificate) : null,
    proofArchive: proof,
    roundEvidence
  };
}

// Self-contained evidence for one two-segment route: the formal route record,
// the first workstation's signed completion with its timing proof and the
// full quorum round bundle behind it, and every second-segment request with
// its own proof/round chain and signed decision. Different rounds per leg are
// represented explicitly.
export function routeEvidence(db, id) {
  const route = routeRow(db, id);
  const completionRow = db.one('SELECT * FROM route_completions WHERE route=?', id);
  const completion = completionRow ? {
    digest: completionRow.digest,
    receivedAt: completionRow.received,
    interval: { lower: completionRow.low, upper: completionRow.high },
    firstOutcome: completionRow.first_outcome,
    redeemedRequest: completionRow.redeemed_request,
    envelope: JSON.parse(completionRow.envelope),
    proofArchive: proofArchive(db, completionRow.proof),
    roundEvidence: exportBundle(db, JSON.parse(completionRow.envelope).body.proof.body.round)
  } : null;
  const requests = db.rows('SELECT * FROM route_accesses WHERE route=? ORDER BY created,rowid', id)
    .map(row => requestEvidence(db, row));
  return { route: routeFields(route), completion, requests };
}
