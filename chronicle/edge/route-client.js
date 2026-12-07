import { authenticate, commitment, randomId, signed } from '../crypto.js';
import { hex, must, numeric, word } from '../input.js';
import { elapsed } from '../authority/intervals.js';
import { proofBody } from '../authority/proofs.js';

// Edge client for the FIRST segment workstation (the measurement bench that
// reads the baseline). It obtains a current time proof from one timing round
// and signs the route completion certificate embedding that proof together
// with a commitment to the route-specific task output. The center anchors the
// completion time to the proof interval; this client never claims the center
// receipt time.
export function routeFirst({ client, key, authority, id, clock = () => Date.now(), maxTransit = 500 }) {
  word(id, 'terminal');
  numeric(maxTransit, 'maxTransit', 5, 5000);

  async function proofFor(round, maxWidth) {
    const start = clock();
    const nonce = randomId();
    const request = signed(key, 'proof-request', {
      terminal: id, round: hex(round, 'round'), nonce,
      maxWidth: numeric(maxWidth, 'maxWidth', 10, 20000)
    });
    const reply = await client.request('/v1/terminal/proofs', 'POST', request);
    const finish = clock();
    const transit = elapsed(start, finish);
    const proof = reply.proof;
    const body = proofBody(proof);
    authenticate(authority, 'time-proof', proof);
    must(body.nonce === nonce && body.request === commitment(request) &&
      body.terminal === id && body.round === round, 403, 'PROOF_REPLY_BINDING');
    must(transit <= maxTransit && transit < body.lifetime, 410, 'PROOF_TRANSIT_TOO_LONG');
    return proof;
  }

  return {
    // Build the signed completion envelope without sending it (used by
    // orchestration tests that need to reorder network delivery).
    envelope({ route, task, taskRef, proof, nonce = randomId() }) {
      word(route, 'route');
      word(task, 'task');
      hex(taskRef, 'taskRef');
      hex(nonce, 'nonce');
      must(proof?.body && proof?.signature, 422, 'PROOF_REQUIRED');
      return signed(key, 'route-complete', { route, terminal: id, task, taskRef, nonce, proof });
    },
    async complete({ route, task, taskRef, round, maxWidth = 70, proof }) {
      word(route, 'route');
      word(task, 'task');
      hex(taskRef, 'taskRef');
      const embedded = proof ?? await proofFor(round, maxWidth);
      const envelope = this.envelope({ route, task, taskRef, proof: embedded });
      const reply = await client.request('/v1/routes/' + route + '/complete', 'POST', envelope);
      must(reply.completion?.digest === commitment(envelope) &&
        reply.completion.route === route && reply.completion.terminal === id,
        502, 'COMPLETION_REPLY_BINDING');
      return { reply, envelope, proof: embedded };
    }
  };
}
