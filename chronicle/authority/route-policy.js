import { verdict } from './exercises.js';
import { validateInterval } from './intervals.js';

// A two-leg route pairs a certified first-segment completion interval C with
// the conservative current interval N of the second-segment request. Both are
// UTC millisecond envelopes produced by the signed timing chain. The gap
// range is the set of possible completion-to-request durations; the route
// cap is an upper bound, so the worst case (earliest completion, latest
// request) must still fit. Receipt clock times never enter this arithmetic.
export function gapRange(completion, current) {
  validateInterval(completion);
  validateInterval(current);
  return { min: current.lower - completion.upper, max: current.upper - completion.lower };
}

// Returns the route decision outcome and the stage that produced it.
// Precedence: first approved window, second approved window, cross-leg gap.
export function evaluateRoute(route, completion, current) {
  const firstWindow = { starts: route.first_starts ?? route.firstStarts, ends: route.first_ends ?? route.firstEnds };
  const secondWindow = { starts: route.second_starts ?? route.secondStarts, ends: route.second_ends ?? route.secondEnds };
  const maxGap = route.max_gap ?? route.maxGapMs;
  const first = verdict(completion, firstWindow);
  if (first !== 'admitted') {
    return { outcome: first, stage: 'first-window', gap: gapRange(completion, current), maxGapMs: maxGap };
  }
  const second = verdict(current, secondWindow);
  if (second !== 'admitted') {
    return { outcome: second, stage: 'second-window', gap: gapRange(completion, current), maxGapMs: maxGap };
  }
  const gap = gapRange(completion, current);
  if (gap.max > maxGap) {
    return { outcome: 'gap_exceeded', stage: 'gap', gap, maxGapMs: maxGap };
  }
  return { outcome: 'admitted', stage: null, gap, maxGapMs: maxGap };
}
