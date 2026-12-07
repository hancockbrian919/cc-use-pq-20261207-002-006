export const schema = `
CREATE TABLE meta(name TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
CREATE TABLE staff(
  id TEXT PRIMARY KEY,
  role TEXT NOT NULL CHECK(role IN ('admin','operator','reviewer','auditor')),
  token TEXT UNIQUE NOT NULL,
  revoked INTEGER
) STRICT;
CREATE TABLE endpoints(
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK(kind IN ('station','terminal')),
  domain TEXT,
  public_key TEXT UNIQUE NOT NULL,
  token TEXT UNIQUE NOT NULL,
  enrolled INTEGER NOT NULL,
  disabled INTEGER,
  max_error INTEGER
) STRICT;
CREATE TABLE epochs(
  id INTEGER PRIMARY KEY,
  started_at INTEGER NOT NULL
) STRICT;
CREATE TABLE rounds(
  id TEXT PRIMARY KEY,
  epoch INTEGER NOT NULL REFERENCES epochs(id),
  created INTEGER NOT NULL,
  expires INTEGER NOT NULL,
  quorum INTEGER NOT NULL,
  max_rtt INTEGER NOT NULL,
  max_width INTEGER NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('collecting','sealed','rejected'))
) STRICT;
CREATE TABLE challenges(
  round TEXT NOT NULL REFERENCES rounds(id),
  station TEXT NOT NULL REFERENCES endpoints(id),
  domain TEXT NOT NULL,
  challenge TEXT NOT NULL UNIQUE,
  sent INTEGER NOT NULL,
  PRIMARY KEY(round, station),
  UNIQUE(round,domain)
) STRICT;
CREATE TABLE readings(
  challenge TEXT PRIMARY KEY REFERENCES challenges(challenge),
  signed_body TEXT NOT NULL,
  signature TEXT NOT NULL,
  digest TEXT UNIQUE NOT NULL,
  received INTEGER NOT NULL,
  low INTEGER NOT NULL,
  high INTEGER NOT NULL
) STRICT;
CREATE TABLE estimates(
  round TEXT PRIMARY KEY REFERENCES rounds(id),
  envelope TEXT NOT NULL,
  digest TEXT UNIQUE NOT NULL,
  low INTEGER NOT NULL,
  high INTEGER NOT NULL,
  sealed INTEGER NOT NULL,
  expires INTEGER NOT NULL
) STRICT;
CREATE TABLE time_proofs(
  id TEXT PRIMARY KEY,
  round TEXT NOT NULL REFERENCES estimates(round),
  terminal TEXT NOT NULL REFERENCES endpoints(id),
  nonce TEXT UNIQUE NOT NULL,
  envelope TEXT NOT NULL,
  issued INTEGER NOT NULL,
  expires INTEGER NOT NULL
) STRICT;
CREATE TABLE exercises(
  id TEXT PRIMARY KEY,
  terminal TEXT NOT NULL REFERENCES endpoints(id),
  service TEXT NOT NULL,
  starts INTEGER NOT NULL,
  ends INTEGER NOT NULL,
  author TEXT NOT NULL REFERENCES staff(id),
  approved_by TEXT REFERENCES staff(id),
  revoked_by TEXT REFERENCES staff(id),
  created INTEGER NOT NULL,
  CHECK(ends>starts)
) STRICT;
CREATE TABLE accesses(
  exercise TEXT NOT NULL REFERENCES exercises(id),
  request TEXT NOT NULL,
  proof TEXT NOT NULL UNIQUE REFERENCES time_proofs(id),
  response TEXT NOT NULL,
  certificate TEXT NOT NULL,
  PRIMARY KEY(exercise,request)
) STRICT;
CREATE TABLE routes(
  id TEXT PRIMARY KEY,
  first_terminal TEXT NOT NULL REFERENCES endpoints(id),
  second_terminal TEXT NOT NULL REFERENCES endpoints(id),
  first_task TEXT NOT NULL,
  service TEXT NOT NULL,
  first_starts INTEGER NOT NULL,
  first_ends INTEGER NOT NULL,
  second_starts INTEGER NOT NULL,
  second_ends INTEGER NOT NULL,
  max_gap INTEGER NOT NULL,
  author TEXT NOT NULL REFERENCES staff(id),
  approved_by TEXT REFERENCES staff(id),
  revoked_by TEXT REFERENCES staff(id),
  created INTEGER NOT NULL,
  CHECK(first_ends>first_starts),
  CHECK(second_ends>second_starts),
  CHECK(max_gap>0)
) STRICT;
CREATE TABLE route_completions(
  route TEXT PRIMARY KEY REFERENCES routes(id),
  terminal TEXT NOT NULL REFERENCES endpoints(id),
  task TEXT NOT NULL,
  task_ref TEXT NOT NULL,
  nonce TEXT UNIQUE NOT NULL,
  envelope TEXT NOT NULL,
  proof TEXT NOT NULL UNIQUE REFERENCES time_proofs(id),
  digest TEXT UNIQUE NOT NULL,
  received INTEGER NOT NULL,
  low INTEGER NOT NULL,
  high INTEGER NOT NULL,
  first_outcome TEXT NOT NULL,
  epoch INTEGER NOT NULL REFERENCES epochs(id),
  redeemed_request TEXT,
  redeemed_at INTEGER
) STRICT;
CREATE TABLE route_accesses(
  route TEXT NOT NULL REFERENCES routes(id),
  request TEXT NOT NULL,
  terminal TEXT NOT NULL REFERENCES endpoints(id),
  proof TEXT NOT NULL UNIQUE REFERENCES time_proofs(id),
  digest TEXT NOT NULL,
  envelope TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('pending','decided')),
  epoch INTEGER NOT NULL REFERENCES epochs(id),
  created INTEGER NOT NULL,
  observed_at INTEGER NOT NULL,
  interval_low INTEGER,
  interval_high INTEGER,
  completion_digest TEXT,
  decided_at INTEGER,
  response TEXT,
  certificate TEXT,
  acknowledged INTEGER,
  retries INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(route,request),
  UNIQUE(route,digest)
) STRICT;
CREATE UNIQUE INDEX route_access_completion_once
  ON route_accesses(completion_digest) WHERE completion_digest IS NOT NULL;
CREATE TABLE ledger(
  seq INTEGER PRIMARY KEY,
  epoch INTEGER NOT NULL REFERENCES epochs(id),
  at INTEGER NOT NULL,
  actor TEXT NOT NULL,
  kind TEXT NOT NULL,
  target TEXT NOT NULL,
  data TEXT NOT NULL,
  previous TEXT NOT NULL,
  mac TEXT NOT NULL UNIQUE
) STRICT;
PRAGMA user_version=2;
`;

export const migrationV2 = `
CREATE TABLE IF NOT EXISTS routes(
  id TEXT PRIMARY KEY,
  first_terminal TEXT NOT NULL REFERENCES endpoints(id),
  second_terminal TEXT NOT NULL REFERENCES endpoints(id),
  first_task TEXT NOT NULL,
  service TEXT NOT NULL,
  first_starts INTEGER NOT NULL,
  first_ends INTEGER NOT NULL,
  second_starts INTEGER NOT NULL,
  second_ends INTEGER NOT NULL,
  max_gap INTEGER NOT NULL,
  author TEXT NOT NULL REFERENCES staff(id),
  approved_by TEXT REFERENCES staff(id),
  revoked_by TEXT REFERENCES staff(id),
  created INTEGER NOT NULL,
  CHECK(first_ends>first_starts),
  CHECK(second_ends>second_starts),
  CHECK(max_gap>0)
) STRICT;
CREATE TABLE IF NOT EXISTS route_completions(
  route TEXT PRIMARY KEY REFERENCES routes(id),
  terminal TEXT NOT NULL REFERENCES endpoints(id),
  task TEXT NOT NULL,
  task_ref TEXT NOT NULL,
  nonce TEXT UNIQUE NOT NULL,
  envelope TEXT NOT NULL,
  proof TEXT NOT NULL UNIQUE REFERENCES time_proofs(id),
  digest TEXT UNIQUE NOT NULL,
  received INTEGER NOT NULL,
  low INTEGER NOT NULL,
  high INTEGER NOT NULL,
  first_outcome TEXT NOT NULL,
  epoch INTEGER NOT NULL REFERENCES epochs(id),
  redeemed_request TEXT,
  redeemed_at INTEGER
) STRICT;
CREATE TABLE IF NOT EXISTS route_accesses(
  route TEXT NOT NULL REFERENCES routes(id),
  request TEXT NOT NULL,
  terminal TEXT NOT NULL REFERENCES endpoints(id),
  proof TEXT NOT NULL UNIQUE REFERENCES time_proofs(id),
  digest TEXT NOT NULL,
  envelope TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('pending','decided')),
  epoch INTEGER NOT NULL REFERENCES epochs(id),
  created INTEGER NOT NULL,
  observed_at INTEGER NOT NULL,
  interval_low INTEGER,
  interval_high INTEGER,
  completion_digest TEXT,
  decided_at INTEGER,
  response TEXT,
  certificate TEXT,
  acknowledged INTEGER,
  retries INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(route,request),
  UNIQUE(route,digest)
) STRICT;
CREATE UNIQUE INDEX IF NOT EXISTS route_access_completion_once
  ON route_accesses(completion_digest) WHERE completion_digest IS NOT NULL;
PRAGMA user_version=2;
`;
