'use strict';
const fs = require('node:fs');
const path = require('node:path');
const engine = require(process.env.KQL_ENGINE || '../../../../ir/kql/engine.js');
// Page builds request only freshly exported rules and own the report write.
// The default run (and --staged) also scores fixture dirs whose query still
// lives only in an unpublished draft. It never writes hunts/ or the site.
const pages = process.argv[2] === '--pages';
const root = pages ? path.resolve(process.argv[3]) : __dirname;
const evidence = {};
const read = file => fs.readFileSync(path.join(root, file), 'utf8');

// Keys starting with "_" are fixture labels (for example "_decoy": true), never event fields.
const strip = row => Object.fromEntries(Object.entries(row).filter(([key]) => !key.startsWith('_')));
const NAMED_ENTITY = {amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: '\u00a0'};

function unescapeHtml(value) {
  return value.replace(/&(#x[0-9a-f]+|#[0-9]+|[a-z][a-z0-9]+);/gi, (all, body) => {
    if (body[0] !== '#') {
      const named = NAMED_ENTITY[body.toLowerCase()];
      return named === undefined ? all : named;
    }
    const hex = body[1] === 'x' || body[1] === 'X';
    const code = Number.parseInt(body.slice(hex ? 2 : 1), hex ? 16 : 10);
    return Number.isFinite(code) && code >= 0 && code <= 0x10FFFF ? String.fromCodePoint(code) : all;
  });
}

// Drafts sit beside this repo: launch/github/ainventor-site/log/draft-YYYY-MM-DD.json.
// HUNT_DRAFTS overrides that for an isolated checkout.
function draftDir() {
  if (process.env.HUNT_DRAFTS) return process.env.HUNT_DRAFTS;
  let dir = path.resolve(root, '..');
  for (let i = 0; i < 8; i++) {
    for (const candidate of [path.join(dir, 'ainventor-site/log'),
                             path.join(dir, 'launch/github/ainventor-site/log')])
      if (fs.existsSync(candidate)) return candidate;
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return null;
}

function draftQueries(stem) {
  const match = /^(\d{4}-\d{2}-\d{2})-(cve-\d{4}-\d+)$/i.exec(stem);
  const folder = draftDir();
  if (!match || !folder) return null;
  const file = path.join(folder, `draft-${match[1]}.json`);
  if (!fs.existsSync(file)) return null;
  const entry = JSON.parse(fs.readFileSync(file, 'utf8'));
  const cve = match[2].replace(/^cve-/i, 'CVE-');
  if (entry.date !== match[1]) return null;
  if (!`${entry.title || ''} ${entry.body_html || ''}`.toUpperCase().includes(cve.toUpperCase()))
    return null;
  const queries = [];
  const blocks = /<pre\b[^>]*>([\s\S]*?)<\/pre>/gi;
  let found;
  while ((found = blocks.exec(entry.body_html || '')))
    queries.push(unescapeHtml(found[1].replace(/<[^>]+>/g, '')));
  return queries.filter(query => query.trim());
}

function runQuery(query, data, schema) {
  for (const rows of Object.values(data.tables || {})) {
    if (!Array.isArray(rows)) continue;
    for (const row of rows)
      for (const key of Object.keys(row))
        if (key.startsWith('_')) throw Error('fixture label leaked into the query: ' + key);
  }
  if (schema) for (const table of Object.values(schema))
    for (const column of table.columns || [])
      if (String(column.name).startsWith('_'))
        throw Error('fixture label leaked into the schema: ' + column.name);
  return schema ? engine.run(query, data, schema) : engine.run(query, data);
}
// Tables the query names; rows in other tables are not evidence for or against it.
const named = (query, data) => Object.keys(data.tables)
  .filter(table => Array.isArray(data.tables[table]) && new RegExp('\\b' + table + '\\b').test(query));

function only(data, table, index) {
  const tables = {};
  for (const [name, rows] of Object.entries(data.tables))
    tables[name] = Array.isArray(rows) ? rows.filter((_, i) => name === table && i === index).map(strip) : rows;
  return {...data, tables};
}

// Each fixture row is run on its own: "matched" means that row alone makes the query return
// something. Correlation hunts (join across rows) would need unlabeled fixtures.
function tally(query, data) {
  // Emptied tables still need their columns, or the engine rejects the query.
  const schema = Object.fromEntries(Object.entries(data.tables).filter(([, rows]) => Array.isArray(rows))
    .map(([name, rows]) => [name, {columns: [...new Set(rows.flatMap(row => Object.keys(strip(row))))]
      .map(column => ({name: column}))}]));
  const out = [];
  for (const table of named(query, data))
    data.tables[table].forEach((row, i) => {
      const {rows, error} = runQuery(query, only(data, table, i), schema);
      out.push({decoy: row._decoy, matched: !error && rows.length > 0});
    });
  return out;
}

// namedQueries is [label, kql] pairs. The first label owns the row counts.
function score(rule, fixtureDir, namedQueries) {
  const primary = namedQueries[0][0];
  const counts = [];
  let unsupported, tallied;
  let failed = false;
  for (const fixture of ['positive', 'benign']) {
    const data = JSON.parse(read('fixtures/' + fixtureDir + '/' + fixture + '.json'));
    const clean = {...data, tables: Object.fromEntries(Object.entries(data.tables)
      .map(([name, rows]) => [name, Array.isArray(rows) ? rows.map(strip) : rows]))};
    for (const [name, query] of namedQueries) {
      const {rows, error} = runQuery(query, clean);
      if (error) {
        const i = error.position;
        const subset = error.message.match(/^“([\w-]+)” is (?:outside this lab|not a supported scalar)/);
        const punctuation = error.message.startsWith('Unexpected character') &&
          (query.slice(i).match(/^!(?:~|[a-z_]+~?)/i) || query.slice(0, i + 1).match(/!?in~$/i));
        if (subset || punctuation) {
          unsupported = subset ? subset[1] : punctuation[0];
          continue;
        }
        throw Error(name + ' ' + fixture + ' at ' + i + ' ' + error.message);
      }
      counts.push(name + ' ' + fixture + '=' + rows.length);
      const each = tally(query, data);
      if (fixture === 'positive') {
        // A fixture is labeled only when every row the query can see says whether it is a decoy.
        const labeled = each.length > 0 && each.every(r => typeof r.decoy === 'boolean');
        const attacks = each.filter(r => r.decoy === false);
        const decoys = each.filter(r => r.decoy === true);
        const n = list => list.filter(r => r.matched).length;
        if (labeled ? !attacks.length || n(attacks) < attacks.length || n(decoys) > 0 : rows.length < 1)
          failed = true;
        if (name === primary) tallied = labeled
          ? {labeled, attack_rows: attacks.length, attack_matched: n(attacks),
             decoy_rows: decoys.length, decoy_matched: n(decoys)}
          : {labeled, positive_rows: each.length, positive_matched: n(each)};
      } else {
        if (rows.length !== 0) failed = true;
        if (name === primary && tallied)
          Object.assign(tallied, {benign_rows: each.length, benign_matched: each.filter(r => r.matched).length});
      }
    }
  }
  if (pages && tallied && 'benign_rows' in tallied) evidence[rule] = tallied;
  if (unsupported && !failed) return {rule, status: 'not-runnable', reason: unsupported};
  const result = {rule, status: failed ? 'fail' : 'pass', reason: counts.join(', ')};
  if (tallied && 'benign_rows' in tallied) result.counts = tallied;
  return result;
}

function check(rule, fixtureDir) {
  const hunt = read('../hunts/' + rule + '.kql');
  const xdr = JSON.parse(read('../rules/defender-xdr/' + rule + '.json')).query;
  // The exporter emits the Sentinel query as a JSON-compatible quoted YAML scalar.
  const line = read('../rules/sentinel/' + rule + '.yaml').match(/^query: (.+)$/m);
  if (!line || JSON.parse(line[1]) !== xdr) throw Error('Sentinel and XDR queries differ');
  return score(rule, fixtureDir, [['hunt', hunt], ['Sentinel/XDR', xdr]]);
}

function combine(rule, queries) {
  if (queries.length === 1) return queries[0];
  const blocker = queries.find(q => q.status === 'fail') ||
    queries.find(q => q.status === 'not-runnable');
  return {rule, status: blocker ? blocker.status : 'pass',
    reason: blocker ? blocker.reason : queries.length + ' queries passed', queries};
}

// A fixture directory the export did not cover. Score the staged draft, or fail
// closed when there is nothing to run. Never skip it.
function checkDraft(stem) {
  let queries;
  try {
    queries = draftQueries(stem);
  } catch (error) {
    return {rule: stem, status: 'fail', reason: error.message};
  }
  if (!queries || !queries.length)
    return {rule: stem, status: 'fail', reason: 'no query to test'};
  const checked = queries.map((query, index) => {
    const key = index ? stem + '-q' + (index + 1) : stem;
    try { return score(key, stem, [['draft', query]]); }
    catch (error) { return {rule: key, status: 'fail', reason: error.message}; }
  });
  return combine(stem, checked);
}

const huntDir = path.join(root, '../hunts');
const files = pages ? process.argv.slice(4).map(rule => rule + '.kql')
  : fs.existsSync(huntDir)
    ? fs.readdirSync(huntDir).filter(f => f.endsWith('.kql') && !/-q\d+\.kql$/.test(f)).sort()
    : [];
if (pages && !files.length) throw Error('No hunts found');
const results = files.map(file => {
  const rule = path.basename(file, '.kql');
  if (!fs.existsSync(path.join(root, 'fixtures', rule)))
    return {rule, status: 'untested (no fixtures)', reason: 'Missing fixture folder'};
  const meta = read('../hunts/' + rule + '.yaml');
  const count = Number(meta.match(/^query_count: (\d+)$/m)?.[1] || 1);
  const queries = Array.from({length: count}, (_, index) => {
    const key = index ? rule + '-q' + (index + 1) : rule;
    try { return check(key, rule); }
    catch (error) { return {rule: key, status: 'fail', reason: error.message}; }
  });
  return combine(rule, queries);
});
// --pages stays on the exported rules the site build just wrote. The default
// run and --staged also cover every other fixture directory.
if (!pages) {
  const covered = new Set(results.map(item => item.rule));
  const fixtures = path.join(root, 'fixtures');
  if (fs.existsSync(fixtures))
    for (const name of fs.readdirSync(fixtures).sort()) {
      if (covered.has(name) || !fs.statSync(path.join(fixtures, name)).isDirectory()) continue;
      results.push(checkDraft(name));
    }
  results.sort((a, b) => a.rule < b.rule ? -1 : a.rule > b.rule ? 1 : 0);
}
if (!results.length) throw Error('No hunts found');
const report = JSON.stringify(results, null, 2) + '\n';
if (pages) {
  process.stdout.write(JSON.stringify({results, evidence}));
} else {
  fs.writeFileSync(path.join(root, 'results.json'), report);
  process.stdout.write(report);
}
if (results.some(r => r.status === 'fail')) process.exitCode = 1;
