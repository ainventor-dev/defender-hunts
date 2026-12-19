'use strict';
const fs = require('node:fs');
const path = require('node:path');
const engine = require(process.env.KQL_ENGINE || '../../../../ir/kql/engine.js');
// Page builds request only freshly exported rules and own the report write.
const pages = process.argv[2] === '--pages';
const root = pages ? path.resolve(process.argv[3]) : __dirname;
const evidence = {};
const read = file => fs.readFileSync(path.join(root, file), 'utf8');

function check(rule, fixtureDir) {
  const hunt = read('../hunts/' + rule + '.kql');
  const xdr = JSON.parse(read('../rules/defender-xdr/' + rule + '.json')).query;
  // The exporter emits the Sentinel query as a JSON-compatible quoted YAML scalar.
  const line = read('../rules/sentinel/' + rule + '.yaml').match(/^query: (.+)$/m);
  if (!line || JSON.parse(line[1]) !== xdr) throw Error('Sentinel and XDR queries differ');
  const counts = [];
  let unsupported;
  let failed = false;
  for (const fixture of ['positive', 'benign']) {
    const data = JSON.parse(read('fixtures/' + fixtureDir + '/' + fixture + '.json'));
    for (const [name, query] of [['hunt', hunt], ['Sentinel/XDR', xdr]]) {
      const {rows, error} = engine.run(query, data);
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
      if (pages && name === 'hunt') {
        const table = hunt.trim().split(/\s/)[0];
        const events = data.tables[table];
        if (Array.isArray(events)) {
          evidence[rule] ??= {};
          evidence[rule][fixture] = {matches: rows.length, total: events.length};
        }
      }
      counts.push(name + ' ' + fixture + '=' + rows.length);
      if (fixture === 'positive' ? rows.length < 1 : rows.length !== 0) failed = true;
    }
  }
  if (unsupported && !failed) return {rule, status: 'not-runnable', reason: unsupported};
  return {rule, status: failed ? 'fail' : 'pass', reason: counts.join(', ')};
}

const files = pages ? process.argv.slice(4).map(rule => rule + '.kql') : fs.readdirSync(path.join(root, '../hunts')).filter(f => f.endsWith('.kql') && !/-q\d+\.kql$/.test(f)).sort();
if (!files.length) throw Error('No hunts found');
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
  if (count === 1) return queries[0];
  const blocker = queries.find(q => q.status === 'fail') ||
    queries.find(q => q.status === 'not-runnable');
  return {rule, status: blocker ? blocker.status : 'pass',
    reason: blocker ? blocker.reason : count + ' queries passed', queries};
});
const report = JSON.stringify(results, null, 2) + '\n';
if (pages) {
  process.stdout.write(JSON.stringify({results, evidence}));
} else {
  fs.writeFileSync(path.join(root, 'results.json'), report);
  process.stdout.write(report);
}
if (results.some(r => r.status === 'fail')) process.exitCode = 1;
