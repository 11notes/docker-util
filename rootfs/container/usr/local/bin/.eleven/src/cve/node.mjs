import fs from 'node:fs';
import { execFileSync, spawn } from 'node:child_process';

const env = process.env;
const list = v => new Set((v || '').split(',').map(x => x.trim()).filter(Boolean));

const GRYPE_SEVERITY_WARN = (env.GRYPE_SEVERITY_WARN || 'high').toLowerCase();
const GRYPE_PASSES = Math.max(1, parseInt(env.GRYPE_PASSES || '5', 10));
const GRYPE_FULL_SCAN = env.GRYPE_FULL_SCAN === '1';
const GRYPE_ZERO_MINOR_BREAKING = env.GRYPE_ZERO_MINOR_BREAKING === '1';
const GRYPE_ALLOW_MAJOR = list(env.GRYPE_ALLOW_MAJOR);
const GRYPE_SKIP = list(env.GRYPE_SKIP);
const GRYPE_DEBUG = list(env.GRYPE_DEBUG);
const GRYPE_ARGS = (env.GRYPE_ARGS || '').split(/\s+/).filter(Boolean);
const GRYPE_VERIFY_DIRS = env.GRYPE_VERIFY_DIRS || '';
const GRYPE_MATCH_JAVASCRIPT_USING_CPES = env.GRYPE_MATCH_JAVASCRIPT_USING_CPES ?? 'true';
const GRYPE_PROGRESS_INTERVAL = Math.max(0, parseInt(env.GRYPE_PROGRESS_INTERVAL || '15', 10));
const GRYPE_VERBOSE = env.GRYPE_VERBOSE === '1';
const GRYPE_COLOR = env.GRYPE_COLOR !== '0';

const SEV = ['unknown', 'negligible', 'low', 'medium', 'high', 'critical'];
const SEV_COLOR = { critical: '1;31', high: '31', medium: '33', low: '36', negligible: '2', unknown: '2' };
const sevIdx = s => Math.max(0, SEV.indexOf(String(s || '').toLowerCase()));
const sevLabel = s => { const t = String(s || 'unknown').toLowerCase(); return t[0].toUpperCase() + t.slice(1); };
const warnIdx = GRYPE_SEVERITY_WARN === 'off' ? Infinity : SEV.indexOf(GRYPE_SEVERITY_WARN);
const WARNINGS_FILE = '/tmp/cve.warn';
const T0 = Date.now();
const listed = (set, name, version) => set.has(name) || set.has(`${name}@${version}`) || set.has(`${name}@${String(version).split('.')[0]}`);
const majorAllowed = (name, version) => GRYPE_ALLOW_MAJOR.has('*') || listed(GRYPE_ALLOW_MAJOR, name, version);

const paint = (code, s) => GRYPE_COLOR ? `\x1b[${code}m${s}\x1b[0m` : s;
const sevPaint = t => paint(SEV_COLOR[t.toLowerCase()] || '2', t);
const log = m => console.log(`[node cve fix] ${m}`);
const die = m => { console.error(`[node cve fix] ${paint('1;31', 'ERROR')} ${m}`); process.exit(1); };
const fmt = ms => { const s = Math.round(ms / 1000); return s >= 60 ? `${Math.floor(s / 60)}m${String(s % 60).padStart(2, '0')}s` : `${s}s`; };

const notices = [];
const warned = new Set();
function warning(msg) {
  notices.push(msg);
  console.error(`[node cve fix] ${paint('1;33', 'WARNING')} ${msg}`);
}
function warningOnce(msg) { if (warned.has(msg)) return; warned.add(msg); warning(msg); }

const rowOf = m => ({
  name: m.artifact.name,
  id: m.vulnerability.id,
  sev: m.vulnerability.severity,
});

function run(cmd, args, { label, capture = false, runEnv = env } = {}) {
  return new Promise((resolve, reject) => {
    const t0 = Date.now();
    log(`${label}: started`);
    const child = spawn(cmd, args, { env: runEnv, stdio: ['ignore', capture ? 'pipe' : 'inherit', 'inherit'] });
    const chunks = [];
    if (capture) child.stdout.on('data', c => chunks.push(c));
    const timer = GRYPE_PROGRESS_INTERVAL > 0
      ? setInterval(() => log(`${label}: still running, ${fmt(Date.now() - t0)} elapsed`), GRYPE_PROGRESS_INTERVAL * 1000)
      : null;
    child.on('error', e => { if (timer) clearInterval(timer); reject(e); });
    child.on('close', code => {
      if (timer) clearInterval(timer);
      if (code === 0) resolve({ out: Buffer.concat(chunks).toString('utf8'), ms: Date.now() - t0 });
      else reject(new Error(`${cmd} ${args[0] ?? ''} exited with code ${code}`));
    });
  });
}

if (warnIdx < 0) die(`GRYPE_SEVERITY_WARN must be one of: ${SEV.slice(1).join(', ')}, off`);
try { process.chdir(process.argv[2] || '.'); } catch { die(`cannot enter ${process.argv[2]}`); }
if (!fs.existsSync('package.json')) die('no package.json in this directory (run it in the workspace root)');

const num = v => {
  const m = /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?/.exec(v);
  return m ? [+m[1], +m[2], +m[3], m[4] ?? null] : null;
};
const cmpPre = (a, b) => {
  const x = a.split('.'), y = b.split('.');
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    if (x[i] === undefined) return -1;
    if (y[i] === undefined) return 1;
    if (x[i] === y[i]) continue;
    const xn = /^\d+$/.test(x[i]), yn = /^\d+$/.test(y[i]);
    if (xn && yn) return Number(x[i]) - Number(y[i]);
    if (xn) return -1;
    if (yn) return 1;
    return x[i] < y[i] ? -1 : 1;
  }
  return 0;
};
const cmp = (a, b) => {
  const x = num(a), y = num(b);
  for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] - y[i];
  if (x[3] === y[3]) return 0;
  if (x[3] === null) return 1;
  if (y[3] === null) return -1;
  return cmpPre(x[3], y[3]);
};
const FIX_RE = /^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/;
const line = v => { const [M, m] = num(v); return M > 0 || !GRYPE_ZERO_MINOR_BREAKING ? `${M}` : `0.${m}`; };
const range = v => {
  const [M, m] = num(v);
  if (M > 0 || !GRYPE_ZERO_MINOR_BREAKING) return `>=${M}.0.0 <${M + 1}.0.0`;
  return `>=0.${m}.0 <0.${m + 1}.0`;
};

const read = f => fs.readFileSync(f, 'utf8');
function detectPm() {
  if (fs.existsSync('pnpm-lock.yaml')) return { name: 'pnpm', lock: 'pnpm-lock.yaml' };
  if (fs.existsSync('package-lock.json')) return { name: 'npm', lock: 'package-lock.json' };
  if (fs.existsSync('yarn.lock')) {
    const berry = /^__metadata:/m.test(read('yarn.lock'));
    return { name: berry ? 'yarn-berry' : 'yarn-classic', lock: 'yarn.lock' };
  }
  if (fs.existsSync('bun.lock') || fs.existsSync('bun.lockb')) die('bun lockfiles are not supported');
  die('no lockfile found (pnpm-lock.yaml, package-lock.json or yarn.lock)');
}
const pm = detectPm();
log(`package manager: ${pm.name}`);
log(`config: passes=${GRYPE_PASSES} severity-warn=${GRYPE_SEVERITY_WARN} full-scan=${GRYPE_FULL_SCAN} allow-major=${[...GRYPE_ALLOW_MAJOR].join(',') || 'none'} skip=${[...GRYPE_SKIP].join(',') || 'none'} verify-dirs=${GRYPE_VERIFY_DIRS || 'none'} progress-interval=${GRYPE_PROGRESS_INTERVAL}s`);

const REFRESH = {
  pnpm: ['pnpm', ['install', '--lockfile-only', '--no-frozen-lockfile', '--ignore-scripts']],
  npm: ['npm', ['install', '--package-lock-only', '--ignore-scripts', '--no-audit', '--no-fund']],
  'yarn-berry': ['yarn', ['install', '--mode=update-lockfile']],
  'yarn-classic': ['yarn', ['install', '--ignore-scripts', '--ignore-engines']],
};
async function refreshLockfile() {
  const [cmd, args] = REFRESH[pm.name];
  const { ms } = await run(cmd, args, {
    label: `lockfile refresh (${cmd} ${args[0]})`,
    runEnv: { ...env, YARN_ENABLE_IMMUTABLE_INSTALLS: 'false', CI: '' },
  });
  log(`lockfile refresh: finished in ${fmt(ms)}`);
}

try { execFileSync('grype', ['version'], { stdio: 'ignore' }); } catch { die('grype not found on PATH'); }
try { execFileSync('grype', ['db', 'status'], { stdio: 'inherit' }); } catch { log('grype db status unavailable'); }

async function runGrype(target, extra, label) {
  const args = [`dir:${target}`, '--only-fixed', GRYPE_VERBOSE ? '-v' : '-q', '-o', 'json', ...extra, ...GRYPE_ARGS];
  const { out, ms } = await run('grype', args, {
    label, capture: true, runEnv: { ...env, GRYPE_MATCH_JAVASCRIPT_USING_CPES },
  });
  const matches = JSON.parse(out).matches.filter(m => m.artifact.type === 'npm');
  log(`${label}: finished in ${fmt(ms)}, ${matches.length} npm match(es) with a fix`);
  return matches;
}

async function scan() {
  let tmp = null;
  let target = '.';
  if (!GRYPE_FULL_SCAN) {
    tmp = fs.mkdtempSync('/tmp/cvefix-');
    fs.copyFileSync(pm.lock, `${tmp}/${pm.lock}`);
    fs.copyFileSync('package.json', `${tmp}/package.json`);
    target = tmp;
  }
  try {
    return await runGrype(target, ['--exclude', './**/node_modules/**'], GRYPE_FULL_SCAN ? 'scan project dir' : `scan ${pm.lock}`);
  } finally {
    if (tmp) fs.rmSync(tmp, { recursive: true, force: true });
  }
}

function analyze(matches) {
  const scopes = new Map();
  const skipped = [];
  const seenDebug = new Set();
  for (const m of matches) {
    const { name, version } = m.artifact;
    if (GRYPE_DEBUG.has(name)) { seenDebug.add(name); log(`debug ${name}@${version} ${m.vulnerability.id} fix=${JSON.stringify(m.vulnerability.fix)} in ${m.artifact.locations?.[0]?.path ?? '?'}`); }
    if (!num(version)) continue;
    if (/use\.local/.test(version)) continue;
    if (listed(GRYPE_SKIP, name, version)) continue;
    const raw = m.vulnerability.fix?.versions || [];
    if (!raw.length) continue;
    const fixes = raw.filter(v => FIX_RE.test(v));
    if (!fixes.length) { skipped.push(rowOf(m, 'fix version format not supported')); continue; }
    const pre = !!num(version)[3];
    const cands = pre ? fixes : fixes.filter(v => !num(v)[3]);
    if (!cands.length) { skipped.push(rowOf(m, 'only prerelease fixes available')); continue; }
    let ok = cands.filter(v => line(v) === line(version) && cmp(v, version) > 0).sort(cmp);
    if (!ok.length && majorAllowed(name, version)) ok = cands.filter(v => cmp(v, version) > 0).sort(cmp);
    if (!ok.length) { skipped.push(rowOf(m, 'needs a major bump')); continue; }
    const k = `${name}|${line(version)}${pre ? `|${version}` : ''}`;
    const s = scopes.get(k) || { key: k, name, range: pre ? version : range(version), target: ok[0], copies: new Set(), paths: new Set(), rows: [] };
    s.paths.add(m.artifact.locations?.[0]?.path ?? '?');
    s.rows.push(rowOf(m));
    if (cmp(ok[0], s.target) > 0) s.target = ok[0];
    s.copies.add(version);
    scopes.set(k, s);
  }
  for (const n of GRYPE_DEBUG) if (!seenDebug.has(n)) log(`debug ${n}: grype returned no match`);
  return { scopes, skipped };
}

function parseYarnLock() {
  const byVersion = new Map(), lines = new Map(), versions = new Map();
  for (const block of read('yarn.lock').split(/\r?\n\r?\n/)) {
    const rows = block.split(/\r?\n/).filter(l => l && !l.startsWith('#'));
    const header = rows.find(l => !l.startsWith(' '));
    const vrow = rows.find(l => /^\s+version:?\s/.test(l));
    if (!header || !vrow) continue;
    const version = /version:?\s+"?([^"\s]+)"?/.exec(vrow)[1];
    if (!num(version)) continue;
    for (let d of header.replace(/:$/, '').split(/,\s*/)) {
      d = d.replace(/^"|"$/g, '');
      const name = pm.name === 'yarn-berry'
        ? (d.includes('@npm:') ? d.slice(0, d.indexOf('@npm:')) : null)
        : d.slice(0, d.lastIndexOf('@'));
      if (!name) continue;
      const k = `${name}@${version}`;
      byVersion.set(k, [...(byVersion.get(k) || []), d]);
      if (!versions.has(name)) versions.set(name, new Set());
      versions.get(name).add(version);
      if (!lines.has(name)) lines.set(name, new Set());
      lines.get(name).add(line(version));
    }
  }
  return { byVersion, lines, versions };
}

function overrideEntries(scopes) {
  const out = [];
  const lock = pm.name.startsWith('yarn') ? parseYarnLock() : null;
  for (const s of scopes.values()) {
    const add = key => out.push({ s, key, value: s.target });
    const from = [...s.copies][0];
    if (line(s.target) !== line(from)) log(`MAJOR bump forced via GRYPE_ALLOW_MAJOR: ${s.name}@${[...s.copies].join(',')} -> ${s.target}`);
    if (pm.name === 'pnpm' || pm.name === 'npm') {
      const prior = [...ourVal].find(([k, v]) => k.startsWith(`${s.name}@`) && s.copies.has(v));
      add(prior ? prior[0] : `${s.name}@${s.range}`);
    } else if (pm.name === 'yarn-berry') {
      const newer = [...(lock.versions.get(s.name) || [])].filter(v => line(v) === line(s.target) && cmp(v, s.target) > 0 && !s.copies.has(v)).sort(cmp);
      if (newer.length) { log(`${s.name}: reusing ${newer[0]} already in yarn.lock instead of ${s.target}`); s.target = newer[0]; }
      let found = false;
      for (const c of s.copies) {
        const prior = [...ourVal].filter(([k, v]) => k.startsWith(`${s.name}@`) && v === c);
        if (prior.length) { for (const [k] of prior) add(k); found = true; continue; }
        for (const d of lock.byVersion.get(`${s.name}@${c}`) || []) { add(d); found = true; }
      }
      if (!found) log(`no yarn.lock descriptor for ${s.name} (${[...s.copies].join(', ')}), found in ${[...s.paths].slice(0, 2).join(', ')}, skipped`);
    } else {
      if ((lock.lines.get(s.name)?.size || 0) > 1) warning(`${s.name}: several major lines in yarn.lock and yarn classic cannot scope resolutions, not patched`);
      else add(`**/${s.name}`);
    }
  }
  return out;
}

const ours = new Set();
const ourVal = new Map();
const WS = 'pnpm-workspace.yaml';
let _target;
function overridesFile() {
  if (_target) return _target;
  _target = 'package.json';
  if (pm.name === 'pnpm') {
    let major = 0;
    try { major = parseInt(execFileSync('pnpm', ['--version'], { encoding: 'utf8' }), 10); } catch { }
    if (major >= 10) _target = WS;
    log(`pnpm major ${major || 'unknown'}: writing overrides to ${_target}`);
  }
  return _target;
}

function mergeInto(bag, entries, extra = {}) {
  let changed = 0;
  for (const [k, v] of entries) {
    if (bag[k] === v || extra[k] === v) continue;
    if (!ours.has(k) && (k in bag || k in extra)) {
      warningOnce(`keeping existing override ${k}: ${JSON.stringify(bag[k] ?? extra[k])}, it may pin a vulnerable version (fix wants ${v})`);
      continue;
    }
    log(`${k} -> ${v}`);
    bag[k] = v; ours.add(k); ourVal.set(k, v); changed++;
  }
  return changed;
}

function applyYamlOverrides(entries) {
  const rows = (fs.existsSync(WS) ? read(WS) : '').split(/\r?\n/);
  const start = rows.findIndex(l => /^overrides:\s*$/.test(l));
  const bag = {};
  let rest = rows;
  if (start >= 0) {
    let end = start + 1;
    while (end < rows.length && (rows[end].trim() === '' || /^\s+\S/.test(rows[end]))) end++;
    for (const l of rows.slice(start + 1, end)) {
      const m = /^\s+(?:"([^"]+)"|'([^']+)'|([^:\s][^:]*?))\s*:\s*(.+?)\s*$/.exec(l);
      if (m) bag[m[1] ?? m[2] ?? m[3]] = m[4].replace(/^["']|["']$/g, '');
    }
    rest = [...rows.slice(0, start), ...rows.slice(end)];
  }
  let pkgJsonOverrides = {};
  try { pkgJsonOverrides = JSON.parse(read('package.json')).pnpm?.overrides || {}; } catch { }
  const changed = mergeInto(bag, entries, pkgJsonOverrides);
  if (changed) {
    const body = rest.join('\n').replace(/\s+$/, '');
    const block = 'overrides:\n' + Object.entries(bag).map(([k, v]) => `  ${JSON.stringify(k)}: ${JSON.stringify(v)}`).join('\n') + '\n';
    fs.writeFileSync(WS, (body ? body + '\n\n' : '') + block);
  }
  return changed;
}

const DEP_SECTIONS = ['dependencies', 'devDependencies', 'optionalDependencies'];
function applyOverrides(items) {
  if (overridesFile() === WS) return applyYamlOverrides(items.map(i => [i.key, i.value]));
  const raw = read('package.json');
  const indent = /^\{\r?\n([ \t]+)"/.exec(raw)?.[1] || 2;
  const pkg = JSON.parse(raw);
  let changed = 0;
  let rest = items;
  if (pm.name === 'npm') {
    rest = items.filter(({ s, value }) => {
      const sec = DEP_SECTIONS.find(x => pkg[x]?.[s.name]);
      const cur = sec && pkg[sec][s.name];
      const m = typeof cur === 'string' && /^([~^]?)(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$/.exec(cur);
      if (!m || line(m[2]) !== line(value) || cmp(m[2], value) >= 0) return true;
      pkg[sec][s.name] = m[1] + value;
      log(`direct dependency ${s.name}: ${cur} -> ${pkg[sec][s.name]}`);
      changed++;
      return false;
    });
  }
  if (rest.length) {
    let bag;
    if (pm.name === 'pnpm') bag = ((pkg.pnpm ||= {}).overrides ||= {});
    else if (pm.name === 'npm') bag = (pkg.overrides ||= {});
    else bag = (pkg.resolutions ||= {});
    changed += mergeInto(bag, rest.map(i => [i.key, i.value]));
  }
  if (changed) fs.writeFileSync('package.json', JSON.stringify(pkg, null, indent) + (raw.endsWith('\n') ? '\n' : ''));
  return changed;
}

const snapshot = () => ({
  pkg: read('package.json'), lock: read(pm.lock), ws: fs.existsSync(WS) ? read(WS) : null,
  ours: new Set(ours), ourVal: new Map(ourVal),
});
function restore(b) {
  fs.writeFileSync('package.json', b.pkg);
  fs.writeFileSync(pm.lock, b.lock);
  if (b.ws === null) fs.rmSync(WS, { force: true }); else fs.writeFileSync(WS, b.ws);
  ours.clear(); b.ours.forEach(x => ours.add(x));
  ourVal.clear(); b.ourVal.forEach((v, k) => ourVal.set(k, v));
}

async function tryApply(items) {
  const snap = snapshot();
  if (!applyOverrides(items)) return 'noop';
  try {
    await refreshLockfile();
  } catch (e) {
    restore(snap);
    return e;
  }
  if (pm.name === 'pnpm' && !/^overrides:/m.test(read(pm.lock)))
    warningOnce(`pnpm did not record the overrides in pnpm-lock.yaml, so it is ignoring ${overridesFile()}`);
  return 'ok';
}

async function verify() {
  const dirs = GRYPE_VERIFY_DIRS.split(',').map(d => d.trim()).filter(d => d && fs.existsSync(d));
  if (!dirs.length) return;
  log(`verify: ${dirs.length} director${dirs.length === 1 ? 'y' : 'ies'} to scan (report only): ${dirs.join(', ')}`);
  let i = 0;
  for (const d of dirs) {
    i++;
    let matches;
    try { matches = await runGrype(d, [], `verify ${i}/${dirs.length} ${d}`); } catch (e) { warning(`verify scan of ${d} failed: ${e.message}`); continue; }
    const seen = new Map();
    for (const m of matches) {
      if (sevIdx(m.vulnerability.severity) < warnIdx) continue;
      const k = `${m.artifact.name}@${m.artifact.version}`;
      const g = seen.get(k) || { ids: new Set(), fixes: new Set(), path: m.artifact.locations?.[0]?.path ?? d };
      g.ids.add(m.vulnerability.id);
      (m.vulnerability.fix?.versions || []).forEach(f => g.fixes.add(f));
      seen.set(k, g);
    }
    for (const [k, g] of seen) warning(`${k} in ${g.path}: ${g.ids.size} advisory(ies) fixable in ${[...g.fixes].join(', ')} but outside the lockfile, upgrade the tool or remove it from the final image`);
  }
}

const fixed = new Map();
const recordFixed = s => s.rows.forEach(r => fixed.set(`${r.name}|${r.id}`, r));

function printFixedSummary() {
  const ids = new Map();
  for (const r of fixed.values()) {
    const cur = ids.get(r.id);
    if (cur === undefined || sevIdx(r.sev) > sevIdx(cur)) ids.set(r.id, r.sev);
  }
  if (!ids.size) { log('no CVEs were fixed'); return; }
  const counts = new Map();
  for (const sev of ids.values()) {
    const k = SEV[sevIdx(sev)];
    counts.set(k, (counts.get(k) || 0) + 1);
  }
  const packages = new Set([...fixed.values()].map(r => r.name)).size;
  console.log(`\n[node cve fix] ${paint('1;32', `FIXED ${ids.size} CVE(s) in ${packages} package(s) over ${passesRun} pass(es)`)}`);
  for (const sev of [...SEV].reverse()) {
    const n = counts.get(sev);
    if (n) console.log(`  ${sevPaint(sevLabel(sev))}${' '.repeat(11 - sevLabel(sev).length)}${n}`);
  }
}

function printReport() {
  printFixedSummary();
  if (notices.length) fs.appendFileSync(WARNINGS_FILE, [paint('1;33', `NOTICES (${notices.length})`), ...notices.map(n => `  ${n}`)].join('\n') + '\n');
}

const blocked = new Map();
let passesRun = 0;
let last = null;
for (let pass = 1; pass <= GRYPE_PASSES; pass++) {
  passesRun = pass;
  log(`pass ${pass}/${GRYPE_PASSES}: scanning`);
  last = analyze(await scan());
  for (const k of [...last.scopes.keys()]) if (blocked.has(k)) last.scopes.delete(k);
  log(`pass ${pass}/${GRYPE_PASSES}: ${last.scopes.size} package(s) fixable within the same major, ${last.skipped.length} advisory(ies) without a usable same-major fix`);
  const items = overrideEntries(last.scopes);
  if (!items.length) { log('nothing left to patch within the same major'); break; }

  log(`pass ${pass}/${GRYPE_PASSES}: applying ${items.length} override(s)`);
  const r = await tryApply(items);
  if (r === 'noop') {
    if (ours.size) warning(`the overrides written earlier have no effect: ${pm.name} still resolves the vulnerable versions (written to ${overridesFile()}, check that your ${pm.name} version reads it)`);
    else log('no new overrides');
    break;
  }
  if (r === 'ok') {
    last.scopes.forEach(recordFixed);
    last = null;
    continue;
  }

  log(`lockfile refresh failed with all overrides together (${r.message}), retrying one package at a time`);
  const byScope = new Map();
  for (const it of items) byScope.set(it.s, [...(byScope.get(it.s) || []), it]);
  let okCount = 0;
  let n = 0;
  for (const [s, its] of byScope) {
    n++;
    log(`retry ${n}/${byScope.size}: ${s.name}@${[...s.copies].join(',')} -> ${s.target}`);
    const rr = await tryApply(its);
    if (rr === 'ok') { recordFixed(s); okCount++; }
    else if (rr instanceof Error) {
      blocked.set(s.key, s);
      warning(`${s.name}@${[...s.copies].join(',')}: not patched to ${s.target}, lockfile refresh failed and was reverted (${rr.message})`);
    }
  }
  log(`retry finished: ${okCount}/${byScope.size} package(s) patched`);
  if (!okCount) break;
  last = null;
}

if (last === null) {
  log('final scan: checking the patched lockfile');
  last = analyze(await scan());
}
for (const s of last.scopes.values()) s.rows.forEach(r => fixed.delete(`${r.name}|${r.id}`));

await verify();
printReport();
log(`done in ${fmt(Date.now() - T0)}`);