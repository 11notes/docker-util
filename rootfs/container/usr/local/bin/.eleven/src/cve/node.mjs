import fs from 'node:fs';
import { execFileSync } from 'node:child_process';

const env = process.env;
const SEV = ['unknown', 'negligible', 'low', 'medium', 'high', 'critical'];
const sevIdx = s => Math.max(0, SEV.indexOf(String(s || '').toLowerCase()));
const GRYPE_SEVERITY_WARN = (env.GRYPE_SEVERITY_WARN || 'high').toLowerCase();
const warnIdx = GRYPE_SEVERITY_WARN === 'off' ? Infinity : SEV.indexOf(GRYPE_SEVERITY_WARN);
const PASSES = Math.max(1, parseInt(env.PASSES || '3', 10));
const DRY = env.DRY_RUN === '1';
const WARNINGS_FILE = '/tmp/cve.warn';
const ALLOW_MAJOR = new Set((env.GRYPE_ALLOW_MAJOR || '').split(',').map(x => x.trim()).filter(Boolean));
const DEBUG = new Set((env.GRYPE_DEBUG || '').split(',').map(x => x.trim()).filter(Boolean));
const SKIP = new Set((env.GRYPE_SKIP || '').split(',').map(x => x.trim()).filter(Boolean));
const listed = (set, name, version) => set.has(name) || set.has(`${name}@${version}`) || set.has(`${name}@${String(version).split('.')[0]}`);
const majorAllowed = (name, version) => ALLOW_MAJOR.has('*') || listed(ALLOW_MAJOR, name, version);

const log = m => console.log(`[node cve fix] ${m}`);
const die = m => { console.error(`[node cve fix] ERROR: ${m}`); process.exit(1); };
const esc = s => String(s).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
function warning(msg) {
  const line = `::warning title=node cve fix::${esc(msg)}`;
  console.error(line);
  fs.appendFileSync(WARNINGS_FILE, line + '\n');
}

if (warnIdx < 0) die(`GRYPE_SEVERITY_WARN must be one of: ${SEV.slice(1).join(', ')}, off`);
try { process.chdir(process.argv[2] || '.'); } catch { die(`cannot enter ${process.argv[2]}`); }
if (!fs.existsSync('package.json')) die('no package.json in this directory (run it in the workspace root)');

const num = v => { const m = /^(\d+)\.(\d+)\.(\d+)/.exec(v); return m ? m.slice(1).map(Number) : null; };
const cmp = (a, b) => { const x = num(a), y = num(b); for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] - y[i]; return 0; };
const ZERO = env.ZERO_MINOR_BREAKING === '1';
const line = v => { const [M, m] = num(v); return M > 0 || !ZERO ? `${M}` : `0.${m}`; };
const range = v => {
  const [M, m] = num(v);
  if (M > 0 || !ZERO) return `>=${M}.0.0 <${M + 1}.0.0`;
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

const REFRESH = {
  pnpm: ['pnpm', ['install', '--lockfile-only', '--no-frozen-lockfile', '--ignore-scripts']],
  npm: ['npm', ['install', '--package-lock-only', '--ignore-scripts', '--no-audit', '--no-fund']],
  'yarn-berry': ['yarn', ['install', '--mode=update-lockfile']],
  'yarn-classic': ['yarn', ['install', '--ignore-scripts', '--ignore-engines']],
};
function refreshLockfile() {
  const [cmd, args] = REFRESH[pm.name];
  execFileSync(cmd, args, {
    stdio: 'inherit',
    env: { ...env, YARN_ENABLE_IMMUTABLE_INSTALLS: 'false', CI: '' },
  });
}

try { execFileSync('grype', ['version'], { stdio: 'ignore' }); } catch { die('grype not found on PATH'); }
try { execFileSync('grype', ['db', 'status'], { stdio: 'inherit' }); } catch { log('grype db status unavailable'); }
function scan() {
  const args = ['dir:.', '--only-fixed', '-q', '-o', 'json', '--exclude', './**/node_modules/**',
    ...(env.GRYPE_ARGS ? env.GRYPE_ARGS.split(/\s+/).filter(Boolean) : [])];
  const out = execFileSync('grype', args, { encoding: 'utf8', maxBuffer: 1 << 29, stdio: ['ignore', 'pipe', 'inherit'], env: { GRYPE_MATCH_JAVASCRIPT_USING_CPES: 'true', ...env } });
  return JSON.parse(out).matches.filter(m => m.artifact.type === 'npm');
}

function analyze(matches) {
  const scopes = new Map();
  const skipped = [];
  const seenDebug = new Set();
  for (const m of matches) {
    const { name, version } = m.artifact;
    if (DEBUG.has(name)) { seenDebug.add(name); log(`debug ${name}@${version} ${m.vulnerability.id} fix=${JSON.stringify(m.vulnerability.fix)} in ${m.artifact.locations?.[0]?.path ?? '?'}`); }
    if (!num(version)) continue;
    if (/use\.local/.test(version)) continue;
    if (listed(SKIP, name, version)) continue;
    const fixes = (m.vulnerability.fix?.versions || []).filter(v => /^\d+\.\d+\.\d+$/.test(v));
    if (!fixes.length) continue;
    let ok = fixes.filter(v => line(v) === line(version) && cmp(v, version) > 0).sort(cmp);
    if (!ok.length && majorAllowed(name, version)) ok = fixes.filter(v => cmp(v, version) > 0).sort(cmp);
    if (!ok.length) {
      skipped.push({ name, version, id: m.vulnerability.id, sev: m.vulnerability.severity, fixes });
      continue;
    }
    const k = `${name}|${line(version)}`;
    const s = scopes.get(k) || { name, range: range(version), target: ok[0], copies: new Set(), paths: new Set() };
    s.paths.add(m.artifact.locations?.[0]?.path ?? '?');
    if (cmp(ok[0], s.target) > 0) s.target = ok[0];
    s.copies.add(version);
    scopes.set(k, s);
  }
  for (const n of DEBUG) if (!seenDebug.has(n)) log(`debug ${n}: grype returned no match`);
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
    const from = [...s.copies][0];
    if (line(s.target) !== line(from)) log(`MAJOR bump forced via GRYPE_ALLOW_MAJOR: ${s.name}@${[...s.copies].join(',')} -> ${s.target}`);
    if (pm.name === 'pnpm' || pm.name === 'npm') {
      const prior = [...ourVal].find(([k, v]) => k.startsWith(`${s.name}@`) && s.copies.has(v));
      out.push([prior ? prior[0] : `${s.name}@${s.range}`, s.target]);
    } else if (pm.name === 'yarn-berry') {
      const newer = [...(lock.versions.get(s.name) || [])].filter(v => line(v) === line(s.target) && cmp(v, s.target) > 0 && !s.copies.has(v)).sort(cmp);
      if (newer.length) { log(`${s.name}: reusing ${newer[0]} already in yarn.lock instead of ${s.target}`); s.target = newer[0]; }
      let found = false;
      for (const c of s.copies) {
        const prior = [...ourVal].filter(([k, v]) => k.startsWith(`${s.name}@`) && v === c);
        if (prior.length) { for (const [k] of prior) out.push([k, s.target]); found = true; continue; }
        for (const d of lock.byVersion.get(`${s.name}@${c}`) || []) { out.push([d, s.target]); found = true; }
      }
      if (!found) log(`no yarn.lock descriptor for ${s.name} (${[...s.copies].join(', ')}), found in ${[...s.paths].slice(0, 2).join(', ')}, skipped`);
    } else {
      if ((lock.lines.get(s.name)?.size || 0) > 1) warning(`${s.name}: several major lines in yarn.lock and yarn classic cannot scope resolutions, not patched`);
      else out.push([`**/${s.name}`, s.target]);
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

function mergeInto(bag, entries) {
  let changed = 0;
  for (const [k, v] of entries) {
    if (bag[k] === v) continue;
    if (k in bag && !ours.has(k)) { log(`keeping existing override ${k}: ${JSON.stringify(bag[k])}`); continue; }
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
  const changed = mergeInto(bag, entries);
  if (changed && !DRY) {
    const body = rest.join('\n').replace(/\s+$/, '');
    const block = 'overrides:\n' + Object.entries(bag).map(([k, v]) => `  ${JSON.stringify(k)}: ${JSON.stringify(v)}`).join('\n') + '\n';
    fs.writeFileSync(WS, (body ? body + '\n\n' : '') + block);
  }
  return changed;
}

function applyOverrides(entries) {
  if (overridesFile() === WS) return applyYamlOverrides(entries);
  const raw = read('package.json');
  const indent = /^\{\r?\n([ \t]+)"/.exec(raw)?.[1] || 2;
  const pkg = JSON.parse(raw);
  let bag;
  if (pm.name === 'pnpm') bag = ((pkg.pnpm ||= {}).overrides ||= {});
  else if (pm.name === 'npm') bag = (pkg.overrides ||= {});
  else bag = (pkg.resolutions ||= {});
  const changed = mergeInto(bag, entries);
  if (changed && !DRY) fs.writeFileSync('package.json', JSON.stringify(pkg, null, indent) + (raw.endsWith('\n') ? '\n' : ''));
  return changed;
}

function reportSkipped(skipped) {
  const groups = new Map();
  let below = 0;
  for (const s of skipped) {
    if (sevIdx(s.sev) < warnIdx) { below++; continue; }
    const g = groups.get(s.name) || { versions: new Set(), ids: new Map(), fixes: new Set() };
    g.versions.add(s.version); g.ids.set(s.id, s.sev); s.fixes.forEach(f => g.fixes.add(f));
    groups.set(s.name, g);
  }
  for (const [name, g] of groups) {
    const ids = [...g.ids].sort((a, b) => sevIdx(b[1]) - sevIdx(a[1]));
    const shown = ids.slice(0, 5).map(([i, s]) => `${i} (${s})`).join(', ');
    const more = ids.length > 5 ? ` and ${ids.length - 5} more` : '';
    warning(`${name}@${[...g.versions].join(',')}: ${ids.length} advisory(ies) >= ${GRYPE_SEVERITY_WARN} need a major bump (${[...g.fixes].sort(cmp).join(', ')}), not patched: ${shown}${more}`);
  }
  if (below) log(`${below} advisories below ${GRYPE_SEVERITY_WARN} need a major bump (not patched, no warning)`);
}

let last = null;
for (let pass = 1; pass <= PASSES; pass++) {
  log(`pass ${pass}/${PASSES}: scanning`);
  last = analyze(scan());
  const entries = overrideEntries(last.scopes);
  if (!entries.length) { log('nothing left to patch within the same major'); break; }

  const backup = { pkg: read('package.json'), lock: read(pm.lock), ws: fs.existsSync(WS) ? read(WS) : null };
  if (!applyOverrides(entries)) {
    if (ours.size) warning(`the overrides written earlier have no effect: ${pm.name} still resolves the vulnerable versions (written to ${overridesFile()}, check that your ${pm.name} version reads it)`);
    else log('no new overrides');
    break;
  }
  if (DRY) { log('DRY_RUN: not refreshing the lockfile'); break; }
  try {
    refreshLockfile();
    last = null;
    if (pm.name === 'pnpm' && !/^overrides:/m.test(read(pm.lock)))
      warning(`pnpm did not record the overrides in pnpm-lock.yaml, so it is ignoring ${overridesFile()}`);
  } catch (e) {
    fs.writeFileSync('package.json', backup.pkg);
    fs.writeFileSync(pm.lock, backup.lock);
    if (backup.ws === null) fs.rmSync(WS, { force: true }); else fs.writeFileSync(WS, backup.ws);
    warning(`lockfile refresh failed (${e.message}); overrides reverted, nothing was patched`);
    break;
  }
}

if (!DRY && last === null) last = analyze(scan());
if (last) {
  if (!DRY && last.scopes.size) {
    warning(`overrides did not take effect for: ${[...last.scopes.values()].map(s => `${s.name}@${[...s.copies].join('/')}`).join(', ')}`);
  }
  reportSkipped(last.skipped);
}
log('done');