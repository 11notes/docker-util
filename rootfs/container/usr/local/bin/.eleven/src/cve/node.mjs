/*
* Environment
 *  GRYPE_SEVERITY_WARN   negligible|low|medium|high|critical|off (default: high)
 *  PASSES                max scan/fix rounds (default: 2)
 *  DRY_RUN=1             print the plan, change nothing
 *  GRYPE_ARGS             extra grype arguments, space separated
 */
import fs from 'node:fs';
import { execFileSync } from 'node:child_process';

const env = process.env;
const SEV = ['unknown', 'negligible', 'low', 'medium', 'high', 'critical'];
const sevIdx = s => Math.max(0, SEV.indexOf(String(s || '').toLowerCase()));
const GRYPE_SEVERITY_WARN = (env.GRYPE_SEVERITY_WARN || 'high').toLowerCase();
const warnIdx = GRYPE_SEVERITY_WARN === 'off' ? Infinity : SEV.indexOf(GRYPE_SEVERITY_WARN);
const PASSES = Math.max(1, parseInt(env.PASSES || '2', 10));
const DRY = env.DRY_RUN === '1';
const NAME = 'cve node';
const WARNINGS_FILE = (env.WARNINGS_FILE || '/tmp/cve.warn');

const log = m => console.log(`[${NAME}] ${m}`);
const die = m => { console.error(`[${NAME}] ERROR: ${m}`); process.exit(1); };
const esc = s => String(s).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
function warning(msg) {
  const line = `::warning title=${NAME}::${esc(msg)}`;
  console.error(line);
  if (env.WARNINGS_FILE) fs.appendFileSync(env.WARNINGS_FILE, line + '\n');
}

if (warnIdx < 0) die(`GRYPE_SEVERITY_WARN must be one of: ${SEV.slice(1).join(', ')}, off`);
try { process.chdir(process.argv[2] || '.'); } catch { die(`cannot enter ${process.argv[2]}`); }
if (!fs.existsSync('package.json')) die('no package.json in this directory (run it in the workspace root)');

const num = v => { const m = /^(\d+)\.(\d+)\.(\d+)/.exec(v); return m ? m.slice(1).map(Number) : null; };
const cmp = (a, b) => { const x = num(a), y = num(b); for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] - y[i]; return 0; };
const line = v => { const [M, m] = num(v); return M > 0 ? `${M}` : `0.${m}`; };
const range = v => { const [M, m] = num(v); return M > 0 ? `>=${M}.0.0 <${M + 1}.0.0` : `>=0.${m}.0 <0.${m + 1}.0`; };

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
function scan() {
  const args = ['dir:.', '--only-fixed', '-q', '-o', 'json', '--exclude', './**/node_modules/**',
    ...(env.GRYPE_ARGS ? env.GRYPE_ARGS.split(/\s+/).filter(Boolean) : [])];
  const out = execFileSync('grype', args, { encoding: 'utf8', maxBuffer: 1 << 29, stdio: ['ignore', 'pipe', 'inherit'] });
  return JSON.parse(out).matches.filter(m => m.artifact.type === 'npm');
}

function analyze(matches) {
  const scopes = new Map();
  const skipped = [];
  for (const m of matches) {
    const { name, version } = m.artifact;
    if (!num(version)) continue;
    const fixes = (m.vulnerability.fix?.versions || []).filter(v => /^\d+\.\d+\.\d+$/.test(v));
    if (!fixes.length) continue;
    const ok = fixes.filter(v => line(v) === line(version) && cmp(v, version) > 0).sort(cmp);
    if (!ok.length) {
      skipped.push({ name, version, id: m.vulnerability.id, sev: m.vulnerability.severity, fixes });
      continue;
    }
    const k = `${name}|${line(version)}`;
    const s = scopes.get(k) || { name, range: range(version), target: ok[0], copies: new Set() };
    if (cmp(ok[0], s.target) > 0) s.target = ok[0];
    s.copies.add(version);
    scopes.set(k, s);
  }
  return { scopes, skipped };
}

function parseYarnLock() {
  const byVersion = new Map(), lines = new Map();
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
      if (!lines.has(name)) lines.set(name, new Set());
      lines.get(name).add(line(version));
    }
  }
  return { byVersion, lines };
}

function overrideEntries(scopes) {
  const out = [];
  const lock = pm.name.startsWith('yarn') ? parseYarnLock() : null;
  for (const s of scopes.values()) {
    if (pm.name === 'pnpm' || pm.name === 'npm') {
      out.push([`${s.name}@${s.range}`, s.target]);
    } else if (pm.name === 'yarn-berry') {
      let found = false;
      for (const c of s.copies) for (const d of lock.byVersion.get(`${s.name}@${c}`) || []) { out.push([d, s.target]); found = true; }
      if (!found) log(`no yarn.lock descriptor for ${s.name} (${[...s.copies].join(', ')}), skipped`);
    } else {
      if ((lock.lines.get(s.name)?.size || 0) > 1) warning(`${s.name}: several major lines in yarn.lock and yarn classic cannot scope resolutions, not patched`);
      else out.push([`**/${s.name}`, s.target]);
    }
  }
  return out;
}

const ours = new Set();
function applyOverrides(entries) {
  const raw = read('package.json');
  const indent = /^\{\r?\n([ \t]+)"/.exec(raw)?.[1] || 2;
  const pkg = JSON.parse(raw);
  let bag;
  if (pm.name === 'pnpm') bag = ((pkg.pnpm ||= {}).overrides ||= {});
  else if (pm.name === 'npm') bag = (pkg.overrides ||= {});
  else bag = (pkg.resolutions ||= {});
  let changed = 0;
  for (const [k, v] of entries) {
    if (bag[k] === v) continue;
    if (k in bag && !ours.has(k)) { log(`keeping existing override ${k}: ${JSON.stringify(bag[k])}`); continue; }
    log(`${k} -> ${v}`);
    bag[k] = v; ours.add(k); changed++;
  }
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

if (fs.existsSync('pnpm-workspace.yaml') && /^overrides:/m.test(read('pnpm-workspace.yaml')))
  log('note: pnpm-workspace.yaml defines overrides too; check they are not shadowing package.json overrides');

let last = null;
for (let pass = 1; pass <= PASSES; pass++) {
  log(`pass ${pass}/${PASSES}: scanning`);
  last = analyze(scan());
  const entries = overrideEntries(last.scopes);
  if (!entries.length) { log('nothing left to patch within the same major'); break; }

  const backup = { pkg: read('package.json'), lock: read(pm.lock) };
  if (!applyOverrides(entries)) { log('no new overrides'); break; }
  if (DRY) { log('DRY_RUN: not refreshing the lockfile'); break; }
  try {
    refreshLockfile();
    last = null;
  } catch (e) {
    fs.writeFileSync('package.json', backup.pkg);
    fs.writeFileSync(pm.lock, backup.lock);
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