// Did a refactor slow a function down? `node scripts/perf-compare.mjs <base-ref>` (npm run perf:compare -- origin/main) times the
// cases of scripts/perf/cases.mjs on the base's src/ and on this tree, interleaved (A B, B A, ...) so drift hits both, and compares
// the medians of ns per call. A case runs when its file changed since the branch left <base-ref>. It fails (exit 1) when a case
// is slower than the threshold (default 10 %, `--threshold N`), by more than twice the noise of its own rounds, and by at least
// `--min-ns N` (default 2) per call: a call that costs 9 ns and now 10 ns is one more function call, not a slowdown anyone can
// see next to microseconds of I/O. A change over the threshold but under that floor is printed, not failed.
// `--all` runs every case; `--rounds N` (default 15); `--check` runs each case once on this tree and prints it.
// Local on purpose: a shared CI runner is too noisy for a 10 % threshold. A function with no case is not measured: add one.
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { CASES } from './perf/cases.mjs';
import { touchedFiles } from './health-gate.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const MIN_BATCH_MS = 20;

const median = (xs) => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)];
const spread = (xs) => { const m = median(xs); return median(xs.map((x) => Math.abs(x - m))) / m; };

/** The base's src/ in a temp dir (git archive), so both trees load side by side. */
function extractBase(base) {
  const from = spawnSync('git', ['merge-base', base, 'HEAD'], { cwd: root, encoding: 'utf8' }).stdout.trim();
  if (!from) throw new Error(`no common commit with ${base}`);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ultraton-perf-'));
  const tar = path.join(dir, 'src.tar');
  spawnSync('git', ['archive', '--format=tar', '-o', tar, from, 'src'], { cwd: root });
  spawnSync('tar', ['-xf', 'src.tar'], { cwd: dir }); // relative: GNU tar reads 'C:' in a path as a host
  fs.writeFileSync(path.join(dir, 'package.json'), '{"type":"module"}\n');
  return dir;
}

const load = (dir, file) => import(pathToFileURL(path.join(dir, file)).href);

/** Times `n` calls of a thunk; sync or async, decided once. */
async function timer(thunk) {
  const first = thunk();
  if (first && typeof first.then === 'function') {
    await first;
    return async (n) => { const t = performance.now(); for (let i = 0; i < n; i++) await thunk(); return (performance.now() - t) / n * 1e6; };
  }
  return async (n) => { const t = performance.now(); for (let i = 0; i < n; i++) thunk(); return (performance.now() - t) / n * 1e6; };
}

async function measure(a, b, rounds) {
  let n = 1;
  while (n < 1 << 24 && (await a(n)) * n / 1e6 < MIN_BATCH_MS) n *= 2;
  await a(n); await b(n); // warm-up
  const A = [], B = [];
  for (let r = 0; r < rounds; r++) {
    if (r % 2) { B.push(await b(n)); A.push(await a(n)); } else { A.push(await a(n)); B.push(await b(n)); }
  }
  const [ma, mb] = [median(A), median(B)];
  return { base: ma, now: mb, delta: mb / ma - 1, noise: Math.max(spread(A), spread(B)) };
}

const flag = (name, fallback) => { const at = process.argv.indexOf(name); return at === -1 ? fallback : Number(process.argv[at + 1]); };
const fmt = (ns) => (ns >= 1000 ? `${(ns / 1000).toFixed(2)} us` : `${ns.toFixed(0)} ns`);

async function main() {
  if (process.argv.includes('--check')) {
    for (const c of CASES) { const t = c.run(await load(root, c.file), (f) => load(root, f)); await t(); console.log(`ok  ${c.name}`); }
    return;
  }
  const base = process.argv[2];
  if (!base || base.startsWith('--')) {
    console.error('Usage: node scripts/perf-compare.mjs <base-ref> [--all] [--threshold 10] [--rounds 15] | --check');
    process.exit(2);
  }
  const threshold = flag('--threshold', 10) / 100;
  const rounds = flag('--rounds', 15);
  const minNs = flag('--min-ns', 2);
  const touched = new Set(touchedFiles(base));
  const chosen = CASES.filter((c) => process.argv.includes('--all') || touched.has(c.file));
  const skipped = [...touched].filter((file) => file.startsWith('src/') && !CASES.some((c) => c.file === file));
  if (skipped.length) console.log(`No perf case for: ${skipped.join(', ')} (add one to scripts/perf/cases.mjs).\n`);
  if (!chosen.length) return console.log('No case to run: no touched file has one.');
  const dir = extractBase(base);
  let regressed = 0;
  try {
    for (const c of chosen) {
      let a, b;
      try { a = await timer(c.run(await load(dir, c.file), (f) => load(dir, f))); } catch { console.log(`${c.name}: not on the base (new), skipped`); continue; }
      b = await timer(c.run(await load(root, c.file), (f) => load(root, f)));
      const r = await measure(a, b, rounds);
      const slower = r.delta > threshold && r.delta > 2 * r.noise;
      const bad = slower && r.now - r.base >= minNs;
      if (bad) regressed++;
      console.log(`${bad ? 'SLOWER' : 'ok    '} ${c.name}: ${fmt(r.base)} -> ${fmt(r.now)} (${r.delta >= 0 ? '+' : ''}${(r.delta * 100).toFixed(1)} %, noise ${(r.noise * 100).toFixed(1)} %)${slower && !bad ? ` under the ${minNs} ns floor` : ''}`);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  if (regressed) { console.error(`\n${regressed} case(s) slower than ${threshold * 100} %.`); process.exit(1); }
  console.log(`\nNo case slower than ${threshold * 100} %.`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await main();
