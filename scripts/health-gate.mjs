// The code-health gate (the owner, 2026-12-06): every file a branch touches leaves with no function over the limits of
// code-health.mjs, so a "surgical" patch can't leave a function over, and a new file or a new function that is over fails
// the PR. It measures the user-facing files (see code-health.mjs) changed since the branch left its base (committed or not).
//   node scripts/health-gate.mjs <base-ref>     (npm run health:gate -- origin/main)
// Exit 0: every touched file is within limits. Exit 1: the functions over, per file. Exit 2: bad usage.
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { LIMITS, analyze, isMeasured, overLimit } from './code-health.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const git = (cwd, args) => spawnSync('git', args, { cwd, encoding: 'utf8', maxBuffer: 1 << 26 }).stdout.trim();
const lines = (text) => text.split(/\r?\n/).filter(Boolean);

/** The files changed since the branch left `base`: its commits and the working tree, new files included. */
export function touchedFiles(base, cwd = root) {
  const from = git(cwd, ['merge-base', base, 'HEAD']);
  if (!from) throw new Error(`no common commit with ${base}`);
  const changed = lines(git(cwd, ['diff', '--name-only', '--diff-filter=AMR', from]));
  const untracked = lines(git(cwd, ['ls-files', '--others', '--exclude-standard']));
  return [...new Set([...changed, ...untracked])]
    .filter((file) => isMeasured(file) && fs.existsSync(path.join(cwd, file))).sort();
}

/** The touched files that have a function over the limits, with those functions: new files and new functions included. */
export function failingFiles(base, cwd = root) {
  return touchedFiles(base, cwd)
    .map((file) => ({ file, bad: overLimit(analyze(fs.readFileSync(path.join(cwd, file), 'utf8'), file)) }))
    .filter((one) => one.bad.length);
}

function main() {
  const base = process.argv[2];
  if (!base) {
    console.error('Usage: node scripts/health-gate.mjs <base-ref>');
    process.exit(2);
  }
  const failing = failingFiles(base);
  if (!failing.length) return console.log(`Every file touched since ${base} is within limits (complexity <= ${LIMITS.complexity}, nesting <= ${LIMITS.nesting}).`);
  console.error(`Files touched since ${base} with functions over the limits (complexity <= ${LIMITS.complexity}, nesting <= ${LIMITS.nesting}):`);
  for (const { file, bad } of failing) {
    console.error(`\n${file}`);
    for (const fn of bad) console.error(`  ${fn.name} (line ${fn.line}): complexity ${fn.complexity}, nesting ${fn.nesting}`);
  }
  process.exit(1);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main();
