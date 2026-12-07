// The code-health page: `npm run health:report` writes health-report/index.html (gitignored) and opens it. Totals, each folder
// and every file with the functions over the limits of code-health.mjs. `--no-open` only writes it.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { LIMITS, analyze, measuredFiles, overLimit } from './code-health.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const esc = (text) => String(text).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]);

/** Per file: how many functions it has and which are over the limits. */
export function collect() {
  return measuredFiles().map((file) => {
    const all = analyze(fs.readFileSync(path.join(root, file), 'utf8'), file);
    return { file, folder: path.posix.dirname(file), total: all.length, bad: overLimit(all) };
  });
}

const share = (part, whole) => (whole ? Math.round((100 * part) / whole) : 100);

export function render(files, when = new Date()) {
  const total = files.reduce((sum, one) => sum + one.total, 0);
  const over = files.reduce((sum, one) => sum + one.bad.length, 0);
  const clean = files.filter((one) => !one.bad.length).length;
  const folders = Map.groupBy(files, (one) => one.folder);
  const tile = (value, label) => `<div class="tile"><b>${value}</b><span>${label}</span></div>`;
  const folderRows = [...folders].map(([folder, list]) => {
    const bad = list.reduce((sum, one) => sum + one.bad.length, 0);
    const count = list.reduce((sum, one) => sum + one.total, 0);
    return `<tr><td>${esc(folder)}</td><td>${list.length}</td><td>${count}</td><td>${bad}</td>` +
      `<td><div class="bar"><i style="width:${share(count - bad, count)}%"></i></div></td></tr>`;
  }).join('');
  const fileRows = [...files].sort((a, b) => b.bad.length - a.bad.length || a.file.localeCompare(b.file)).map((one) => {
    const list = one.bad.map((fn) => `<li>${esc(fn.name)} <small>line ${fn.line}</small> <em>complexity ${fn.complexity}, nesting ${fn.nesting}</em></li>`).join('');
    const body = one.bad.length ? `<details><summary>${esc(one.file)} <strong>${one.bad.length} over</strong></summary><ul>${list}</ul></details>` : `<div class="ok">${esc(one.file)} <strong>within limits</strong></div>`;
    return `<li>${body}</li>`;
  }).join('');
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>UltraTon code health</title>
<style>
:root{color-scheme:light dark;--bg:#fafafa;--fg:#1c1c1e;--mut:#6b6b70;--line:#d8d8dc;--ok:#1a7f45;--bad:#b3261e;--bar:#1a7f45}
@media(prefers-color-scheme:dark){:root{--bg:#161618;--fg:#ececf0;--mut:#9a9aa2;--line:#323236;--ok:#4cc38a;--bad:#ff8a80;--bar:#4cc38a}}
body{font:15px/1.5 system-ui,sans-serif;background:var(--bg);color:var(--fg);max-width:60rem;margin:2rem auto;padding:0 1rem}
h1{font-size:1.5rem;margin:0}.sub{color:var(--mut);margin:.25rem 0 1.5rem}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(10rem,1fr));gap:.75rem;margin-bottom:2rem}
.tile{border:1px solid var(--line);border-radius:.5rem;padding:.75rem 1rem}.tile b{display:block;font-size:1.6rem}.tile span{color:var(--mut)}
h2{font-size:1.1rem;margin:2rem 0 .5rem}table{border-collapse:collapse;width:100%}
th,td{text-align:left;padding:.35rem .5rem;border-bottom:1px solid var(--line)}th{color:var(--mut);font-weight:600}
.bar{background:var(--line);border-radius:3px;height:.6rem;min-width:6rem}.bar i{display:block;height:100%;background:var(--bar);border-radius:3px}
ul.files{list-style:none;padding:0}ul.files>li{border-bottom:1px solid var(--line);padding:.35rem 0}
summary{cursor:pointer}summary strong{color:var(--bad);margin-left:.5rem}.ok strong{color:var(--ok);margin-left:.5rem}
details ul{margin:.4rem 0 .2rem 1.2rem}small,em{color:var(--mut)}em{margin-left:.5rem;font-style:normal}
</style></head><body>
<h1>UltraTon code health</h1>
<p class="sub">Every function at complexity ${LIMITS.complexity} or less and nesting ${LIMITS.nesting} or less, guard clauses apart. Generated ${esc(when.toISOString().slice(0, 16).replace('T', ' '))} UTC by <code>npm run health:report</code>.</p>
<div class="tiles">${tile(`${clean} / ${files.length}`, 'files within limits')}${tile(`${total - over} / ${total}`, 'functions within limits')}${tile(over, 'functions over')}${tile(`${share(total - over, total)}%`, 'of functions healthy')}</div>
<h2>Folders</h2>
<table><tr><th>Folder</th><th>Files</th><th>Functions</th><th>Over</th><th>Healthy</th></tr>${folderRows}</table>
<h2>Files, worst first</h2>
<ul class="files">${fileRows}</ul>
</body></html>
`;
}

function open(file) {
  // explorer.exe opens a file in its default app with no shell in between (cmd /c start would parse the path).
  const cmd = process.platform === 'win32' ? 'explorer.exe' : process.platform === 'darwin' ? 'open' : 'xdg-open';
  spawn(cmd, [file], { detached: true, stdio: 'ignore' }).unref();
}

function main() {
  const out = path.join(root, 'health-report', 'index.html');
  fs.mkdirSync(path.dirname(out), { recursive: true });
  fs.writeFileSync(out, render(collect()));
  console.log(`Wrote ${path.relative(root, out)}.`);
  if (!process.argv.includes('--no-open')) open(out);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main();
