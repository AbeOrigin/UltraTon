// Code health (the owner, 2026-12-06): every function in the user-facing code has cyclomatic complexity <= 6 and nests at most 1 level, guard
// clauses apart. User-facing = src/, the demo clients (demo/ except the *server* files) and the site (docs/js); tests, scripts,
// compat/ and the demo servers are not measured. `npm run health` lists what is over, worst files first (`--top N`, `--json`); `npm run health:gate -- <base>`
// is the merge gate (health-gate.mjs). TypeScript 7 has no JavaScript API, so the parser is the aliased `typescript-api` (5.x).
// Complexity = 1 + each `if` (and `else if`), `?:`, `&&`, `||`, `??`, loop, `catch` and `case` with a test. Not counted: `?.`,
// default parameters, `&&=`/`||=`/`??=`, `default`. Nested functions are measured on their own, not in their parent.
// Nesting = the deepest chain of loops, `catch`, `switch` and `if`s that are neither an `else if` nor a guard. A guard is an
// `if` with no else that only leaves (return, continue, break, throw): it adds no level, so the rule pushes toward guards.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import ts from 'typescript-api';

export const LIMITS = { complexity: 6, nesting: 1 };

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const K = ts.SyntaxKind;
const FUNCTIONS = new Set([K.FunctionDeclaration, K.FunctionExpression, K.ArrowFunction, K.MethodDeclaration, K.Constructor, K.GetAccessor, K.SetAccessor]);
const LOOPS = new Set([K.ForStatement, K.ForInStatement, K.ForOfStatement, K.WhileStatement, K.DoStatement]);
const EXITS = new Set([K.ReturnStatement, K.ContinueStatement, K.BreakStatement, K.ThrowStatement]);
const BRANCHING = new Set([K.IfStatement, K.SwitchStatement, K.TryStatement, ...LOOPS]);
const LOGICAL = new Set([K.AmpersandAmpersandToken, K.BarBarToken, K.QuestionQuestionToken]);

function isGuard(node) {
  if (node.elseStatement) return false;
  const body = node.thenStatement;
  if (EXITS.has(body.kind)) return true;
  if (body.kind !== K.Block) return false;
  const last = body.statements.at(-1);
  return !!last && EXITS.has(last.kind) && body.statements.every((one) => !BRANCHING.has(one.kind));
}

const isElseIf = (node) => node.parent?.kind === K.IfStatement && node.parent.elseStatement === node;

/** Cyclomatic complexity and deepest nesting of one function (its body, without the functions inside it). */
export function shapeOf(fn) {
  let complexity = 1;
  let deepest = 0;
  const walk = (node, depth) => {
    if (FUNCTIONS.has(node.kind)) return;
    let inner = depth;
    if (node.kind === K.IfStatement) {
      complexity++;
      if (!isElseIf(node) && !isGuard(node)) inner++;
    } else if (node.kind === K.ConditionalExpression) complexity++;
    else if (node.kind === K.BinaryExpression && LOGICAL.has(node.operatorToken.kind)) complexity++;
    else if (node.kind === K.CaseClause) complexity++;
    else if (LOOPS.has(node.kind) || node.kind === K.CatchClause) { complexity++; inner++; }
    else if (node.kind === K.SwitchStatement) inner++;
    deepest = Math.max(deepest, inner);
    ts.forEachChild(node, (child) => walk(child, inner));
  };
  ts.forEachChild(fn, (child) => walk(child, 0));
  return { complexity, nesting: deepest };
}

function nameOf(node) {
  if (node.kind === K.Constructor) return 'constructor';
  const own = node.name ?? node.parent?.name;
  return own ? own.getText() : '(anonymous)';
}

/** Every function of one file with its line, complexity and nesting. */
export function analyze(text, file = 'file.ts') {
  const source = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, file.endsWith('.js') ? ts.ScriptKind.JS : ts.ScriptKind.TS);
  const found = [];
  const visit = (node) => {
    if (FUNCTIONS.has(node.kind) && node.body) {
      const line = source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1;
      found.push({ name: nameOf(node), line, ...shapeOf(node) });
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  return found;
}

/** The functions over a limit, worst first. */
export const overLimit = (functions) =>
  functions.filter((fn) => fn.complexity > LIMITS.complexity || fn.nesting > LIMITS.nesting)
    .sort((a, b) => b.complexity - a.complexity || b.nesting - a.nesting);

const MEASURED = /^(src\/.+\.ts|demo\/(?!.*server)[^/]+\.ts|docs\/js\/.+\.js)$/;

/** Whether a repo-relative path (forward slashes) is user-facing code that the rules measure. */
export const isMeasured = (file) => MEASURED.test(file) && !file.endsWith('.d.ts');

/** Every measured file of the repo, as repo-relative paths. */
export function measuredFiles() {
  return ['src', 'demo', 'docs/js'].flatMap((dir) => fs.readdirSync(path.join(root, dir), { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile())
    .map((entry) => path.relative(root, path.join(entry.parentPath, entry.name)).replaceAll('\\', '/')))
    .filter(isMeasured).sort();
}

const report = (file) => ({ file, bad: overLimit(analyze(fs.readFileSync(path.join(root, file), 'utf8'), file)) });

function main() {
  const json = process.argv.includes('--json');
  const at = process.argv.indexOf('--top');
  const top = at === -1 ? 10 : Number(process.argv[at + 1]);
  const files = measuredFiles().map(report);
  const dirty = files.filter((one) => one.bad.length).sort((a, b) => b.bad.length - a.bad.length);
  if (json) return console.log(JSON.stringify(dirty, null, 2));
  const total = dirty.reduce((sum, one) => sum + one.bad.length, 0);
  console.log(`${files.length - dirty.length} of ${files.length} files within limits (complexity <= ${LIMITS.complexity}, nesting <= ${LIMITS.nesting}); ${total} functions over, in ${dirty.length} files.`);
  for (const one of dirty.slice(0, top)) {
    console.log(`\n${one.file}: ${one.bad.length} over`);
    for (const fn of one.bad.slice(0, 5)) console.log(`  ${fn.name} (line ${fn.line}): complexity ${fn.complexity}, nesting ${fn.nesting}`);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main();
