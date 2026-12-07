import { describe, it, type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
// @ts-expect-error: a plain .mjs script, no declarations.
import { failingFiles } from '../scripts/health-gate.mjs';

const CLEAN = 'export function ok(a: number) { if (!a) return 0; return a; }\n';
const BAD = 'export function bad(a: number) { return a && a && a && a && a && a && a && a; }\n';

/** A throwaway git repo with one clean src/a.ts committed on `main`, then switched to a branch. */
function repo(t: TestContext) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ultraton-gate-'));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const git = (...args: string[]) => spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'commit.gpgsign=false', ...args], { cwd: dir, encoding: 'utf8' });
    git('init', '-q', '-b', 'main');
    fs.mkdirSync(path.join(dir, 'src'));
    fs.writeFileSync(path.join(dir, 'src', 'a.ts'), CLEAN);
    git('add', '.');
    git('commit', '-q', '-m', 'base');
    git('checkout', '-q', '-b', 'branch');
    return { dir, git };
}

describe('code-health gate (scripts/health-gate.mjs)', () => {
    it('passes when nothing measured was touched', (t) => {
        const { dir } = repo(t);
        assert.deepEqual(failingFiles('main', dir), []);
    });

    it('fails a new file with a function over the limits, and passes a clean one', (t) => {
        const { dir } = repo(t);
        fs.writeFileSync(path.join(dir, 'src', 'b.ts'), CLEAN);
        assert.deepEqual(failingFiles('main', dir), []);
        fs.writeFileSync(path.join(dir, 'src', 'c.ts'), BAD);
        assert.deepEqual(failingFiles('main', dir).map((one: { file: string }) => one.file), ['src/c.ts']);
    });

    it('fails a new function added to a file that was clean, committed or not', (t) => {
        const { dir, git } = repo(t);
        fs.appendFileSync(path.join(dir, 'src', 'a.ts'), BAD);
        assert.equal(failingFiles('main', dir).length, 1);
        git('commit', '-q', '-am', 'worse');
        assert.equal(failingFiles('main', dir).length, 1);
    });

    it('ignores what is not user-facing code', (t) => {
        const { dir } = repo(t);
        fs.mkdirSync(path.join(dir, 'demo'));
        fs.writeFileSync(path.join(dir, 'demo', 'server.ts'), BAD);
        fs.mkdirSync(path.join(dir, '__tests__'));
        fs.writeFileSync(path.join(dir, '__tests__', 'x.test.ts'), BAD);
        assert.deepEqual(failingFiles('main', dir), []);
    });
});
