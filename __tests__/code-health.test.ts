import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
// @ts-expect-error: a plain .mjs script, no declarations.
import { analyze, overLimit } from '../scripts/code-health.mjs';

const shape = (source: string) => {
    const [fn] = analyze(source);
    return `${fn.complexity}/${fn.nesting}`;
};

describe('code health counter (scripts/code-health.mjs)', () => {
    it('counts complexity and nesting as the rules in its header say', () => {
        const cases: Record<string, string> = {
            '1/0': 'function f(a) { return a?.b; }',
            '2/0': 'function f(a, b) { return a ?? b; }',
            '2/0 guard': 'function f(a) { if (!a) return 1; return 2; }',
            '2/0 guard block': 'function f(a) { if (!a) { log(); return 1; } return 2; }',
            '2/1': 'function f(a) { if (a) { x(); } }',
            '3/2': 'function f(a, b) { if (a) { if (b) { x(); } } }',
            '3/1 else if': 'function f(a) { if (a) { x(); } else if (a > 1) { y(); } else { z(); } }',
            '3/1 switch': 'function f(a) { switch (a) { case 1: return 1; case 2: return 2; default: return 3; } }',
            '3/1 loop and guard': 'function f(a) { for (const x of a) { if (!x) continue; y(x); } }',
            '3/1 catch': 'function f() { try { a() && b(); } catch { c(); } }',
            '2/0 ternary': 'function f(a) { return a ? 1 : 2; }',
        };
        for (const [expected, source] of Object.entries(cases)) assert.equal(shape(source), expected.split(' ')[0], expected);
    });

    it('measures a nested function on its own', () => {
        const [outer, inner] = analyze('function f(a) { return () => (a ? 1 : 2); }');
        assert.deepEqual([outer.complexity, inner.complexity], [1, 2]);
    });

    it('flags a function over complexity 6 or nesting 1, and only that', () => {
        const seven = 'function f(a) { return ' + Array.from({ length: 6 }, (_, i) => `a${i}`).join(' && ') + ' && a; }';
        const six = 'function f(a) { return a && a && a && a && a; }';
        const deep = 'function f(a, b) { if (a) { if (b) { x(); } } }';
        assert.equal(overLimit(analyze(seven)).length, 1);
        assert.equal(overLimit(analyze(six)).length, 0);
        assert.equal(overLimit(analyze(deep)).length, 1);
    });
});
