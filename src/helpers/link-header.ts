// tchar of RFC 9110 5.6.2: what a parameter name or an unquoted value is made of.
const TOKEN_CHARS = "!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const isToken = (char: string | undefined): boolean => char !== undefined && TOKEN_CHARS.includes(char);

type SkipMode = 'plain' | 'quoted' | 'bracketed';
interface LinkParams { rel: string | undefined; anchored: boolean }

/** RFC 8288 3.3: a second rel parameter is ignored. */
function record(found: LinkParams, [name, value]: [string, string]): void {
    if (name === 'rel' && found.rel === undefined) found.rel = value;
    if (name === 'anchor') found.anchored = true;
}

const isNextRel = ({ rel, anchored }: LinkParams): boolean =>
    !anchored && rel !== undefined && rel.toLowerCase().replaceAll('\t', ' ').split(' ').includes('next');

/** One linear pass over a `Link` header: `i` is where it stands, the methods read what is there and move it on. */
class LinkScanner {
    i = 0;
    readonly value: string;

    constructor(value: string) {
        this.value = value;
    }

    get done(): boolean {
        return this.i >= this.value.length;
    }

    /** At the end of the current link: the end of the header or the ',' that starts the next one. */
    get atLinkEnd(): boolean {
        return this.done || this.value[this.i] === ',';
    }

    skipSpace(): void {
        while (this.value[this.i] === ' ' || this.value[this.i] === '\t') this.i++;
    }

    readToken(): string {
        const start = this.i;
        while (isToken(this.value[this.i])) this.i++;
        return this.value.slice(start, this.i);
    }

    /** The character of a quoted string at `i`, past a backslash if there is one. */
    #quotedChar(): string {
        if (this.value[this.i] === '\\') this.i++;
        return this.value[this.i] ?? '';
    }

    /** The quoted string whose opening quote is at `i`, or `null` when it never closes. */
    readQuoted(): string | null {
        const parts: string[] = [];
        for (this.i++; this.i < this.value.length && this.value[this.i] !== '"'; this.i++) parts.push(this.#quotedChar());
        if (this.done) return null;
        this.i++;
        return parts.join('');
    }

    /** What follows a parameter name: '' with no '=', else a token or a quoted string; `null` when a quote never closes. */
    #readParamValue(): string | null {
        if (this.value[this.i] !== '=') return '';
        this.i++;
        this.skipSpace();
        return this.value[this.i] === '"' ? this.readQuoted() : this.readToken();
    }

    /** One `; name=value`, from the ';': `undefined` when the link ends there (a trailing ';'), `null` when malformed. */
    #readParam(): [string, string] | null | undefined {
        this.i++;
        this.skipSpace();
        if (this.atLinkEnd) return undefined;
        const name = this.readToken().toLowerCase();
        if (name === '') return null;
        this.skipSpace();
        const value = this.#readParamValue();
        return value === null ? null : [name, value];
    }

    /** The `;` parameters up to the end of the link: its first `rel` and whether it has an `anchor`; `null` when malformed. */
    #readParams(): LinkParams | null {
        const found: LinkParams = { rel: undefined, anchored: false };
        for (;;) {
            this.skipSpace();
            if (this.atLinkEnd) return found;
            if (this.value[this.i] !== ';') return null;
            const param = this.#readParam();
            if (param === undefined) return found;
            if (param === null) return null;
            record(found, param);
        }
    }

    /** The `<target>` at `i`, trimmed, or `null` when it is not one. */
    #readTarget(): string | null {
        if (this.value[this.i] !== '<') return null;
        const end = this.value.indexOf('>', this.i + 1);
        if (end === -1) return null;
        const target = this.value.slice(this.i + 1, end).trim();
        this.i = end + 1;
        return target;
    }

    /** One link from `<`: its target when it is this page's next, `undefined` when it is not, `null` when malformed. */
    #readLink(): string | undefined | null {
        const target = this.#readTarget();
        if (target === null) return null;
        const params = this.#readParams();
        if (params === null) return null;
        return isNextRel(params) ? target : undefined;
    }

    #inQuotes(char: string | undefined): SkipMode {
        if (char === '\\') {
            this.i++;
            return 'quoted';
        }
        return char === '"' ? 'plain' : 'quoted';
    }

    #skipStep(mode: SkipMode, char: string | undefined): SkipMode {
        if (mode === 'quoted') return this.#inQuotes(char);
        if (mode === 'bracketed') return char === '>' ? 'plain' : 'bracketed';
        if (char === '"') return 'quoted';
        return char === '<' ? 'bracketed' : 'plain';
    }

    /** Moves to the next ',' outside quotes and `<>`, past the rest of a malformed link. */
    #skipLink(): void {
        let mode: SkipMode = 'plain';
        for (; this.i < this.value.length; this.i++) {
            const char = this.value[this.i];
            if (mode === 'plain' && char === ',') return;
            mode = this.#skipStep(mode, char);
        }
    }

    /** One entry of the header: the target when it is this page's next, `undefined` otherwise (a malformed one is skipped past). */
    readEntry(): string | undefined {
        this.skipSpace();
        if (this.done) return undefined;
        if (this.value[this.i] === ',') {
            this.i++;
            return undefined;
        }
        const link = this.#readLink();
        if (link === null) this.#skipLink();
        return link ?? undefined;
    }
}

/**
 * The target of the first link whose `rel` holds `next` in a `Link` header (RFC 8288), as written (it may be relative),
 * or `undefined`. The header comes from the server, so it is read in one linear scan with no regex. A malformed link
 * is skipped up to the next ',' and the scan goes on, so it never hides a later `rel="next"`. A link with an `anchor`
 * is about another resource, not this page, and is ignored.
 */
export function nextLink(header: string | string[] | undefined): string | undefined {
    const value = Array.isArray(header) ? header.join(', ') : header;
    if (typeof value !== 'string') return undefined;
    const scan = new LinkScanner(value);
    while (!scan.done) {
        const target = scan.readEntry();
        if (target !== undefined) return target;
    }
    return undefined;
}
