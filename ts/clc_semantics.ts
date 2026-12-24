// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: Apache-2.0

// CLC-v1 Capability Language Core - TypeScript implementation.
//
// Cross-language validation of the CLC-v1 authorization semantics under the
// same stewardship as the Go reference implementation (varwof/register).  It is
// not presented as an independent implementation.  The semantics follow the
// spec text (capability-language-core-v1.md):
//   - §6.2 params representation + input normalization
//   - §6.3 Entails algorithm
//   - §7 intersection rules
//   - §8 constraint evaluation (authorization side)
//   - §9 decision function + §9.3 resolved reason ordering + §9.4 reason codes
//   - §12.1 language revision compatibility
//
// The outward verdict must match the Go and Python implementations exactly on
// the conformance corpus and the shared property cases. Where the reference
// implementations diverge on inputs the corpus does not exercise, this file
// follows the spec, and the divergence is recorded in
// capability/data/_vectors/clc-v1/clc-v1-ambiguities.md.

import { createHash } from 'node:crypto';

export interface Grant {
    id: string;
    params?: Record<string, unknown> | null;
    param_bounds?: Record<string, unknown> | null;
    constraints?: string[];
}
export interface Operation {
    id: string;
    params?: Record<string, unknown> | null;
}

export interface Decision {
    verdict: 'allow' | 'deny' | 'allow_unresolved';
    reason?: string;
    // Unresolved lists recognized-but-unevaluated constraints carried on an
    // allow_unresolved verdict (§8.4 residual-obligation channel, rev
    // CLC-1.3): non-empty means the consumer must evaluate/confirm each
    // constraint before acting, else deny (AAC §6.6).  Empty/absent on deny
    // and on a fully-evaluated allow.  Ordered deterministically
    // (sorted, deduped).
    unresolved?: string[];
}

export interface MatchResult {
    entails: boolean;
    reason?: string;
}

// ContainmentResult is the §13.3 return shape of contains() — the JSON object
// {contains, reason}.  Rev CLC-1.15: the public surface no longer reuses the
// entailment's MatchResult{entails}, so a caller reads the §13.3 field names
// directly and no runner needs a translation layer.  `reason` is empty on
// success and carries the first failing layer's code on failure.
export interface ContainmentResult {
    contains: boolean;
    reason?: string;
}

// A fail-closed evaluation error.  The message is the reason string and MAY
// carry a ": <detail>" diagnostic suffix (§9.4).
export class SemanticsError extends Error {
    constructor(message: string) {
        super(message);
        this.name = 'SemanticsError';
    }
}

// Known constraint types for v1, read from the §8.1 grammar scheme:type[:params]
// (type = the second ':'-delimited segment).  Unknown types fail closed.
// rev CLC-1.3: core recognition is by (scheme,type) PAIR — only
// `varwof/constraint-v1` declares core-recognized types; any other scheme's
// constraint (including e.g. `foo/db-v1:max_rows`) fails closed with
// unknown_constraint.  The type name alone never selects an evaluator.
export const RESERVED_SCHEME = 'varwof/constraint-v1';
export const KNOWN_CONSTRAINT_TYPES = new Set(['max_rows', 'time', 'network']);
// (scheme,type) pairs the v0 core recognizes: only the reserved scheme.
export const RECOGNIZED_CONSTRAINT_IDENTITIES = new Set(
    [...KNOWN_CONSTRAINT_TYPES].map((t) => `${RESERVED_SCHEME}:${t}`),
);

// CLC-v1 §12.1: the language revision this implementation declares.
// (rev CLC-1.3 · 2026-09-12: CLC-1.3 is additive — `allow_unresolved`
// verdict + §9.3 identity/aggregation clarifications — so CLC-1.2/1.1
// inputs still read fine.)
// (rev CLC-1.6 · 2026-09-14: `jcs-sha256` is a real RFC 8785 implementation.
// The material projection digest and `clc-action:` identifier change for
// material containing `&`, `<` or `>`; the decoded params path refuses
// malformed Unicode (lone surrogates / invalid UTF-8) with
// invalid_params_number and counts the §6.2 size in JCS bytes, not a
// deserializer's re-encoding; the raw params size counts the JCS (RFC 8785
// §3.2.2.2) octets of every decoded character — `"`, `\` and the control
// shortcuts escape as two, every other control as `\u00xx` (six), and
// `&`/`<`/`>`/U+2028/U+2029/non-ASCII stay raw — and includes both string
// quotes, so the raw and decoded limits agree; CLC-1.4/1.5 inputs still read.)
// (rev CLC-1.15 · 2026-09-25: corrective — the §6.6 cross-family numeric ×
// enum meet is refused (invalid_params_binding) in either order instead of
// reducing to the filtered enum; ConstraintUnion sorts in UTF-8 byte order
// (§7.1); contains() returns the §13.3 {contains, reason} shape.  Inputs
// without param_bounds are unaffected; CLC-1.14 and earlier inputs still
// read.)
// (rev CLC-1.16 · 2026-09-28: corrective — I-JSON integer bound (§6.2 step 3),
// leading-BOM refusal (step 8), host numeric-carrier normalization (step 9).)
// (rev CLC-1.17 · 2026-10-13: corrective, no verdict change — §6.2 step 3 is
// restated so the I-JSON integer bound is judged on the mathematical value of
// the received token (an exactly-representable value such as 1e100 is refused),
// number identity is the JSON number not its spelling (-0 ≡ 0, 1e3 ≡ 1000), and
// a non-integer token is pinned to its IEEE-754 binary64 value.)
// (rev CLC-1.20 · 2026-12-23: corrective — class-position wildcard is refused
// as unsupported_wildcard before namespace comparison, and the §9 pre-check
// order is pinned across the Python and TypeScript ports.)
export const CLC_REVISION = 'CLC-1.20';
// §6.2 step 4: bounds on the JCS-serialized params form.
export const MAX_PARAMS_SERIALIZED_BYTES = 512;
export const MAX_PARAMS_NESTING = 32;

// Verdicts (rev CLC-1.3: allow_unresolved is the independent verdict for
// recognized-but-unevaluated constraint obligations, §8.4).
export const VERDICT_ALLOW = 'allow';
export const VERDICT_DENY = 'deny';
export const VERDICT_ALLOW_UNRESOLVED = 'allow_unresolved';

// utf8Len returns the UTF-8 octet length of a string.  Section 6.2 measures
// the canonical serialization in octets, never in UTF-16 code units.
function utf8Len(s: string): number {
    return new TextEncoder().encode(s).length;
}

// jcsOctets: JCS (RFC 8785 §3.2.2.2) octet length of one decoded character:
// `"`, `\` and the control shortcuts \b \f \n \r \t escape as two octets, any
// other control character as `\u00xx` (six), and everything else (&, <, >,
// non-ASCII, astral) is emitted raw as its UTF-8 encoding.  The raw-path size
// cap uses this so it agrees with the decoded path.
function jcsOctets(cp: number): number {
    if (cp === 0x22 || cp === 0x5c || (cp >= 0x08 && cp <= 0x0d && cp !== 0x0b)) {
        return 2;
    }
    if (cp < 0x20) {
        return 6;
    }
    return utf8Len(String.fromCharCode(cp));
}

// isPlainObject: value is a JSON object, not an array, not null.
function isPlainObject(v: unknown): v is Record<string, unknown> {
    return v !== null && typeof v === 'object' && !Array.isArray(v);
}

// canonicalReason: stable reason code, everything before the first ':' (§9.4).
export function canonicalReason(reason?: string): string {
    if (!reason) {
        return '';
    }
    const i = reason.indexOf(':');
    return i >= 0 ? reason.slice(0, i) : reason;
}

// `validateCapabilityID` is the Go-acronym spelling; the 1.15 package
// exported `validateCapabilityId`, so keep that spelling as an alias.
export const validateCapabilityId = validateCapabilityID;

export function validateCapabilityID(id?: string | null): void {
    if (!id) {
        throw new SemanticsError('missing_capability_id');
    }
    // Forbidden v1 shapes (§3): bare *, **, {a,b}, [a-z], partial-segment *.
    if (id === '*') {
        throw new SemanticsError('unsupported_wildcard');
    }
    if (id.includes('**')) {
        throw new SemanticsError('unsupported_wildcard');
    }
    if (id.includes('{') || id.includes('}')) {
        throw new SemanticsError('unsupported_wildcard');
    }
    if (id.includes('[') || id.includes(']')) {
        throw new SemanticsError('unsupported_wildcard');
    }
    const parts = id.split(':');
    for (let i = 0; i < parts.length; i++) {
        const p = parts[i];
        if (p.includes('*')) {
            if (p !== '*') {
                throw new SemanticsError('unsupported_wildcard');
            }
            if (i !== parts.length - 1) {
                throw new SemanticsError('unsupported_wildcard');
            }
            // §3: a trailing * needs a non-empty action before it; a bare
            // scheme:* names no class and is a forbidden shape.
            if (parts.length < 3) {
                throw new SemanticsError('unsupported_wildcard');
            }
        }
    }
    // Must have at least scheme:action (§3).
    if (parts.length < 2) {
        throw new SemanticsError('invalid_capability_id');
    }
    // §3 scheme grammar: vendor "/" product "-v" major (rev CLC-1.2).
    // A bare $ anchor also matches before a trailing newline; the
    // (?![\s\S]) end-of-string assertion rejects stray "\n" (audit R13).
    if (!/^[A-Za-z0-9-]+\/[A-Za-z0-9-]+-v[0-9]+$(?![\s\S])/.test(parts[0])) {
        throw new SemanticsError('invalid_capability_id');
    }
}

// validateParams: reject null parameter values (CLC-v1 §5.2) and apply the
// §6.2 step 4 caps to the decoded-object path (§6.2 step 6, rev CLC-1.2):
// the depth cap uses the decoded structure, the size cap a canonical
// (sorted-key, compact) serialization.  Caps resolve before the null check
// (layer order).  The offending key is carried as a ": <detail>" suffix
// (§9.4).
// rejectNonFinite also refuses an integer past the I-JSON bound
// (rev CLC-1.16 §6.2 step 3).  The decoded entry cannot recover the literal the
// sender wrote — JSON.parse has already rounded 9007199254740993 to
// 9007199254740992 — but the magnitude it did produce is still above the bound,
// which is the refusal the raw path would have made.  A genuine fraction below
// the bound is not an integer and still reads.
function rejectNonFinite(value: unknown): void {
    if (typeof value === 'number') {
        if (!Number.isFinite(value)) {
            throw new SemanticsError('invalid_params_number');
        }
        if (Number.isInteger(value) && Math.abs(value) > IJSON_MAX_INTEGER) {
            throw new SemanticsError('invalid_params_number');
        }
    }
    if (Array.isArray(value)) { value.forEach(rejectNonFinite); }
    else if (isPlainObject(value)) { Object.values(value).forEach(rejectNonFinite); }
}

// rejectUnpairedSurrogates: refuse lone UTF-16 surrogates anywhere in a
// decoded params structure (rev CLC-1.6).  A lone surrogate has no UTF-8 form
// and no JCS encoding (RFC 8785 §3.2.2.2); `JSON.stringify` would escape it
// and `TextEncoder` would silently repair it to U+FFFD.  It must produce the
// same stable denial (invalid_params_number) as the raw boundary check, before
// any serialization.
function rejectUnpairedSurrogates(value: unknown): void {
    if (typeof value === 'string') {
        rejectUnpairedSurrogateString(value, '');
        return;
    }
    if (Array.isArray(value)) { value.forEach(rejectUnpairedSurrogates); }
    else if (isPlainObject(value)) {
        for (const k of Object.keys(value)) {
            rejectUnpairedSurrogateString(k, k);
            rejectUnpairedSurrogates(value[k]);
        }
    }
}

function rejectUnpairedSurrogateString(s: string, key: string): void {
    for (let i = 0; i < s.length; i++) {
        const c = s.charCodeAt(i);
        if (c >= 0xd800 && c <= 0xdbff) {
            const next = i + 1 < s.length ? s.charCodeAt(i + 1) : 0;
            if (next < 0xdc00 || next > 0xdfff) {
                throw new SemanticsError(key ? `invalid_params_number: lone surrogate in key ${JSON.stringify(key)}`
                                            : 'invalid_params_number: lone surrogate');
            }
            i++;
            continue;
        }
        if (c >= 0xdc00 && c <= 0xdfff) {
            throw new SemanticsError(key ? `invalid_params_number: lone surrogate in key ${JSON.stringify(key)}`
                                        : 'invalid_params_number: lone surrogate');
        }
    }
}

export function validateParams(params?: Record<string, unknown> | null): void {
    if (params == null) {
        // Absent (null/undefined) is unconstrained.  Note the explicit
        // null-check (not a falsy check): a falsy scalar like 0/""/false is
        // NOT an absent object — it must be rejected as invalid_params_number
        // below, mirroring Python (audit 2026-09-16, R5/F8; previously a
        // falsy scalar slipped through here).
        return;
    }
    if (!isPlainObject(params)) {
        // §6.2: params must be an object; a top-level array or scalar is the
        // same stable denial as unparsable JSON, checked before the caps so
        // all three implementations agree on invalid_params_number.
        throw new SemanticsError('invalid_params_number');
    }
    rejectUnpairedSurrogates(params);
    if (paramsDepth(params, 1) > MAX_PARAMS_NESTING) {
        throw new SemanticsError('invalid_params_size');
    }
    if (utf8Len(canonicalStringify(params)) > MAX_PARAMS_SERIALIZED_BYTES) {
        throw new SemanticsError('invalid_params_size');
    }
    for (const [k, v] of Object.entries(params)) {
        if (v === null) {
            throw new SemanticsError(`invalid_params_null: ${k}`);
        }
        rejectNonFinite(v);
    }
}

// paramsDepth: nesting depth of a decoded params value, counting objects and
// arrays with the params object as level 1 (§6.2 step 4).
function paramsDepth(v: unknown, depth: number): number {
    let max = depth;
    if (Array.isArray(v)) {
        for (const c of v) {
            max = Math.max(max, paramsDepth(c, depth + 1));
        }
    } else if (isPlainObject(v)) {
        for (const c of Object.values(v)) {
            max = Math.max(max, paramsDepth(c, depth + 1));
        }
    }
    return max;
}

// Significant decimal digits of a numeric literal (§6.2 step 3: > 17 rejects).
export function significantDigits(lit: string): number {
    let s = lit;
    const e = s.search(/[eE]/);
    if (e >= 0) {
        s = s.slice(0, e);
    }
    if (s.startsWith('-')) {
        s = s.slice(1);
    }
    s = s.replace('.', '');
    s = s.replace(/^0+/, '');
    s = s.replace(/0+$/, '');
    return s.length;
}

const NUMERIC_LITERAL_RE = /^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?$/;

// IJSON_MAX_INTEGER is the largest integer magnitude binary64 represents
// exactly (2^53 - 1).  I-JSON [RFC7493] §2.2 names this range as interoperable.
const IJSON_MAX_INTEGER = 9007199254740991n;

// NUMBER_LITERAL_PARTS_RE is NUMERIC_LITERAL_RE with the parts captured, so the
// I-JSON bound below can read a literal's exact decimal text.
const NUMBER_LITERAL_PARTS_RE =
    /^(-?)(0|[1-9][0-9]*)(?:\.([0-9]+))?(?:[eE]([+-]?[0-9]+))?$/;

// exceedsIJSONIntegerBound reports whether lit is an integer-valued JSON number
// whose magnitude exceeds 2^53 - 1.  Such a value has no exact binary64
// representation, so accepting it would round the operand and decide `op <= grant`
// on a value the sender never wrote.  The literal is read as exact decimal text —
// this host has only binary64 numbers, so the arithmetic runs in BigInt — and a
// value written with a fraction or an exponent ("1.0", "9.007199254740993e15")
// is still recognized as integer-valued.
function exceedsIJSONIntegerBound(lit: string): boolean {
    const m = NUMBER_LITERAL_PARTS_RE.exec(lit);
    if (m === null) {
        return false;
    }
    // value = ±digits × 10^scale, the fraction folded into the exponent.
    const frac = m[3] === undefined ? '' : m[3];
    const scale = (m[4] === undefined ? 0 : parseInt(m[4], 10)) - frac.length;
    const digits = (m[2] + frac).replace(/^0+(?=[0-9])/, '');

    if (scale >= 0) {
        // An integer.  |value| ≥ 10^scale, and 10^16 already passes the limit, so
        // a large scale is decided without exponentiating — that also keeps a
        // pathological "1e999999999" cheap instead of building a giant BigInt.
        if (BigInt(digits) === 0n) {
            return false;
        }
        return scale >= 16 || BigInt(digits) * 10n ** BigInt(scale) > IJSON_MAX_INTEGER;
    }
    // A negative scale is integer-valued only when the dropped tail is all zeros:
    // "2.0" is the integer 2, "1.5" is not an integer at all.
    const drop = -scale;
    if (drop >= digits.length) {
        return false;
    }
    if (!/^0+$/.test(digits.slice(digits.length - drop))) {
        return false;
    }
    return BigInt(digits.slice(0, digits.length - drop)) > IJSON_MAX_INTEGER;
}

// checkParamsNumber rejects non-finite, out-of-I-JSON-range or over-precision
// numeric params (§6.2 step 3).
function checkParamsNumber(lit: string): void {
    if (!NUMERIC_LITERAL_RE.test(lit)) {
        throw new SemanticsError(`invalid_params_number: ${lit}`);
    }
    const f = parseFloat(lit);
    if (!Number.isFinite(f)) {
        throw new SemanticsError(`invalid_params_number: ${lit}`);
    }
    if (exceedsIJSONIntegerBound(lit)) {
        throw new SemanticsError(`invalid_params_number: ${lit}`);
    }
    if (significantDigits(lit) > 17) {
        throw new SemanticsError(`invalid_params_number: ${lit}`);
    }
}

// validateRawParams validates the raw JSON text of an operation's params
// object at the input boundary (§6.2, §9.3 layer 2), before any layer runs.
// Unlike a decoded object, the raw text preserves duplicate keys, number
// literals, nesting depth and serialized size.  Rejections follow §6.2 order:
// size/depth first (returned as invalid_params_size), then duplicate keys,
// then number shape; malformed input and a non-object params value fall into
// invalid_params_number.  The parsed value is returned for the caller.
// Two-pass scan.  §6.2 item 5 fixes the order of the input-boundary checks:
// size/depth (4) → duplicate keys (2) → number shape (3).  A single pass threw
// duplicate-key / bad-number errors from inside the parser, so for a payload
// that was *both* over-limit and duplicate/bad-number the reported code was the
// reverse of the spec.  Pass 1 computes size and depth only; pass 2 enforces the
// rest.  Depth is still checked inline (it is part of check 4).
function scanRawParams(raw: string, strict: boolean): { value: unknown; compact: number; depth: number } {
    // §6.2 step 8: a leading UTF-8 BOM is refused.  RFC 8259 §8.1 lets a
    // recipient ignore it; CLC MUST NOT, because this host's String.trim()
    // lists U+FEFF among its whitespace characters and would drop it silently —
    // the ECMAScript-trim divergence this step closes.  The check sits on the
    // untrimmed text and runs on both passes, ahead of the size and depth caps:
    // a BOM makes the text not an object whatever its length, so it outranks
    // invalid_params_size the way the other two ports already report it.
    if (raw.charCodeAt(0) === 0xfeff) {
        throw new SemanticsError('invalid_params_number');
    }
    let t = raw.trim();
    if (t === '' || !t.startsWith('{')) {
        throw new SemanticsError('invalid_params_number');
    }

    let i = 0;
    let depth = 0;
    let compact = 0;

    const skipWs = (): void => {
        while (i < t.length && (t[i] === ' ' || t[i] === '\t' || t[i] === '\n' || t[i] === '\r')) {
            i++;
        }
    };

    const fail = (): never => {
        throw new SemanticsError('invalid_params_number');
    };

    const parseString = (): string => {
        // Caller positioned on the opening '"'.
        let out = '';
        i++; // opening quote
        compact += 2; // the surrounding quotes are two serialized octets each
        while (i < t.length) {
            const ch = t[i];
            if (ch === '"') {
                i++;
                return out;
            }
            if (ch === '\\') {
                // Compact accounting keeps duplicate keys visible (the size
                // rule runs before the duplicate-key check, §6.2 item 5) and
                // counts octets: a \uXXXX escape contributes the UTF-8 octet
                // length of the decoded character, other escapes stay escaped
                // as JCS requires for control characters.
                const escStart = i;
                const next = t[i + 1] ?? '';
                switch (next) {
                    case '"': out += '"'; break;
                    case '\\': out += '\\'; break;
                    case '/': out += '/'; break;
                    case 'b': out += '\b'; break;
                    case 'f': out += '\f'; break;
                    case 'n': out += '\n'; break;
                    case 'r': out += '\r'; break;
                    case 't': out += '\t'; break;
                    case 'u': {
                        const hex = t.slice(i + 2, i + 6);
                        if (!/^[0-9a-fA-F]{4}$/.test(hex)) {
                            fail();
                        }
                        const hi = parseInt(hex, 16);
                        if (hi >= 0xd800 && hi <= 0xdbff) {
                            // A high surrogate must be followed by a low
                            // surrogate escape: the pair is one character, and
                            // a lone surrogate cannot be encoded (RFC 8785).
                            const loHex = t.slice(i + 8, i + 12);
                            if (t[i + 6] !== '\\' || (t[i + 7] ?? '') !== 'u' ||
                                !/^[0-9a-fA-F]{4}$/.test(loHex)) {
                                fail();
                            }
                            const lo = parseInt(loHex, 16);
                            if (lo < 0xdc00 || lo > 0xdfff) {
                                fail();
                            }
                            out += String.fromCharCode(hi, lo);
                            compact += 4; // the astral character: four UTF-8 octets
                            i += 12;
                            continue;
                        }
                        if (hi >= 0xdc00 && hi <= 0xdfff) {
                            fail(); // lone low surrogate
                        }
                        out += String.fromCharCode(hi);
                        compact += jcsOctets(hi);
                        i += 6;
                        continue;
                    }
                    default: fail();
                }
                const decodedChar = out.slice(-1);
                compact += jcsOctets(decodedChar.charCodeAt(0));
                i += 2;
                continue;
            }
            // A literal character is measured by Unicode scalar value, not
            // by UTF-16 code unit: an astral character is one scalar of four
            // UTF-8 octets, and counting its two halves would double the
            // count.  A control character or a lone surrogate is not text
            // JSON can carry unescaped, and Go and Python refuse both.
            const cp = t.codePointAt(i)!;
            if (cp < 0x20 || (cp >= 0xd800 && cp <= 0xdfff)) {
                fail();
            }
            const scalar = String.fromCodePoint(cp);
            out += scalar;
            compact += utf8Len(scalar);
            i += scalar.length;
        }
        throw new SemanticsError('invalid_params_number');
    };

    const parseValue = (): unknown => {
        skipWs();
        if (i >= t.length) {
            fail();
        }
        const ch = t[i];
        if (ch === '{') {
            depth += 1;
            if (depth > MAX_PARAMS_NESTING) {
                throw new SemanticsError('invalid_params_size');
            }
            compact += 1;
            i++;
            const obj: Record<string, unknown> = {};
            const seen = new Set<string>();
            skipWs();
            if (t[i] === '}') {
                compact += 1;
                i++;
                return obj;
            }
            while (true) {
                skipWs();
                if (i >= t.length) {
                    fail();
                }
                if (t[i] !== '"') {
                    fail();
                }
                const key = parseString();
                compact += 1; // ':'
                skipWs();
                if (t[i] !== ':') {
                    fail();
                }
                i++;
                if (seen.has(key) && strict) {
                    throw new SemanticsError("invalid_params_duplicate_key: " + JSON.stringify(key));
                }
                seen.add(key);
                obj[key] = parseValue();
                skipWs();
                if (t[i] === ',') {
                    compact += 1;
                    i++;
                    continue;
                }
                if (t[i] === '}') {
                    compact += 1;
                    i++;
                    break;
                }
                fail();
            }
            return obj;
        }
        if (ch === '[') {
            depth += 1;
            if (depth > MAX_PARAMS_NESTING) {
                throw new SemanticsError('invalid_params_size');
            }
            compact += 1;
            i++;
            const arr: unknown[] = [];
            skipWs();
            if (t[i] === ']') {
                compact += 1;
                i++;
                return arr;
            }
            while (true) {
                arr.push(parseValue());
                skipWs();
                if (t[i] === ',') {
                    compact += 1;
                    i++;
                    continue;
                }
                if (t[i] === ']') {
                    compact += 1;
                    i++;
                    break;
                }
                fail();
            }
            return arr;
        }
        if (ch === '"') {
            return parseString();
        }
        if (ch === 't') {
            if (t.slice(i, i + 4) === 'true') {
                compact += 4;
                i += 4;
                return true;
            }
            fail();
        }
        if (ch === 'f') {
            if (t.slice(i, i + 5) === 'false') {
                compact += 5;
                i += 5;
                return false;
            }
            fail();
        }
        if (ch === 'n') {
            if (t.slice(i, i + 4) === 'null') {
                compact += 4;
                i += 4;
                return null;
            }
            fail();
        }
        // Number literal: scan [0-9+-.eE] then validate shape.
        const start = i;
        while (i < t.length && /[0-9+\-.eE]/.test(t[i])) {
            i++;
        }
        const lit = t.slice(start, i);
        // §6.2 step 4 counts JCS bytes, and JCS rewrites the token: 1e-6
        // becomes 0.000001 and 1.0 becomes 1.  The received token is still
        // what the precision check below sees.
        const number = Number(lit);
        compact += Number.isFinite(number) ? JSON.stringify(number).length : lit.length;
        if (strict) {
            checkParamsNumber(lit);
        }
        return parseFloat(lit);
    };

    const result = parseValue();
    skipWs();
    if (i !== t.length) {
        // Trailing tokens after the params object → malformed.
        fail();
    }
    return { value: result, compact, depth };
}

// validateRawParams validates a raw params object at the input boundary,
// reporting the first failing check in the order §6.2 item 5 fixes.
export function validateRawParams(raw: string): Record<string, unknown> {
    const first = scanRawParams(raw, false);
    if (first.compact > MAX_PARAMS_SERIALIZED_BYTES || first.depth > MAX_PARAMS_NESTING) {
        throw new SemanticsError('invalid_params_size');
    }
    const second = scanRawParams(raw, true);
    return second.value as Record<string, unknown>;
}

function parseRevision(rev: string): [number, number] | null {
    const m = /^CLC-(\d+)\.(\d+)$/.exec(rev);
    if (!m) {
        return null;
    }
    return [parseInt(m[1], 10), parseInt(m[2], 10)];
}

// revisionCompatible reports whether an input declaring the given CLC revision
// may be evaluated by this implementation (§12.1). A mismatch fails closed
// with unsupported_language_revision — never a silent downgrade.
export function revisionCompatible(inputRevision: string): boolean {
    const ir = parseRevision(inputRevision);
    if (!ir) {
        return false;
    }
    const ours = parseRevision(CLC_REVISION);
    if (!ours) {
        return false;
    }
    return ir[0] === ours[0] && ir[1] <= ours[1];
}

// namespaceOf returns scheme:action_class (the first two ':'-delimited
// segments), per CLC-v1 §9.3 layer 3.
export function namespaceOf(capId: string): string {
    const parts = capId.split(':');
    return parts.length >= 2 ? parts[0] + ':' + parts[1] : capId;
}

// matchId checks if grant ID covers operation ID per CLC-v1 §5.1 + §9.3.
// Layer 3 (namespace = scheme + action Class) first, then Layer 4 (path
// coverage). A trailing * matches one or more segments.
export function matchId(grantId: string, opId: string): [boolean, string] {
    const gParts = grantId.split(':');
    const oParts = opId.split(':');

    // §9.3 layer 3: namespace (scheme + action Class).
    if (namespaceOf(grantId) !== namespaceOf(opId)) {
        return [false, 'different_namespace'];
    }

    // §9.3 layer 4: path coverage within the same namespace.
    if (gParts.length !== oParts.length) {
        if (gParts[gParts.length - 1] === '*') {
            if (oParts.length <= gParts.length - 1) {
                return [false, 'wildcard_requires_trailing_segment'];
            }
            for (let idx = 0; idx < gParts.length - 1; idx++) {
                if (gParts[idx] !== oParts[idx]) {
                    return [false, 'literal_mismatch'];
                }
            }
            return [true, ''];
        }
        // Exact grant does not broaden to a longer path.
        return [false, 'literal_mismatch'];
    }

    for (let idx = 0; idx < gParts.length; idx++) {
        if (gParts[idx] === '*') {
            if (idx === gParts.length - 1) {
                return [true, ''];
            }
            return [false, 'literal_mismatch'];
        }
        if (gParts[idx] !== oParts[idx]) {
            return [false, 'literal_mismatch'];
        }
    }
    return [true, ''];
}

// isEmptyBound: explicit empty [] or {} param value (CLC-v1 §9.3 layer 5).
export function isEmptyBound(v: unknown): boolean {
    return (Array.isArray(v) && v.length === 0) ||
        (isPlainObject(v) && Object.keys(v).length === 0);
}

export function hasEmptyBound(params: Record<string, unknown>): boolean {
    return Object.values(params).some(isEmptyBound);
}

// jsonEqual reports exact JSON-value equality, used for set membership
// (v1.1 enum rule) and intersection element math. Numbers compare as exact
// values, not bounds.
function jsonEqual(a: unknown, b: unknown): boolean {
    if (typeof a === 'number' && typeof b === 'number') {
        return a === b;
    }
    if (typeof a !== typeof b) {
        return false;
    }
    if (a === b) {
        return true;
    }
    if (Array.isArray(a) && Array.isArray(b)) {
        if (a.length !== b.length) {
            return false;
        }
        for (let i = 0; i < a.length; i++) {
            if (!jsonEqual(a[i], b[i])) {
                return false;
            }
        }
        return true;
    }
    if (isPlainObject(a) && isPlainObject(b)) {
        const ka = Object.keys(a).sort();
        const kb = Object.keys(b).sort();
        if (ka.length !== kb.length) {
            return false;
        }
        for (let i = 0; i < ka.length; i++) {
            if (ka[i] !== kb[i]) {
                return false;
            }
            if (!jsonEqual(a[ka[i]], b[kb[i]])) {
                return false;
            }
        }
        return true;
    }
    return false;
}

// canonicalStringify renders a JSON value with object keys sorted — the
// order-independent form used to compare expected vs actual results, matching
// Go's json.Marshal (sorted map keys) and Python's sort_keys=True.
export function canonicalStringify(v: unknown): string {
    if (v === null) {
        return 'null';
    }
    if (typeof v === 'number') {
        // JSON.stringify(1) === '1' — same canonical form as Go/Python for the
        // numeric shapes the corpus uses.
        return JSON.stringify(v);
    }
    if (typeof v === 'string' || typeof v === 'boolean') {
        return JSON.stringify(v);
    }
    if (Array.isArray(v)) {
        return '[' + v.map(canonicalStringify).join(',') + ']';
    }
    if (isPlainObject(v)) {
        const parts: string[] = [];
        for (const k of Object.keys(v).sort()) {
            parts.push(JSON.stringify(k) + ':' + canonicalStringify(v[k]));
        }
        return '{' + parts.join(',') + '}';
    }
    return 'null';
}

// canonicalJSON renders a JSON value per RFC 8785 (JCS) — the same bytes Go's
// `CanonicalJSON` emits.  Object keys sort by UTF-16 code units (§3.2.3;
// JavaScript's default string order), strings use the §3.2.2.2 escape set
// (`JSON.stringify` does not escape `&`, `<` or `>`), and numbers use
// ECMAScript Number::toString.  A non-finite number has no JSON encoding.
// wellFormed refuses unpaired surrogates: a lone UTF-16 surrogate is not valid
// Unicode, so it has no UTF-8 form and no JCS encoding (RFC 8785 §3.2.2.2).
function wellFormed(s: string, what: string): string {
    for (let i = 0; i < s.length; i++) {
        const c = s.charCodeAt(i);
        if (c >= 0xd800 && c <= 0xdbff) {
            const next = i + 1 < s.length ? s.charCodeAt(i + 1) : 0;
            if (next < 0xdc00 || next > 0xdfff) {
                throw new SemanticsError('canonical_lone_surrogate: ' + what);
            }
            i++;
            continue;
        }
        if (c >= 0xdc00 && c <= 0xdfff) {
            throw new SemanticsError('canonical_lone_surrogate: ' + what);
        }
    }
    return s;
}

export function canonicalJSON(v: unknown): string {
    if (v === null) return 'null';
    if (typeof v === 'number') {
        if (!Number.isFinite(v)) throw new SemanticsError('canonical_invalid_number');
        return JSON.stringify(v);
    }
    if (typeof v === 'string') return JSON.stringify(wellFormed(v, 'string'));
    if (typeof v === 'boolean') return v ? 'true' : 'false';
    if (Array.isArray(v)) return '[' + v.map(canonicalJSON).join(',') + ']';
    if (isPlainObject(v)) {
        const parts: string[] = [];
        for (const k of Object.keys(v).sort()) {
            parts.push(JSON.stringify(wellFormed(k, 'key')) + ':' + canonicalJSON(v[k]));
        }
        return '{' + parts.join(',') + '}';
    }
    throw new SemanticsError('canonical_unexpected_type');
}

// computeActionID is §4.3's projection identity over the declared material
// fields: clc-action:1:<type>:<suite>:<b64url(sha256(JCS(projection)))>.  A
// declared field that is absent makes the action non-matchable.
//
// Two call layouts are accepted and produce identical bytes:
//
//   - Go reference form — `computeActionID(def, suite, action)`, where `def`
//     is an ActionTypeDefinition object;
//   - this file's historical form —
//     `computeActionID(actionType, materialFields, suite, action)`.
export function computeActionID(
    defOrType: ActionTypeDefinition | string,
    ...rest: unknown[]
): string {
    let actionType: string;
    let materialFields: string[];
    let suite: string;
    let action: Record<string, unknown>;
    if (typeof defOrType === 'object' && defOrType !== null) {
        // Go layout: the second positional is the suite, the third the action.
        actionType = defOrType.type;
        materialFields = defOrType.material_fields;
        suite = rest[0] as string;
        action = rest[1] as Record<string, unknown>;
    } else {
        actionType = defOrType;
        materialFields = rest[0] as string[];
        suite = rest[1] as string;
        action = rest[2] as Record<string, unknown>;
    }
    // Go `ComputeActionID` dispatches through MaterialProjection (which
    // validates the type definition) and then through the suite-pinned hash, so
    // an unknown suite or an unmatchable projection is refused here too.
    const definition = actionTypeDefinition(actionType, materialFields);
    validateActionTypeDefinition(definition);
    if (!suiteValid(suite)) throw new SemanticsError(`action_suite: ${JSON.stringify(suite)}`);
    const projection = materialProjection(definition, action);
    const canonical = Buffer.from(canonicalJSON(projection), 'utf8');
    const digest = createHash('sha256').update(canonical).digest('base64url');
    return actionIdString(actionId(definition.type, suite, { alg: digestAlgOf(suite), value: digest }));
}

// valueSubset checks if a single value is a subset of the grant value.
// Type dispatch mirrors the §6.2 table: number = bound (op ≤ grant), string =
// exact, boolean = exact (NOTE: Python's isinstance(x, (int,float)) catches
// bool and treats it as a number, a deviation on inputs the corpus does not
// exercise), array = allowed set (enum), object = recursive.
export function valueSubset(
    opVal: unknown,
    grantVal: unknown,
): [boolean, string] {
    if (opVal === null) {
        return [false, 'invalid_params_null'];
    }
    if (grantVal === null) {
        return [false, 'empty_bound_denies_class'];
    }

    if (typeof grantVal === 'number') {
        if (typeof opVal !== 'number') {
            return [false, 'params_exceed_grant'];
        }
        if (opVal > grantVal) {
            return [false, 'params_exceed_grant'];
        }
        return [true, ''];
    }
    if (typeof grantVal === 'string') {
        if (typeof opVal !== 'string' || opVal !== grantVal) {
            return [false, 'params_exceed_grant'];
        }
        return [true, ''];
    }
    if (typeof grantVal === 'boolean') {
        if (typeof opVal !== 'boolean' || opVal !== grantVal) {
            return [false, 'params_exceed_grant'];
        }
        return [true, ''];
    }
    if (Array.isArray(grantVal)) {
        // v1.1 enum semantics: an array-valued grant parameter is the set of
        // allowed values. The request may supply a scalar (must equal a member)
        // or an array (every element must equal a member). Members compare by
        // exact equality. An explicitly empty grant set denies the class.
        if (grantVal.length === 0) {
            return [false, 'empty_bound_denies_class'];
        }
        const elems = Array.isArray(opVal) ? opVal : [opVal];
        for (const o of elems) {
            if (!grantVal.some((g) => jsonEqual(o, g))) {
                return [false, 'not_in_enum'];
            }
        }
        return [true, ''];
    }
    if (isPlainObject(grantVal)) {
        if (!isPlainObject(opVal)) {
            return [false, 'params_exceed_grant'];
        }
        if (Object.keys(grantVal).length === 0) {
            // rev CLC-1.3: an empty params object is unconstrained (§9.3),
            // at every nesting depth — it declares no keys, no closure.
            return [true, ''];
        }
        for (const [k, gvv] of Object.entries(grantVal)) {
            if (!(k in opVal)) {
                return [false, 'params_missing'];
            }
            const [ok, reason] = valueSubset(opVal[k], gvv);
            if (!ok) {
                return [false, reason];
            }
        }
        // §9.3 layer 7 (request side): key closure recurses — every op key
        // inside a nested object must be declared by the grant key (audit
        // 2026-09-16, R16), resolved after the missing-key check above.
        for (const k of Object.keys(opVal)) {
            if (!(k in grantVal)) {
                return [false, `undeclared_param: ${k}`];
            }
        }
        return [true, ''];
    }

    // Exact equality (fallback).
    return jsonEqual(opVal, grantVal) ? [true, ''] : [false, 'params_exceed_grant'];
}

// ---- rev CLC-1.10 §6.5 extended parameter bounds -------------------------

function isNumber(v: unknown): v is number {
    return typeof v === 'number' && Number.isFinite(v);
}

function boundOptional(b: unknown): boolean {
    return isPlainObject(b) && b['optional'] === true;
}

function validateBound(b: unknown): string {
    if (!isPlainObject(b)) {
        return 'invalid_params_binding: bound is not an object';
    }
    let hasNumeric = false;
    let hasEnum = false;
    let hasNested = false;
    for (const k of Object.keys(b)) {
        if (k === 'min' || k === 'max' || k === 'step') {
            hasNumeric = true;
        } else if (k === 'enum' || k === 'min_items' || k === 'max_items') {
            hasEnum = true;
        } else if (k === 'nested') {
            hasNested = true;
        } else if (k === 'optional') {
            if (typeof b[k] !== 'boolean') {
                return 'invalid_params_binding: optional is not a boolean';
            }
        } else {
            return `invalid_params_binding: unknown Bound member ${k}`;
        }
    }
    if ((hasNumeric ? 1 : 0) + (hasEnum ? 1 : 0) + (hasNested ? 1 : 0) > 1) {
        return 'invalid_params_binding: mixed bound families';
    }
    for (const k of ['min', 'max', 'step']) {
        if (k in b && !isNumber(b[k])) {
            return `invalid_params_binding: ${k} is not a number`;
        }
    }
    if (isNumber(b['step']) && b['step'] <= 0) {
        return 'invalid_params_binding: step must be positive';
    }
    if (isNumber(b['min']) && isNumber(b['max']) && b['min'] > b['max']) {
        return 'invalid_params_binding: min > max';
    }
    if ('enum' in b && !Array.isArray(b['enum'])) {
        return 'invalid_params_binding: enum is not an array';
    }
    for (const k of ['min_items', 'max_items']) {
        if (k in b) {
            const n = b[k];
            if (!isNumber(n) || n < 0 || !Number.isInteger(n)) {
                return `invalid_params_binding: ${k} is not a non-negative integer`;
            }
        }
    }
    if (isNumber(b['min_items']) && isNumber(b['max_items']) && b['min_items'] > b['max_items']) {
        return 'invalid_params_binding: min_items > max_items';
    }
    if ('nested' in b) {
        if (!isPlainObject(b['nested'])) {
            return 'invalid_params_binding: nested is not an object';
        }
        for (const nb of Object.values(b['nested'])) {
            const r = validateBound(nb);
            if (r) {
                return r;
            }
        }
    }
    return '';
}

export function validateParamBounds(
    bounds?: Record<string, unknown> | null,
    params?: Record<string, unknown> | null,
): string {
    if (bounds == null) {
        return '';
    }
    try {
        validateParams(bounds);
    } catch (e) {
        return (e as SemanticsError).message;
    }
    for (const [k, b] of Object.entries(bounds)) {
        if (k === '') {
            return 'invalid_params_binding: empty key';
        }
        if (params != null && k in params) {
            return `invalid_params_binding: ${k} in both params and param_bounds`;
        }
        const r = validateBound(b);
        if (r) {
            return r;
        }
    }
    return '';
}

function isMultipleOf(v: number, step: number): boolean {
    if (step === 0) {
        return false;
    }
    const q = v / step;
    return q === Math.trunc(q) && q * step === v;
}

function nestedSubset(op: Record<string, unknown>, nested: Record<string, unknown>): [boolean, string] {
    for (const [k, b] of Object.entries(nested)) {
        if (!(k in op)) {
            if (boundOptional(b)) {
                continue;
            }
            return [false, 'params_missing'];
        }
        const [ok, reason] = boundSubset(op[k], b);
        if (!ok) {
            return [false, reason];
        }
    }
    for (const k of Object.keys(op)) {
        if (!(k in nested)) {
            return [false, `undeclared_param: ${k}`];
        }
    }
    return [true, ''];
}

function boundSubset(opVal: unknown, bound: unknown): [boolean, string] {
    if (!isPlainObject(bound)) {
        return [false, 'invalid_params_binding'];
    }
    if ('enum' in bound) {
        const gv = bound['enum'];
        if (!Array.isArray(gv)) {
            return [false, 'invalid_params_binding'];
        }
        if (gv.length === 0) {
            return [false, 'empty_bound_denies_class'];
        }
        const elems = Array.isArray(opVal) ? opVal : [opVal];
        for (const o of elems) {
            if (!gv.some((g) => jsonEqual(o, g))) {
                return [false, 'not_in_enum'];
            }
        }
    }
    if ('min_items' in bound || 'max_items' in bound) {
        const card = Array.isArray(opVal) ? opVal.length : 1;
        if (isNumber(bound['min_items']) && card < bound['min_items']) {
            return [false, 'params_cardinality'];
        }
        if (isNumber(bound['max_items']) && card > bound['max_items']) {
            return [false, 'params_cardinality'];
        }
    }
    if ('nested' in bound) {
        if (!isPlainObject(opVal) || !isPlainObject(bound['nested'])) {
            return [false, 'params_exceed_grant'];
        }
        return nestedSubset(opVal, bound['nested']);
    }
    if ('min' in bound || 'max' in bound || 'step' in bound) {
        if (!isNumber(opVal)) {
            return [false, 'params_exceed_grant'];
        }
        if (isNumber(bound['min']) && opVal < bound['min']) {
            return [false, 'params_out_of_range'];
        }
        if (isNumber(bound['max']) && opVal > bound['max']) {
            return [false, 'params_out_of_range'];
        }
        if (isNumber(bound['step']) && !isMultipleOf(opVal, bound['step'])) {
            return [false, 'params_not_multiple'];
        }
    }
    return [true, ''];
}

// ---- rev CLC-1.14 §6.6 BoundMeet -----------------------------------------

function canonicalEnumMembers(members: unknown[]): unknown[] {
    const seen = new Map<string, unknown>();
    for (const m of members) {
        let k: string;
        try {
            k = canonicalJSON(m);
        } catch {
            k = String(m);
        }
        if (!seen.has(k)) {
            seen.set(k, m);
        }
    }
    return [...seen.keys()].sort().map((k) => seen.get(k));
}

function boundFamily(b: unknown): string {
    if (!isPlainObject(b)) {
        return 'invalid';
    }
    if ('nested' in b) {
        return 'nested';
    }
    if ('enum' in b || 'min_items' in b || 'max_items' in b) {
        return 'enum';
    }
    if ('min' in b || 'max' in b || 'step' in b) {
        return 'numeric';
    }
    return 'none';
}

function boundDeniesClass(b: unknown): boolean {
    if (!isPlainObject(b)) {
        return false;
    }
    const e = b['enum'];
    if (Array.isArray(e) && e.length === 0) {
        return true;
    }
    const nm = b['nested'];
    if (isPlainObject(nm)) {
        return Object.values(nm).some((x) => boundDeniesClass(x));
    }
    return false;
}

function boundsDenyClass(bounds: unknown): boolean {
    return isPlainObject(bounds) && Object.values(bounds).some((b) => boundDeniesClass(b));
}

function copyBound(src: Record<string, unknown>, optional: boolean): Record<string, unknown> {
    const res: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(src)) {
        if (k !== 'optional') {
            res[k] = v;
        }
    }
    if (optional) {
        res['optional'] = true;
    }
    return res;
}

function numericMeet(a: Record<string, unknown>, b: Record<string, unknown>): [Record<string, unknown>, string] {
    const res: Record<string, unknown> = {};
    const amin = a['min'];
    const bmin = b['min'];
    if (isNumber(amin) && isNumber(bmin)) {
        res['min'] = amin > bmin ? amin : bmin;
    } else if (isNumber(amin)) {
        res['min'] = amin;
    } else if (isNumber(bmin)) {
        res['min'] = bmin;
    }
    const amax = a['max'];
    const bmax = b['max'];
    if (isNumber(amax) && isNumber(bmax)) {
        res['max'] = amax < bmax ? amax : bmax;
    } else if (isNumber(amax)) {
        res['max'] = amax;
    } else if (isNumber(bmax)) {
        res['max'] = bmax;
    }
    const as = a['step'];
    const bs = b['step'];
    if (isNumber(as) && isNumber(bs)) {
        if (isMultipleOf(as, bs)) {
            res['step'] = as;
        } else if (isMultipleOf(bs, as)) {
            res['step'] = bs;
        } else {
            return [{}, 'invalid_params_binding'];
        }
    } else if (isNumber(as)) {
        res['step'] = as;
    } else if (isNumber(bs)) {
        res['step'] = bs;
    }
    if (isNumber(res['min']) && isNumber(res['max']) && (res['min'] as number) > (res['max'] as number)) {
        return [{}, 'no_overlap'];
    }
    return [res, ''];
}

function enumMeet(a: Record<string, unknown>, b: Record<string, unknown>): [Record<string, unknown>, string] {
    const res: Record<string, unknown> = {};
    const ae = a['enum'];
    const be = b['enum'];
    if (Array.isArray(ae) && Array.isArray(be)) {
        const inter = ae.filter((x) => be.some((y) => jsonEqual(x, y)));
        if (inter.length === 0) {
            return [{}, 'no_overlap'];
        }
        res['enum'] = canonicalEnumMembers(inter);
    } else if (Array.isArray(ae)) {
        res['enum'] = [...ae];
    } else if (Array.isArray(be)) {
        res['enum'] = [...be];
    }
    const amin = a['min_items'];
    const bmin = b['min_items'];
    if (isNumber(amin) && isNumber(bmin)) {
        res['min_items'] = amin > bmin ? amin : bmin;
    } else if (isNumber(amin)) {
        res['min_items'] = amin;
    } else if (isNumber(bmin)) {
        res['min_items'] = bmin;
    }
    const amax = a['max_items'];
    const bmax = b['max_items'];
    if (isNumber(amax) && isNumber(bmax)) {
        res['max_items'] = amax < bmax ? amax : bmax;
    } else if (isNumber(amax)) {
        res['max_items'] = amax;
    } else if (isNumber(bmax)) {
        res['max_items'] = bmax;
    }
    if (isNumber(res['min_items']) && isNumber(res['max_items']) && (res['min_items'] as number) > (res['max_items'] as number)) {
        return [{}, 'no_overlap'];
    }
    return [res, ''];
}

function nestedMeet(a: Record<string, unknown>, b: Record<string, unknown>): [Record<string, unknown>, string] {
    const an = a['nested'];
    const bn = b['nested'];
    if (!isPlainObject(an) || !isPlainObject(bn) || Object.keys(an).length !== Object.keys(bn).length) {
        return [{}, 'no_overlap'];
    }
    const res: Record<string, unknown> = {};
    for (const [k, av] of Object.entries(an)) {
        if (!(k in bn)) {
            return [{}, 'no_overlap'];
        }
        const [m, err] = boundMeet(av, bn[k]);
        if (err) {
            return [{}, err];
        }
        res[k] = m;
    }
    return [{ nested: res }, ''];
}

function boundMeet(a: unknown, b: unknown): [Record<string, unknown>, string] {
    if (!isPlainObject(a) || !isPlainObject(b)) {
        return [{}, 'invalid_params_binding'];
    }
    const af = boundFamily(a);
    const bf = boundFamily(b);
    if (af === 'invalid' || bf === 'invalid') {
        return [{}, 'invalid_params_binding'];
    }
    const opt = boundOptional(a) && boundOptional(b);
    if (af === 'none' || bf === 'none') {
        return [copyBound(af === 'none' ? b : a, opt), ''];
    }
    let res: Record<string, unknown>;
    let err: string;
    if (af === 'numeric' && bf === 'numeric') {
        [res, err] = numericMeet(a, b);
    } else if (af === 'enum' && bf === 'enum') {
        [res, err] = enumMeet(a, b);
    } else if (af === 'nested' && bf === 'nested') {
        [res, err] = nestedMeet(a, b);
    } else if ((af === 'numeric' && bf === 'enum') || (af === 'enum' && bf === 'numeric')) {
        // rev CLC-1.15 §6.6: a cross-family numeric × enum meet has no sound
        // representation — the CLC-1.14 filtered-enum result was broader than
        // either source (it accepted array requests, e.g. [3], that the numeric
        // side fail-closes at §6.5 layer 9).  Refused in either source order
        // and regardless of whether any member falls inside the numeric range:
        // the family clash is decided before any member or range math.
        return [{}, 'invalid_params_binding'];
    } else if (af === 'nested' || bf === 'nested') {
        // scalar (numeric/enum) ∩ object (nested), either order: refused like
        // the numeric × enum pair — no single-family Bound can carry both the
        // scalar side's shape constraint and the object recursion (§6.6 rev
        // CLC-1.15; design-notes D12).  The family clash is decided before any
        // member, range or key-set math.
        return [{}, 'invalid_params_binding'];
    } else {
        return [{}, 'invalid_params_binding'];
    }
    if (err) {
        return [{}, err];
    }
    return [copyBound(res, opt), ''];
}

function intersectBounds(
    a: Record<string, unknown>,
    b: Record<string, unknown>,
): Record<string, unknown> {
    const out: Record<string, unknown> = { ...a };
    for (const [k, bv] of Object.entries(b)) {
        if (k in out) {
            const [m, err] = boundMeet(out[k], bv);
            if (err) {
                throw new SemanticsError(err);
            }
            out[k] = m;
        } else {
            out[k] = bv;
        }
    }
    return out;
}

function entailsDeclared(
    opParams: Record<string, unknown> | null | undefined,
    grantParams: Record<string, unknown>,
    grantBounds: Record<string, unknown>,
): [boolean, string] {
    for (const gv of Object.values(grantParams)) {
        if (isEmptyBound(gv)) {
            return [false, 'empty_bound_denies_class'];
        }
    }
    for (const [k, gv] of Object.entries(grantParams)) {
        if (gv === null) {
            return [false, `invalid_params_null: ${k}`];
        }
    }
    if (opParams != null) {
        for (const [k, ov] of Object.entries(opParams)) {
            if (ov === null) {
                return [false, `invalid_params_null: ${k}`];
            }
        }
    }
    for (const k of Object.keys(grantParams)) {
        if (opParams == null || !(k in opParams)) {
            return [false, 'params_missing'];
        }
    }
    for (const [k, b] of Object.entries(grantBounds)) {
        if (boundOptional(b)) {
            continue;
        }
        if (opParams == null || !(k in opParams)) {
            return [false, 'params_missing'];
        }
    }
    if (opParams != null) {
        for (const k of Object.keys(opParams)) {
            if (!(k in grantParams) && !(k in grantBounds)) {
                return [false, `undeclared_param: ${k}`];
            }
        }
    }
    for (const [k, gv] of Object.entries(grantParams)) {
        const [ok, reason] = valueSubset(opParams ? opParams[k] : undefined, gv);
        if (!ok) {
            return [false, reason];
        }
    }
    for (const [k, b] of Object.entries(grantBounds)) {
        if (opParams == null || !(k in opParams)) {
            continue;
        }
        const [ok, reason] = boundSubset(opParams[k], b);
        if (!ok) {
            return [false, reason];
        }
    }
    return [true, ''];
}

function boundWithin(child: unknown, parent: unknown): string | null {
    if (!isPlainObject(child) || !isPlainObject(parent)) {
        return 'params_not_narrower';
    }
    if (!boundOptional(parent) && boundOptional(child)) {
        return 'params_not_narrower';
    }
    if (isNumber(parent['min'])) {
        if (!isNumber(child['min']) || child['min'] < parent['min']) {
            return 'params_not_narrower';
        }
    }
    if (isNumber(parent['max'])) {
        if (!isNumber(child['max']) || child['max'] > parent['max']) {
            return 'params_not_narrower';
        }
    }
    if (isNumber(parent['step'])) {
        if (!isNumber(child['step']) || !isMultipleOf(child['step'], parent['step'])) {
            return 'params_not_narrower';
        }
    }
    if (Array.isArray(parent['enum'])) {
        if (!Array.isArray(child['enum'])) {
            return 'params_not_narrower';
        }
        const pe = parent['enum'];
        for (const e of child['enum'] as unknown[]) {
            if (!pe.some((p) => jsonEqual(e, p))) {
                return 'params_not_narrower';
            }
        }
    }
    if (isNumber(parent['min_items'])) {
        if (!isNumber(child['min_items']) || child['min_items'] < parent['min_items']) {
            return 'params_not_narrower';
        }
    }
    if (isNumber(parent['max_items'])) {
        if (!isNumber(child['max_items']) || child['max_items'] > parent['max_items']) {
            return 'params_not_narrower';
        }
    }
    if (isPlainObject(parent['nested'])) {
        if (!isPlainObject(child['nested'])) {
            return 'params_not_narrower';
        }
        const pn = parent['nested'];
        const cn = child['nested'];
        for (const [k, pbn] of Object.entries(pn)) {
            if (!(k in cn)) {
                return 'params_not_narrower';
            }
            if (boundWithin(cn[k], pbn) != null) {
                return 'params_not_narrower';
            }
        }
        for (const k of Object.keys(cn)) {
            if (!(k in pn)) {
                return 'params_not_narrower';
            }
        }
    }
    return null;
}

// materializeDefaults applies the §6.5 scheme-default rule (explicit >
// default > absent); a default never adds a key the grant does not declare.
export function materializeDefaults(
    grant: Grant,
    op: Operation,
    defaults?: Record<string, unknown> | null,
): Operation {
    if (defaults == null || Object.keys(defaults).length === 0) {
        return op;
    }
    const declared = new Set([
        ...Object.keys(grant.params ?? {}),
        ...Object.keys(grant.param_bounds ?? {}),
    ]);
    const params: Record<string, unknown> = { ...(op.params ?? {}) };
    let injected = false;
    for (const [k, dv] of Object.entries(defaults)) {
        if (!declared.has(k)) {
            continue;
        }
        if (!(k in params)) {
            params[k] = dv;
            injected = true;
        }
    }
    if (!injected) {
        return op;
    }
    return { id: op.id, params };
}

// paramsSubset checks if operation params are a subset of grant params per
// CLC-v1 §5.2 + §9.3 layers 5-9. When several conditions fail at once, the
// resolved reason follows the fixed §9.3 ordering (empty bound, null,
// presence incl. key closure, enum, bound).
export function paramsSubset(
    opParams?: Record<string, unknown> | null,
    grantParams?: Record<string, unknown> | null,
): [boolean, string] {
    if (grantParams == null || Object.keys(grantParams).length === 0) {
        // Rev CLC-1.3 (§9.3): an absent OR empty params object is
        // unconstrained — the empty map declares no keys, so no key closure.
        return [true, ''];
    }
    if (opParams == null) {
        return [false, 'params_missing'];
    }

    // §9.3 layer 5: explicit empty bound ([] or {}) on the grant side.
    for (const gv of Object.values(grantParams)) {
        if (isEmptyBound(gv)) {
            return [false, 'empty_bound_denies_class'];
        }
    }

    // §9.3 layer 6: null values.
    for (const [k, gv] of Object.entries(grantParams)) {
        if (gv === null) {
            return [false, `invalid_params_null: ${k}`];
        }
    }
    for (const [k, ov] of Object.entries(opParams)) {
        if (ov === null) {
            return [false, `invalid_params_null: ${k}`];
        }
    }

    // §9.3 layer 7: presence — every grant key must be present in the op
    // (params_missing) before every op key must be declared by the grant
    // (undeclared_param); the missing-key check resolves first.
    for (const k of Object.keys(grantParams)) {
        if (!(k in opParams)) {
            return [false, 'params_missing'];
        }
    }
    for (const k of Object.keys(opParams)) {
        if (!(k in grantParams)) {
            return [false, `undeclared_param: ${k}`];
        }
    }

    // §9.3 layers 8-9: per-key value checks (enum membership, bounds).
    for (const [k, gv] of Object.entries(grantParams)) {
        const [ok, reason] = valueSubset(opParams[k], gv);
        if (!ok) {
            return [false, reason];
        }
    }
    return [true, ''];
}

// entails checks if a grant covers an operation per CLC-v1 §6.3.
export function entails(grant: Grant, op: Operation): MatchResult {
    try {
        validateCapabilityID(grant.id);
    } catch (e) {
        return { entails: false, reason: (e as SemanticsError).message };
    }
    try {
        validateCapabilityID(op.id);
    } catch (e) {
        return { entails: false, reason: (e as SemanticsError).message };
    }

    // §6.3 step 1: scheme check.
    const gScheme = grant.id.split(':')[0];
    const oScheme = op.id.split(':')[0];
    if (gScheme !== oScheme) {
        return { entails: false, reason: 'different_namespace' };
    }

    // §6.3 step 2: id coverage.
    const [okId, idReason] = matchId(grant.id, op.id);
    if (!okId) {
        return { entails: false, reason: idReason };
    }

    // §6.3 step 3: grant params absent OR the empty OBJECT {} → true
    // (unconstrained; rev CLC-1.3 §9.3 makes {} ≡ absent).  Only absence and
    // {} count: a falsy scalar or an array must NOT be treated as
    // unconstrained — that was a fail-open (audit 2026-09-16, R6); such a
    // grant is invalid_params_number below.  rev CLC-1.10: a grant is
    // unconstrained only when it declares neither params nor param_bounds.
    const gp = grant.params;
    const gb = grant.param_bounds;
    const hasParams = gp != null && isPlainObject(gp) && Object.keys(gp).length > 0;
    const hasBounds = gb != null && isPlainObject(gb) && Object.keys(gb).length > 0;
    if (!hasParams && !hasBounds) {
        return { entails: true };
    }

    // §9.1 layer 2 (rev CLC-1.10): param_bounds grammar + binding rule.
    const bindReason = validateParamBounds(gb, gp);
    if (bindReason) {
        return { entails: false, reason: bindReason };
    }

    // §9.3 layer 6 resolves before presence (layer 7): null values in either
    // side fail before an absent operation params object is judged
    // params_missing (validateParams also applies the §6.2 step 4 object-path
    // size/depth caps, rev CLC-1.2).
    if (hasParams) {
        try {
            validateParams(gp);
        } catch (e) {
            return { entails: false, reason: (e as SemanticsError).message };
        }
    }
    if (op.params != null) {
        try {
            validateParams(op.params);
        } catch (e) {
            return { entails: false, reason: (e as SemanticsError).message };
        }
    }

    // §6.3 steps 4–5: presence and params subset over the §6.5 declared set.
    const [ok, reason] = entailsDeclared(
        op.params,
        (isPlainObject(gp) ? gp : {}) as Record<string, unknown>,
        (isPlainObject(gb) ? gb : {}) as Record<string, unknown>,
    );
    if (!ok) {
        return { entails: false, reason };
    }

    return { entails: true };
}

// Contains reports whether a child grant stays inside a parent grant's
// declared authorization boundary, per draft-wei-clc-ext-00 §4 (CLD-D).
//
// The relation is compared on DECLARED sets and DECLARED bounds, not on
// behavior (CLC-v1 §12 keeps that scope).  If any layer of §4 fails,
// Contains is false with the first failing layer's reason code.  The return
// is the §13.3 ContainmentResult shape {contains, reason} (rev CLC-1.15) —
// the same field names the relation signature defines.  Layer
// semantics match the extension draft:
//   - layer 1: both grants valid (identifier + params grammar);
//   - layer 2: child id covered by parent id via CLC-v1 path coverage;
//   - layer 3: child params within parent's declared bounds and child key
//     set closed by parent.
//
// Constraints are deliberately NOT part of this relation.  Constraints are a
// separate axis that composes by UNION (conjunction) across a delegation chain
// (see intersect, §7), not by subset: a child's constraint set is never
// compared to its parent's here.  Delegation mode is likewise a carrier
// concept (AIC-JWT DA binds it); the language relation takes no mode.
export function contains(parent: Grant, child: Grant): ContainmentResult {
    // Layer 1: grant validity — fail-closed on either side.  The reason is a
    // valid CLC-A code (invalid_capability_id, invalid_params_*).
    for (const g of [parent, child]) {
        try {
            validateCapabilityID(g.id);
        } catch (e) {
            return { contains: false, reason: (e as SemanticsError).message };
        }
        if (g.params != null) {
            try {
                validateParams(g.params);
            } catch (e) {
                return { contains: false, reason: (e as SemanticsError).message };
            }
        }
        const bindReason = validateParamBounds(g.param_bounds, g.params);
        if (bindReason) {
            return { contains: false, reason: bindReason };
        }
    }

    // Layer 2: identifier coverage — the CLC-v1 path-coverage relation,
    // parameters excluded.  The extension §4.2 keeps the core's
    // different_namespace for scheme/action-class mismatch and collapses every
    // other coverage failure into the layer-2 reason child_exceeds_parent.
    const [okId, idReason] = matchId(parent.id, child.id);
    if (!okId) {
        if (idReason === 'different_namespace') {
            return { contains: false, reason: idReason };
        }
        return { contains: false, reason: 'child_exceeds_parent' };
    }

    // Layer 3: parameter narrowing.
    const pp = parent.params;
    const cp = child.params;
    const pbn = parent.param_bounds;
    const cbn = child.param_bounds;
    const ppEmpty = pp == null || (isPlainObject(pp) && Object.keys(pp).length === 0);
    const cpEmpty = cp == null || (isPlainObject(cp) && Object.keys(cp).length === 0);
    const pbnEmpty = pbn == null || (isPlainObject(pbn) && Object.keys(pbn).length === 0);
    const cbnEmpty = cbn == null || (isPlainObject(cbn) && Object.keys(cbn).length === 0);
    if (ppEmpty && pbnEmpty) {
        // Parent unconstrained (absent OR {}): contains any child params.
    } else if (cpEmpty && cbnEmpty) {
        // Child unconstrained under a bounded parent: declaring nothing is
        // not "a subset of the parent's bounds" (§4.3 extra rule).
        return { contains: false, reason: 'params_not_narrower' };
    } else {
        const parentParams = (pp ?? {}) as Record<string, unknown>;
        const childParams = (cp ?? {}) as Record<string, unknown>;
        const parentBounds = (pbn ?? {}) as Record<string, unknown>;
        const childBounds = (cbn ?? {}) as Record<string, unknown>;
        for (const k of Object.keys(parentParams)) {
            if (!(k in childParams)) {
                // Child omits the key, or declares it in the other
                // representation (§6.5 binding rule).
                return { contains: false, reason: 'params_not_narrower' };
            }
            if (containsWithin(childParams[k], parentParams[k]) != null) {
                return { contains: false, reason: 'params_not_narrower' };
            }
        }
        for (const k of Object.keys(parentBounds)) {
            if (!(k in childBounds)) {
                return { contains: false, reason: 'params_not_narrower' };
            }
            if (boundWithin(childBounds[k], parentBounds[k]) != null) {
                return { contains: false, reason: 'params_not_narrower' };
            }
        }
        // Key closure is symmetric: a child that adds a key the parent does
        // not declare allows operations the parent denies (undeclared_param).
        for (const k of Object.keys(childParams)) {
            if (!(k in parentParams)) {
                return { contains: false, reason: 'params_not_narrower' };
            }
        }
        for (const k of Object.keys(childBounds)) {
            if (!(k in parentBounds)) {
                return { contains: false, reason: 'params_not_narrower' };
            }
        }
    }

    return { contains: true, reason: '' };
}

// containsWithin reports whether a child declared value is within a parent
// declared bound using the same JSON subset semantic as §5.2 valueSubset
// (numbers as upper bounds, arrays as membership sets, objects per key).
function containsWithin(childVal: unknown, parentBound: unknown): string | null {
    if (childVal == null) {
        return 'invalid_params_null';
    }
    if (parentBound == null) {
        return null;
    }
    const [ok, reason] = valueSubset(childVal, parentBound);
    return ok ? null : reason;
}

// intersectValue intersects two values (§7; §9.3 layer 10 no_overlap on empty).
function intersectValue(a: unknown, b: unknown): unknown {
    if (typeof a === 'number' && typeof b === 'number') {
        return Math.min(a, b);
    }
    if (Array.isArray(a) && Array.isArray(b)) {
        const result = a.filter((x) => b.some((y) => jsonEqual(x, y)));
        if (result.length === 0) {
            throw new SemanticsError('no_overlap');
        }
        return result;
    }
    if (isPlainObject(a) && isPlainObject(b)) {
        // Object values intersect per shared key, and only when the key sets
        // are identical (rev CLC-1.2): a shared-keys result would drop a key
        // the other source constrains, so it is not covered by every source
        // (P11 — composition narrows only).  Differing key sets deny
        // no_overlap.
        const aKeys = Object.keys(a);
        if (aKeys.length !== Object.keys(b).length || !aKeys.every((k) => k in b)) {
            throw new SemanticsError('no_overlap');
        }
        const result: Record<string, unknown> = {};
        for (const k of aKeys) {
            result[k] = intersectValue(a[k], b[k]);
        }
        if (Object.keys(result).length === 0) {
            throw new SemanticsError('no_overlap');
        }
        return result;
    }
    if (jsonEqual(a, b)) {
        return a;
    }
    throw new SemanticsError('no_overlap');
}

// intersect combines multiple grants per CLC-v1 §7.
export function intersect(grants: Grant[]): Grant {
    if (grants.length === 0) {
        throw new SemanticsError('absent_source');
    }

    // §9.3 layer 5: deny-when-declared — any source with an explicitly empty
    // bound ([] or {}) denies the class before any member math.
    for (const g of grants) {
        if (g.params != null && hasEmptyBound(g.params)) {
            throw new SemanticsError('empty_bound_denies_class');
        }
    }

    // rev CLC-1.14 §6.6: an explicit empty enum in a Bound denies the class.
    for (const g of grants) {
        if (boundsDenyClass(g.param_bounds)) {
            throw new SemanticsError('empty_bound_denies_class');
        }
    }

    // rev CLC-1.14 §6.6 "Key site": a key declared in params by one source and
    // in param_bounds by another is refused.
    const paramsKeys = new Set<string>();
    const boundsKeys = new Set<string>();
    for (const g of grants) {
        for (const k of Object.keys(g.params ?? {})) {
            paramsKeys.add(k);
        }
        for (const k of Object.keys(g.param_bounds ?? {})) {
            boundsKeys.add(k);
        }
    }
    for (const k of boundsKeys) {
        if (paramsKeys.has(k)) {
            throw new SemanticsError('invalid_params_binding');
        }
    }

    // Start with the first grant.
    const result: Grant = {
        id: grants[0].id,
        params: grants[0].params,
        param_bounds: grants[0].param_bounds ? { ...grants[0].param_bounds } : grants[0].param_bounds,
        constraints: [...(grants[0].constraints ?? [])],
    };

    // Null values in any source's params are invalid in v1 (§5.2).
    validateParams(result.params);
    for (const g of grants.slice(1)) {
        validateParams(g.params);

        // §7 rule 2: the result must be covered by every source, so the
        // *narrower* identifier wins. The comparison is deliberately params-free:
        // entails() is the authorization relation and fails closed when a bounded
        // grant meets an operation without params (§6.3 step 4).
        if (result.id !== g.id) {
            if (entails({ id: result.id }, { id: g.id }).entails) {
                result.id = g.id; // g is narrower
            } else if (!entails({ id: g.id }, { id: result.id }).entails) {
                throw new SemanticsError('no_overlap');
            }
            // otherwise result stays the narrower identifier
        }

        // §7 rule 6: intersect params. `!= null` (not truthiness): a present-but-
        // empty params object declares no constraint and must not displace an
        // accumulated bound (P11; intersect-008/-009).
        if (result.params != null && g.params != null) {
            const intersected: Record<string, unknown> = {};
            for (const [k, rv] of Object.entries(result.params)) {
                if (k in g.params) {
                    intersected[k] = intersectValue(rv, g.params[k]);
                } else {
                    intersected[k] = rv;
                }
            }
            for (const [k, gv] of Object.entries(g.params)) {
                if (!(k in result.params)) {
                    intersected[k] = gv;
                }
            }
            result.params = intersected;
        } else if (g.params == null) {
            // g declares no constraint at all (params absent): keep accumulated.
        } else {
            // result is unconstrained (params absent), adopt g's params.
            result.params = g.params;
        }

        // §6.6 BoundMeet (rev CLC-1.14): union keys, meet shared ones.
        const rb = result.param_bounds ?? {};
        const gb = g.param_bounds ?? {};
        if (Object.keys(rb).length > 0 && Object.keys(gb).length > 0) {
            result.param_bounds = intersectBounds(rb, gb);
        } else if (Object.keys(gb).length > 0) {
            result.param_bounds = { ...gb };
        }

        // §7 rule 3: constraints are conjunctive, so the merge is a set union —
        // every constraint of every source stays in force.
        const merged = new Set([...(result.constraints ?? []), ...(g.constraints ?? [])]);
        result.constraints = [...merged];
    }

    return result;
}

// validateConstraint checks a constraint against §8.1's type×value grammar
// (rev CLC-1.2): an unrecognized type → unknown_constraint; a recognized
// type whose value is out of grammar → invalid_constraint.
export function validateConstraint(c: string): void {
    const parts = c.split(':');
    if (parts.length < 2 || !RECOGNIZED_CONSTRAINT_IDENTITIES.has(`${parts[0]}:${parts[1]}`)) {
        throw new SemanticsError('unknown_constraint');
    }
    switch (parts[1]) {
        case 'max_rows':
            // Strict JSON non-negative integer, exactly one token (§8.1
            // value-grammar table), and inside the I-JSON range: the operand is
            // not exempt from layer-7 closure, so an over-bound ceiling would
            // be rounded before the "op <= grant" comparison.
            if (parts.length !== 3 || !isStrictJSONInteger(parts[2])
                || exceedsIJSONIntegerBound(parts[2])) {
                throw new SemanticsError(`invalid_constraint: ${c}`);
            }
            break;
        case 'time': {
            // Value = JSON array of ≤32 {start,end} UTC daily windows (§8.1).
            const joined = constraintParams(c);
            if (!joined.startsWith('window:') || !validTimeWindowJSON(joined.slice('window:'.length))) {
                throw new SemanticsError(`invalid_constraint: ${c}`);
            }
            break;
        }
        case 'network': {
            // Value = JSON array of ≤32 CIDR strings (§8.1).
            const joined = constraintParams(c);
            if (!joined.startsWith('cidr:') || !validCIDRListJSON(joined.slice('cidr:'.length))) {
                throw new SemanticsError(`invalid_constraint: ${c}`);
            }
            break;
        }
    }
}

// checkConstraint evaluates a known constraint against an operation (§8.1).
// §8.1 defines the v1 known types; only max_rows has an auth-side evaluator
// here (time/network are recognized-but-unevaluated — they surface via the
// decision's unresolved field, §8.4).  rev CLC-1.2: max_rows uses a strict
// integer and fails closed when the op carries no max_rows value.
export function checkConstraint(c: string, op: Operation): string | null {
    const parts = c.split(':');
    // Defensive identity gate (rev CLC-1.3): validateConstraint is
    // authoritative and rejects non-core schemes first, so this is
    // unreachable via authorize.
    if (!RECOGNIZED_CONSTRAINT_IDENTITIES.has(`${parts[0]}:${parts[1]}`)) {
        return null;
    }
    const constraintType = parts[1];
    if (constraintType === 'max_rows') {
        if (parts.length !== 3 || !isStrictJSONInteger(parts[2])) {
            // Unreachable via authorize (validateConstraint rejects the grant
            // with invalid_constraint first); defensive no-op.
            return null;
        }
        const maxVal = parseInt(parts[2], 10);
        const rows = op.params?.max_rows;
        if (rows === undefined || rows === null) {
            // Op-absent max_rows → fail closed (§8.1 value-grammar table).
            return 'max_rows:violated';
        }
        // Op-side value domain (rev CLC-1.4): a row count must be a finite
        // non-negative integer; anything else cannot be shown to satisfy the
        // constraint, so it fails closed instead of passing unchecked.
        if (typeof rows !== 'number' || !Number.isFinite(rows) ||
            !Number.isInteger(rows) || rows < 0) {
            return 'max_rows:violated';
        }
        if (rows > maxVal) {
            return 'max_rows:violated';
        }
    }
    return null;
}

// coreEvaluatesConstraint reports whether the v1 core has an evaluator for a
// constraint's type (§8.1).  Only max_rows is core-evaluated; time/network
// are recognized-but-unevaluated and surface via unresolved (§8.4).
function coreEvaluatesConstraint(c: string): boolean {
    const parts = c.split(':');
    if (parts.length < 2) {
        return false;
    }
    return parts[0] === RESERVED_SCHEME && parts[1] === 'max_rows';
}

// constraintParams: a constraint's value part — everything after
// `scheme:type:` — with JSON colons preserved (rejoined from the colon-split
// parts; rev CLC-1.2 fixes the kind of corruption that chopped window arrays
// on inner colons).  Callers strip the type-specific domain crumb
// (`window:` / `cidr:`).
function constraintParams(c: string): string {
    const parts = c.split(':');
    if (parts.length < 3) {
        return '';
    }
    return parts.slice(2).join(':');
}

// isStrictJSONInteger: canonical JSON non-negative integer — digits only, no
// sign, no fraction, no exponent, no leading zero (rev CLC-1.2 value
// grammar).  Deliberately stricter than parseFloat, which accepts "10abc"
// and "1e3".
function isStrictJSONInteger(s: string): boolean {
    if (s === '') {
        return false;
    }
    if (s.length > 1 && s[0] === '0') {
        return false;
    }
    return /^[0-9]+$/.test(s);
}

const MAX_TIME_WINDOWS = 32;
const MAX_CIDR_LIST = 32;
const TIME_OF_DAY_RE = /^([01]?[0-9]|2[0-3]):[0-5][0-9](:[0-5][0-9])?$/;

// validTimeWindowJSON validates the time constraint's value grammar (§8.1,
// rev CLC-1.3): a non-empty JSON array of ≤32 objects, each exactly
// {start,end} of a time-of-day (HH:MM[:SS]) treated as UTC, daily-repeating.
// Each segment is SAME-DAY: startSod < endSod where the reserved end "00:00"
// denotes next-day midnight (86400s) — a single segment may not cross
// midnight (22:00→06:00 is invalid and must be split), the full-day segment
// 00:00→00:00 is invalid, and the list must be ascending and non-overlapping
// (touching allowed).
function validTimeWindowJSON(raw: string): boolean {
    let segments: unknown;
    try {
        segments = JSON.parse(raw);
    } catch (e) {
        return false;
    }
    if (!Array.isArray(segments) || segments.length === 0 || segments.length > MAX_TIME_WINDOWS) {
        return false;
    }
    let prevEnd = -1;
    for (const s of segments) {
        if (!isPlainObject(s)) {
            return false;
        }
        const keys = Object.keys(s).sort();
        if (keys.length !== 2 || keys[0] !== 'end' || keys[1] !== 'start') {
            return false;
        }
        const start = s['start'];
        const end = s['end'];
        if (typeof start !== 'string' || typeof end !== 'string') {
            return false;
        }
        if (!TIME_OF_DAY_RE.test(start) || !TIME_OF_DAY_RE.test(end)) {
            return false;
        }
        const startSod = secondsOfDay(start);
        let endSod = secondsOfDay(end);
        if (end === '00:00') {
            endSod = 86400; // reserved: next-day midnight
        }
        if (startSod >= endSod) {
            return false; // same-day start before end
        }
        if (start === '00:00' && end === '00:00') {
            return false; // full-day segment is invalid
        }
        if (prevEnd >= 0 && startSod < prevEnd) {
            return false; // not ascending / overlapping (touching allowed)
        }
        prevEnd = endSod;
    }
    return true;
}

// secondsOfDay converts an HH:MM[:SS] string to seconds since midnight.
function secondsOfDay(t: string): number {
    const p = t.split(':').map((x) => parseInt(x, 10));
    const s = p.length === 3 ? p[2] : 0;
    return p[0] * 3600 + p[1] * 60 + s;
}

const IPV4_CIDR_RE = /^([0-9]{1,3}\.){3}[0-9]{1,3}\/([0-9]|[12][0-9]|3[0-2])$/;
const IPV6_SHAPE_RE = /^[0-9a-fA-F:]+$/;

function validIPv4Octets(ip: string): boolean {
    for (const p of ip.split('.')) {
        const n = Number(p);
        if (!Number.isInteger(n) || n < 0 || n > 255) {
            return false;
        }
    }
    return true;
}

// validCIDRString validates a numeric CIDR string (shape-only, §8.1 value
// grammar; the core does not evaluate network constraints — that is the
// scheme's job per §11).  Plugs the stdlib-IP-parse gap: parsed entirely by
// hand so the Go/Python/TS accept sets stay identical.
function validCIDRString(s: string): boolean {
    const slash = s.lastIndexOf('/');
    if (slash <= 0 || slash === s.length - 1) {
        return false;
    }
    const ipPart = s.slice(0, slash);
    const prefix = s.slice(slash + 1);
    if (!isStrictJSONInteger(prefix)) {
        return false;
    }
    const mask = parseInt(prefix, 10);
    if (mask < 0 || mask > 128) {
        return false;
    }
    if (ipPart.includes(':')) {
        if (mask > 128) {
            return false;
        }
        // Shape-only: allow "::"-compressed forms; reject a lone trailing ":".
        return IPV6_SHAPE_RE.test(ipPart) && !(ipPart.endsWith(':') && !ipPart.endsWith('::'));
    }
    if (mask > 32) {
        return false;
    }
    return IPV4_CIDR_RE.test(s) && validIPv4Octets(ipPart);
}

// validCIDRListJSON validates the network constraint's value grammar: a
// non-empty JSON array of ≤32 numeric CIDR strings.
function validCIDRListJSON(raw: string): boolean {
    let list: unknown;
    try {
        list = JSON.parse(raw);
    } catch (e) {
        return false;
    }
    if (!Array.isArray(list) || list.length === 0 || list.length > MAX_CIDR_LIST) {
        return false;
    }
    return list.every((e) => typeof e === 'string' && validCIDRString(e));
}

// isParamsLevelReason reports whether an entailment failure is a params-level
// reason (propagated by authorize) rather than an ID-level reason (collapsed
// to capability_not_authorized per CLC-v1 §9 step 3 + §9.3 note).
export function isParamsLevelReason(reason: string): boolean {
    const prefixes = [
        'params_missing',
        'undeclared_param',
        'params_exceed_grant',
        'empty_bound_denies_class',
        'not_in_enum',
        'invalid_params_null',
        'invalid_params_duplicate_key',
        'invalid_params_number',
        'invalid_params_size',
        'unsupported_language_revision',
        // rev CLC-1.10/1.14: extended-bound reason codes are params-level too.
        'params_cardinality',
        'params_out_of_range',
        'params_not_multiple',
        'invalid_params_binding',
    ];
    return prefixes.some((p) => reason.startsWith(p));
}

// authorize evaluates the decision function per CLC-v1 §9.
export function authorize(
    effectiveGrant: Grant | null | undefined,
    op: Operation | null | undefined,
): Decision {
    // Single effective grant (§9.3 single-grant path).
    return authorizeSet([effectiveGrant], op);
}

// authorizeJSONText is the normative entry point for a caller that holds the
// operation's params as JSON text: validateRawParams runs the §6.2
// input-boundary checks on that text and returns the decoded object, so one
// call covers the boundary and the decision.  Prefer it over JSON.parse
// followed by authorizeSet, because the parse is lossy for exactly the inputs
// §6.2 refuses (§6.2 item 7).  rawParams may be empty for an operation that
// carries no params; a refusal is returned as deny with the §6.2 reason code.
export function authorizeJSONText(
    grants: Array<Grant | null | undefined>,
    opId: string,
    rawParams = '',
): Decision {
    // §9 (clc-1.20) order: the grant-side pre-check resolves first, then the
    // §6.2 boundary checks on the received text, then step 1's
    // operation-identifier validation.
    if (!grants.some((g) => g && g.id)) {
        return { verdict: VERDICT_DENY, reason: 'capability_not_authorized' };
    }
    if (!rawParams) {
        return authorizeSet(grants, { id: opId });
    }
    let params: Record<string, unknown>;
    try {
        params = validateRawParams(rawParams);
    } catch (error) {
        if (error instanceof SemanticsError) {
            return { verdict: VERDICT_DENY, reason: error.message };
        }
        throw error;
    }
    return authorizeSet(grants, { id: opId, params });
}

// The caller must already have run the §6.2 input-boundary checks on the text
// it received, if it received text.  A params value that has been through a
// JSON decoder no longer carries the information those checks use: a decoder
// that repairs an invalid surrogate or octet produces a value indistinguishable
// from a legitimate U+FFFD (§6.2 item 7).  A caller holding the raw text should
// call authorizeJSONText.
//
// authorizeSet evaluates the §9.3 multi-grant aggregation (rev CLC-1.3):
//   - grants all absent (null or empty id) → deny capability_not_authorized
//     (resolved before any layer check, per §9.3 pre-check);
//   - otherwise operation layer-1 validation runs first (id, params null);
//   - each grant whose id covers the operation is a covering grant; params
//     (paramsSubset) then constraints (validate/check) are evaluated;
//   - ANY covering grant whose params+constraints fully allow authorizes the
//     operation (union semantics);
//   - residual obligations (recognized-but-unevaluated constraints) union
//     across the covering-and-allowing grants → allow_unresolved;
//   - if no covering grant allows: params/constraint-level denials surface as
//     the first covering grant's reason in canonical (input) order; grants
//     that did not cover collapse to capability_not_authorized.
export function authorizeSet(
    grants: Array<Grant | null | undefined>,
    op: Operation | null | undefined,
): Decision {
    if (!grants.some((g) => g && g.id)) {
        return { verdict: VERDICT_DENY, reason: 'capability_not_authorized' };
    }

    // Absent operation → fail-closed (layer 1).
    if (op == null || !op.id) {
        return { verdict: VERDICT_DENY, reason: 'missing_capability_id' };
    }

    // Step 1: validate the operation. The specific layer-1 code is propagated
    // (missing / unsupported_wildcard / invalid_capability_id).
    try {
        validateCapabilityID(op.id);
    } catch (e) {
        return { verdict: VERDICT_DENY, reason: (e as SemanticsError).message };
    }

    // Validate operation params for null (§9.3 layer 6).
    try {
        validateParams(op.params);
    } catch (e) {
        return { verdict: VERDICT_DENY, reason: (e as SemanticsError).message };
    }

    // Step 2/3 across the grant set.
    const unresolved: string[] = [];
    let denyReasonFirst = ''; // first covering-grant params/constraint-layer denial (input order)
    let anyAllowed = false;
    for (const g of grants) {
        if (!g || !g.id) {
            continue;
        }
        const result = entails(g, op);
        if (!result.entails) {
            const reason = result.reason ?? '';
            if (isParamsLevelReason(reason) && !denyReasonFirst) {
                denyReasonFirst = reason;
            }
            continue;
        }

        // Evaluate constraints (layer 11; §9 step 4, rev CLC-1.3).
        let failed = false;
        const pg: string[] = [];
        for (const c of g.constraints ?? []) {
            try {
                validateConstraint(c);
            } catch (e) {
                failed = true;
                if (!denyReasonFirst) {
                    denyReasonFirst = (e as SemanticsError).message;
                }
                break;
            }
            const violation = checkConstraint(c, op);
            if (violation) {
                failed = true;
                if (!denyReasonFirst) {
                    denyReasonFirst = violation;
                }
                break;
            }
            if (!coreEvaluatesConstraint(c)) {
                pg.push(c);
            }
        }
        if (failed) {
            continue;
        }
        // This covering grant authorizes the operation; keep scanning so the
        // residual-obligation union is stable across grant order.
        anyAllowed = true;
        unresolved.push(...pg);
    }

    if (!anyAllowed) {
        if (denyReasonFirst) {
            return { verdict: VERDICT_DENY, reason: denyReasonFirst };
        }
        return { verdict: VERDICT_DENY, reason: 'capability_not_authorized' };
    }
    const uniq = [...new Set(unresolved)].sort(utf8ByteCompare);
    if (uniq.length > 0) {
        return { verdict: VERDICT_ALLOW_UNRESOLVED, unresolved: uniq };
    }
    return { verdict: VERDICT_ALLOW };
}
// Resolution is a consumer's per-obligation report to resolve() (§8.5, rev
// CLC-1.11).
export interface Resolution {
    constraint: string;
    status: 'satisfied' | 'violated' | 'unknown';
}

const VALID_RESOLUTION_STATUSES = new Set(['satisfied', 'violated', 'unknown']);
const RFC3339_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;

function validNow(now: string): Date | null {
    if (!RFC3339_RE.test(now)) {
        return null;
    }
    const d = new Date(now);
    if (Number.isNaN(d.getTime())) {
        return null;
    }
    return d;
}

// evalCoreTimeWindow returns true (in window) / false (outside) when c is a
// core-recognized §8.1 time:window obligation, else null (not core-evaluable).
function evalCoreTimeWindow(c: string, now: Date): boolean | null {
    try {
        validateConstraint(c);
    } catch {
        return null;
    }
    const parts = c.split(':');
    if (parts.length < 2 || `${parts[0]}:${parts[1]}` !== `${RESERVED_SCHEME}:time`) {
        return null;
    }
    const joined = constraintParams(c);
    if (!joined.startsWith('window:')) {
        return null;
    }
    let segments: Array<{ start: string; end: string }>;
    try {
        segments = JSON.parse(joined.slice('window:'.length));
    } catch {
        return null;
    }
    const sod = now.getUTCHours() * 3600 + now.getUTCMinutes() * 60 + now.getUTCSeconds();
    for (const seg of segments) {
        const start = secondsOfDay(seg.start);
        let end = secondsOfDay(seg.end);
        if (seg.end === '00:00') {
            end = 86400;
        }
        if (sod >= start && sod < end) {
            return true;
        }
    }
    return false;
}

function violatedReason(c: string): string {
    const parts = c.split(':');
    if (parts.length >= 2 && parts[1]) {
        return `${parts[1]}:violated`;
    }
    return 'violated';
}

function stricterStatus(a: 'satisfied' | 'violated' | 'unknown', b: 'satisfied' | 'violated' | 'unknown'): 'satisfied' | 'violated' | 'unknown' {
    const rank: Record<string, number> = { violated: 2, satisfied: 1, unknown: 0 };
    return rank[b] > rank[a] ? b : a;
}

// resolve collapses a decision's §8.4 obligations with consumer reports and an
// optional clock (§8.5, rev CLC-1.11).  Deterministic, fail-closed, idempotent
// and monotone; terminal deny/allow decisions pass through unchanged; it
// neither invents nor drops obligations.
export function resolve(
    decision: Decision,
    resolutions: Resolution[] = [],
    now?: string | null,
): Decision {
    // Rule 1: terminal verdicts are fixed.
    if (decision.verdict === VERDICT_DENY || decision.verdict === VERDICT_ALLOW) {
        return { ...decision };
    }
    if (decision.verdict !== VERDICT_ALLOW_UNRESOLVED) {
        return { verdict: VERDICT_DENY, reason: 'invalid_resolution' };
    }

    // Rule 2: malformed input fails closed, before any discharge.
    for (const r of resolutions) {
        if (!r || !r.constraint || !VALID_RESOLUTION_STATUSES.has(r.status)) {
            return { verdict: VERDICT_DENY, reason: 'invalid_resolution' };
        }
    }
    let nowDate: Date | null = null;
    if (now !== undefined && now !== null) {
        nowDate = validNow(now);
        if (nowDate === null) {
            return { verdict: VERDICT_DENY, reason: 'invalid_timestamp' };
        }
    }

    // Rules 3-5: status per obligation, most-restrictive-first.
    const obligations = [...new Set(decision.unresolved ?? [])].sort(utf8ByteCompare);
    const remainder: string[] = [];
    for (const o of obligations) {
        let status: 'satisfied' | 'violated' | 'unknown' = 'unknown';
        for (const r of resolutions) {
            if (r.constraint === o) {
                status = stricterStatus(status, r.status);
            }
        }
        if (nowDate !== null) {
            const clock = evalCoreTimeWindow(o, nowDate);
            if (clock === true) {
                status = stricterStatus(status, 'satisfied');
            } else if (clock === false) {
                status = stricterStatus(status, 'violated');
            }
        }
        if (status === 'violated') {
            return { verdict: VERDICT_DENY, reason: violatedReason(o) };
        }
        if (status !== 'satisfied') {
            remainder.push(o);
        }
    }

    if (remainder.length === 0) {
        return { verdict: VERDICT_ALLOW };
    }
    return { verdict: VERDICT_ALLOW_UNRESOLVED, unresolved: remainder };
}

// utf8ByteCompare orders two strings by their UTF-8 encodings, octet by
// octet (§7.1, rev CLC-1.15).  JavaScript's default `<`/`sort()` compares
// UTF-16 code units, which places supplementary-plane characters (surrogate
// pairs, first unit U+D800–U+DBFF) BEFORE U+E000–U+FFFF characters although
// their code points are higher; UTF-8 octet order equals code-point order for
// well-formed text and is the collation all three implementations share.
const utf8Encoder = new TextEncoder();
function utf8ByteCompare(a: string, b: string): number {
    const ba = utf8Encoder.encode(a);
    const bb = utf8Encoder.encode(b);
    const n = Math.min(ba.length, bb.length);
    for (let i = 0; i < n; i++) {
        if (ba[i] !== bb[i]) {
            return ba[i] - bb[i];
        }
    }
    return ba.length - bb.length;
}

// constraintUnion is the derived chain-constraint projection (§7.1, rev
// CLC-1.12): the normalized union of every constraint string carried by the
// grants in chain — duplicates folded, sorted in UTF-8 byte order (rev
// CLC-1.15 pins the collation).  A projection, not a meet: it compares no
// identifiers or params, reads no constraint values and checks no
// containment.  An empty chain fails closed with absent_source (§7 rule 5).
export function constraintUnion(chain: Grant[]): string[] {
    if (chain.length === 0) {
        throw new SemanticsError('absent_source');
    }
    const out = new Set<string>();
    for (const g of chain) {
        for (const c of g.constraints ?? []) {
            out.add(c);
        }
    }
    return [...out].sort(utf8ByteCompare);
}

// authorizeWithChain is the fused chain check (§13.11, rev CLC-1.13, CLC-D):
// each adjacent hop is checked with contains(), and the operation is
// authorized against intersect(chain).  An empty chain denies absent_source;
// the first hop whose containment fails ends the call with that hop's §13.5
// reason code (before op validation); an intersect refusal is returned as
// deny(reason).  Judging the operation against the intersection is what brings
// every ancestor's params and constraints into force — constraints are outside
// containment (a union axis), so authorizing against the leaf alone would be
// unsound.
export function authorizeWithChain(chain: Grant[], op: Operation): Decision {
    if (chain.length === 0) {
        return { verdict: VERDICT_DENY, reason: 'absent_source' };
    }
    for (let i = 0; i + 1 < chain.length; i++) {
        const r = contains(chain[i], chain[i + 1]);
        if (!r.contains) {
            return { verdict: VERDICT_DENY, reason: r.reason ?? 'child_exceeds_parent' };
        }
    }
    let effective: Grant;
    try {
        effective = intersect(chain);
    } catch (e) {
        return { verdict: VERDICT_DENY, reason: (e as Error).message };
    }
    return authorize(effective, op);
}

// --- Declared parameter domains (CLC-1.19 §6.7) ------------------------------
//
// The declaration is applied as a pre-comparison normalization: a value whose
// domain has a numeric normal form is rewritten, and the ordinary relations then
// run unchanged.  `quantity` is normalized to its number; the three string-shaped
// domains (`decimal-string`, `subdomain`, `path-prefix`) are decided in the
// *WithDomains pre-check and then neutralized so the ordinary relation does not
// re-compare them by shape.  A domain name the revision does not define is
// refused with `unsupported_domain`.

export interface DomainSpec {
    domain: string;
    unit?: string;
}

export type DomainMap = Record<string, DomainSpec>;

const IMPLEMENTED_DOMAINS = new Set([
    'bound', 'enum', 'exact', 'quantity',
    'decimal-string', 'subdomain', 'path-prefix',
]);

const STRING_DOMAINS = new Set(['decimal-string', 'subdomain', 'path-prefix']);

function parseDecimal(s: string): { n: bigint; e: number } | null {
    const m = /^([+-]?)(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$/.exec(s);
    if (!m) return null;
    const frac = m[3] ?? '';
    const digits = (m[2] + frac).replace(/^0+(?=\d)/, '');
    const n = (m[1] === '-' ? -1n : 1n) * BigInt(digits === '' ? '0' : digits);
    const e = (m[4] ? parseInt(m[4], 10) : 0) - frac.length;
    return { n, e };
}

function compareDecimal(a: { n: bigint; e: number }, b: { n: bigint; e: number }): number {
    const e = Math.min(a.e, b.e);
    const A = a.n * 10n ** BigInt(a.e - e);
    const B = b.n * 10n ** BigInt(b.e - e);
    return A < B ? -1 : A > B ? 1 : 0;
}

function cleanPath(p: string): boolean {
    if (!p.startsWith('/')) return false;
    if (p.length > 1 && p.endsWith('/')) return false;
    for (const seg of p.split('/').slice(1)) {
        if (seg === '' || seg === '.' || seg === '..') return false;
    }
    return true;
}

function stringDomainCovers(domain: string, parent: unknown, child: unknown): [boolean, string] {
    if (typeof parent !== 'string' || typeof child !== 'string') {
        return [false, 'invalid_params_binding'];
    }
    if (domain === 'decimal-string') {
        const p = parseDecimal(parent);
        const c = parseDecimal(child);
        if (!p || !c) return [false, 'invalid_params_binding'];
        return compareDecimal(c, p) <= 0 ? [true, ''] : [false, 'params_exceed_grant'];
    }
    if (domain === 'subdomain') {
        if (/\s/.test(parent) || /\s/.test(child)) {
            return [false, 'invalid_params_binding'];
        }
        const p = parent.toLowerCase().replace(/\.$/, '');
        const c = child.toLowerCase().replace(/\.$/, '');
        if (!p || !c || [...p.split('.'), ...c.split('.')].some((x) => x === '')) {
            return [false, 'invalid_params_binding'];
        }
        return c === p || c.endsWith(`.${p}`) ? [true, ''] : [false, 'params_exceed_grant'];
    }
    if (domain === 'path-prefix') {
        if (!cleanPath(parent) || !cleanPath(child)) return [false, 'invalid_params_binding'];
        const p = parent === '/' ? '/' : parent.replace(/\/$/, '');
        return child === p || child.startsWith(p === '/' ? '/' : `${p}/`)
            ? [true, '']
            : [false, 'params_exceed_grant'];
    }
    return [false, 'unsupported_domain'];
}

export function normalizeForDomains(
    params: Record<string, unknown> | undefined,
    dm: DomainMap,
): [Record<string, unknown> | undefined, string] {
    if (!params || Object.keys(dm).length === 0) return [params, ''];
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(params)) {
        const spec = dm[k];
        if (!spec) {
            out[k] = v;
            continue;
        }
        if (spec.domain === 'bound' || spec.domain === 'enum' || spec.domain === 'exact') {
            out[k] = v;
            continue;
        }
        if (STRING_DOMAINS.has(spec.domain)) {
            out[k] = v;
            continue;
        }
        if (!IMPLEMENTED_DOMAINS.has(spec.domain)) return [undefined, 'unsupported_domain'];
        if (typeof v !== 'object' || v === null || Array.isArray(v)) {
            return [undefined, 'invalid_params_binding'];
        }
        const q = v as Record<string, unknown>;
        const val = q.value;
        const unit = q.unit;
        if (typeof val !== 'number' || !Number.isFinite(val) || typeof unit !== 'string' || unit.length === 0) {
            return [undefined, 'invalid_params_binding'];
        }
        if (unit !== spec.unit) return [undefined, 'unit_mismatch'];
        let scale = 0;
        if ('scale' in q) {
            const s = q.scale;
            if (typeof s !== 'number' || !Number.isInteger(s)) return [undefined, 'invalid_params_binding'];
            scale = s;
        }
        out[k] = val * 10 ** -scale;
    }
    return [out, ''];
}

export function authorizeSetWithDomains(grants: Grant[], op: Operation, dm: DomainMap): Decision {
    const opParams: Record<string, unknown> = { ...(op.params ?? {}) };
    const norm: Grant[] = [];
    for (const g of grants) {
        if (g.param_bounds && Object.keys(g.param_bounds).some((k) => k in dm)) {
            return { verdict: 'deny', reason: 'invalid_params_binding' } as Decision;
        }
        const gParams: Record<string, unknown> = { ...(g.params ?? {}) };
        let usable = true;
        for (const [name, spec] of Object.entries(dm)) {
            if (!STRING_DOMAINS.has(spec.domain)) continue;
            if (!(name in gParams) || !(name in opParams)) continue;
            const [ok, reason] = stringDomainCovers(spec.domain, gParams[name], opParams[name]);
            if (!ok) {
                if (reason === 'invalid_params_binding') {
                    return { verdict: 'deny', reason } as Decision;
                }
                usable = false;
                break;
            }
            gParams[name] = 'domain-covered';
            opParams[name] = 'domain-covered';
        }
        if (!usable) continue;
        const [params, reason] = normalizeForDomains(gParams, dm);
        if (reason) return { verdict: 'deny', reason } as Decision;
        norm.push({ ...g, params });
    }
    if (grants.length > 0 && norm.length === 0) {
        return { verdict: 'deny', reason: 'params_exceed_grant' } as Decision;
    }
    const [params, reason] = normalizeForDomains(opParams, dm);
    if (reason) return { verdict: 'deny', reason } as Decision;
    return authorizeSet(norm, { ...op, params });
}

export function entailsWithDomains(grant: Grant, op: Operation, dm: DomainMap): MatchResult {
    const gp: Record<string, unknown> = { ...(grant.params ?? {}) };
    const opp: Record<string, unknown> = { ...(op.params ?? {}) };
    for (const [name, spec] of Object.entries(dm)) {
        if (!STRING_DOMAINS.has(spec.domain)) continue;
        if (!(name in gp) || !(name in opp)) continue;
        const [ok, reason] = stringDomainCovers(spec.domain, gp[name], opp[name]);
        if (!ok) return { entails: false, reason } as MatchResult;
        gp[name] = 'domain-covered';
        opp[name] = 'domain-covered';
    }
    const [gp2, r1] = normalizeForDomains(gp, dm);
    if (r1) return { entails: false, reason: r1 } as MatchResult;
    const [opp2, r2] = normalizeForDomains(opp, dm);
    if (r2) return { entails: false, reason: r2 } as MatchResult;
    return entails({ ...grant, params: gp2 }, { ...op, params: opp2 });
}

export function containsWithDomains(
    parent: Grant,
    child: Grant,
    parentDm: DomainMap,
    childDm: DomainMap,
): ContainmentResult {
    const pbConflict = (g: Grant, gdm: DomainMap): boolean =>
        !!g.param_bounds && Object.keys(g.param_bounds).some((k) => k in gdm);
    if (pbConflict(parent, parentDm) || pbConflict(child, childDm)) {
        return { contains: false, reason: 'params_not_narrower' } as ContainmentResult;
    }
    const pp: Record<string, unknown> = { ...(parent.params ?? {}) };
    const cp: Record<string, unknown> = { ...(child.params ?? {}) };
    for (const [name, pspec] of Object.entries(parentDm)) {
        const cspec = childDm[name];
        if (!cspec) continue;
        if (pspec.domain !== cspec.domain) {
            return { contains: false, reason: 'params_not_narrower' } as ContainmentResult;
        }
        if (STRING_DOMAINS.has(pspec.domain) && name in pp && name in cp) {
            const [ok] = stringDomainCovers(pspec.domain, pp[name], cp[name]);
            if (!ok) return { contains: false, reason: 'params_not_narrower' } as ContainmentResult;
            pp[name] = 'domain-covered';
            cp[name] = 'domain-covered';
        }
    }
    const [pp2, r1] = normalizeForDomains(pp, parentDm);
    if (r1) return { contains: false, reason: 'params_not_narrower' } as ContainmentResult;
    const [cp2, r2] = normalizeForDomains(cp, childDm);
    if (r2) return { contains: false, reason: 'params_not_narrower' } as ContainmentResult;
    return contains({ ...parent, params: pp2 }, { ...child, params: cp2 });
}


// =============================================================================
// Go-parity layer — 1:1 port of the Go reference implementation
// (`register/semantics`, CLC-1.19).  Function names, argument order, reason
// strings and layer precedence mirror the Go exports; only the error carrier
// differs (Go returns `error`, this file throws SemanticsError).
// =============================================================================


// --- register/semantics/semantics.go: ValidateGrantParams / ---              |
//     ValidateOperationParams / ConstraintWithin                              |

// Go `ValidateGrantParams`: null-value check (§5.2) plus the §6.2 step 4 caps
// on the decoded-object path (§6.2 step 6).
export function validateGrantParams(params?: Record<string, unknown> | null): void {
    validateParams(params);
}

// Go `ValidateOperationParams`: identical body to ValidateGrantParams — both
// entry points MUST reject the caps.
export function validateOperationParams(params?: Record<string, unknown> | null): void {
    validateParams(params);
}

// Go `ConstraintWithin(value, bound) error`.
//
// Publication-boundary check: a rule's constraint value must not exceed the
// signer's constraint value, using the same JSON subset semantic as §5.2
// valueSubset.  A null bound is nominal (any value accepted); an explicitly
// empty bound ({} or []) denies the class, exactly like §5.2.
export function constraintWithin(value: unknown, bound: unknown): void {
    if (value === null || value === undefined) {
        throw new SemanticsError('invalid_params_null');
    }
    if (bound === null || bound === undefined) return;
    const [ok, reason] = valueSubset(value, bound);
    if (!ok) throw new SemanticsError(reason);
}


// --- register/semantics/obligations.go ---------------------------------------

// §3 scheme grammar, shared with capability ids (P7: one definition, consumed
// everywhere).  Mirrors Go's `capabilitySchemeRE`.
const CAPABILITY_SCHEME_RE = /^[A-Za-z0-9-]+\/[A-Za-z0-9-]+-v[0-9]+$/;

// Go `Obligations(d) []string` — an independent copy of the §8.4 obligation
// list (empty for deny and for a fully evaluated allow).
export function obligations(d: Decision): string[] {
    return [...(d.unresolved ?? [])];
}

// Go `ConstraintIdentity(c) (string, error)` — the (scheme,type) identity of a
// constraint.  A constraint that does not carry a parseable identity cannot be
// dispatched to any evaluator, so it is reported as an unknown obligation
// rather than passed along as text.
export function constraintIdentity(c: string): string {
    const parts = c.split(':');
    if (parts.length < 2 || parts[0] === '' || parts[1] === '') {
        throw new SemanticsError(`obligation_unknown: ${JSON.stringify(c)}`);
    }
    if (!CAPABILITY_SCHEME_RE.test(parts[0])) {
        throw new SemanticsError(`obligation_unknown: ${JSON.stringify(c)}`);
    }
    for (const r of parts[1]) {
        if (!/[A-Za-z0-9_-]/.test(r)) {
            throw new SemanticsError(`obligation_unknown: ${JSON.stringify(c)}`);
        }
    }
    return `${parts[0]}:${parts[1]}`;
}

// Go `ObligationIdentities(d) ([]string, error)` — the sorted, deduplicated
// (scheme,type) identities of the decision's obligations.
export function obligationIdentities(d: Decision): string[] {
    const seen = new Set<string>();
    const out: string[] = [];
    for (const c of obligations(d)) {
        const ident = constraintIdentity(c);
        if (seen.has(ident)) continue;
        seen.add(ident);
        out.push(ident);
    }
    out.sort();
    return out;
}

// Go `checkDecisionShape(d) error` — enforces the §8.4 relation between the
// verdict and the obligation list.
export function checkDecisionShape(d: Decision): void {
    const ids = obligationIdentities(d);
    if (d.verdict === VERDICT_ALLOW || d.verdict === VERDICT_DENY) {
        if (ids.length > 0) {
            throw new SemanticsError(`obligation_shape: verdict ${d.verdict} carries obligations ${JSON.stringify(ids)}`);
        }
    } else if (d.verdict === VERDICT_ALLOW_UNRESOLVED) {
        if (ids.length === 0) {
            throw new SemanticsError('obligation_shape: allow_unresolved without obligations');
        }
    } else {
        throw new SemanticsError(`obligation_shape: unknown verdict ${JSON.stringify(d.verdict)}`);
    }
}

// Go `Discharge(d, understood) error` — whether a consumer may act.
//
// A decision with no obligations always discharges.  Every obligation on an
// allow_unresolved decision must be covered by `understood`; otherwise the
// consumer must deny (XACML §2.13).
export function discharge(d: Decision, understood: string[]): void {
    const ids = obligationIdentities(d);
    checkDecisionShape(d);
    if (d.verdict !== VERDICT_ALLOW_UNRESOLVED) return;
    const have = new Set(understood);
    for (const ident of ids) {
        if (!have.has(ident)) {
            throw new SemanticsError(
                `obligation_unknown: ${ident} (the consumer must understand, can and will discharge it)`);
        }
    }
}


// --- register/semantics/combine.go -------------------------------------------

export const COMBINING_DENY_OVERRIDES = 'deny-overrides';
export const COMBINING_PERMIT_OVERRIDES = 'permit-overrides';
export const COMBINING_FIRST_APPLICABLE = 'first-applicable';
export const DEFAULT_COMBINING_ALGORITHM = COMBINING_DENY_OVERRIDES;

const COMBINING_ALGORITHMS = new Set([
    COMBINING_DENY_OVERRIDES,
    COMBINING_PERMIT_OVERRIDES,
    COMBINING_FIRST_APPLICABLE,
]);

function hasObligations(decisions: Decision[]): boolean {
    return decisions.some((d) => (d.unresolved ?? []).length > 0);
}

function combineDenyOverrides(decisions: Decision[]): Decision {
    let collected: string[] = [];
    let sawAllow = false;
    for (const d of decisions) {
        if (d.verdict === VERDICT_DENY) {
            // Deny wins outright; its reason is the reported one.
            return { verdict: VERDICT_DENY, reason: d.reason ?? '' };
        }
        if (d.verdict === VERDICT_ALLOW_UNRESOLVED) {
            collected = collected.concat(obligations(d));
        } else if (d.verdict === VERDICT_ALLOW) {
            sawAllow = true;
        }
    }
    if (collected.length > 0) {
        return { verdict: VERDICT_ALLOW_UNRESOLVED, unresolved: [...new Set(collected)].sort() };
    }
    if (sawAllow) return { verdict: VERDICT_ALLOW };
    // Unreachable while the verdict set is closed, but the fallback must not
    // be allow.
    return { verdict: VERDICT_DENY, reason: 'capability_not_authorized' };
}

function combinePermitOverrides(decisions: Decision[]): Decision {
    let collected: string[] = [];
    let firstDeny: Decision | null = null;
    for (let i = 0; i < decisions.length; i++) {
        const d = decisions[i];
        if (d.verdict === VERDICT_ALLOW) {
            // A later allow would drop the obligations already collected.
            if (collected.length > 0 || hasObligations(decisions.slice(i + 1))) {
                throw new SemanticsError('combining_would_drop_obligations');
            }
            return { verdict: VERDICT_ALLOW };
        }
        if (d.verdict === VERDICT_ALLOW_UNRESOLVED) {
            collected = collected.concat(obligations(d));
        } else if (d.verdict === VERDICT_DENY) {
            if (firstDeny === null) firstDeny = d;
        }
    }
    if (firstDeny !== null) {
        return { verdict: VERDICT_DENY, reason: firstDeny.reason ?? '' };
    }
    if (collected.length > 0) {
        return { verdict: VERDICT_ALLOW_UNRESOLVED, unresolved: [...new Set(collected)].sort() };
    }
    return { verdict: VERDICT_DENY, reason: 'capability_not_authorized' };
}

// Go `Combine(alg, decisions...) (Decision, error)`.
//
// Applies a named combining algorithm to independently decided sources.
// Every decision must satisfy the §8.4 shape; a malformed one fails closed.
export function combine(algorithm: string, decisions: Decision[]): Decision {
    if (!COMBINING_ALGORITHMS.has(algorithm)) {
        throw new SemanticsError(`unknown_combining_algorithm: ${JSON.stringify(algorithm)}`);
    }
    if (decisions.length === 0) {
        throw new SemanticsError('no_decisions');
    }
    for (let i = 0; i < decisions.length; i++) {
        try {
            checkDecisionShape(decisions[i]);
        } catch (e) {
            if (e instanceof Error) throw new SemanticsError(`decision ${i}: ${e.message}`);
            throw e;
        }
    }
    if (algorithm === COMBINING_FIRST_APPLICABLE) return decisions[0];
    if (algorithm === COMBINING_PERMIT_OVERRIDES) return combinePermitOverrides(decisions);
    return combineDenyOverrides(decisions);
}


// --- register/semantics/evidence.go ------------------------------------------

export const EVIDENCE_SCHEME = 'varwof/evidence-v1';
export const EVIDENCE_FRESHNESS = `${EVIDENCE_SCHEME}:freshness`;
export const EVIDENCE_CONSUMPTION = `${EVIDENCE_SCHEME}:consumption`;
export const EVIDENCE_QUORUM = `${EVIDENCE_SCHEME}:quorum`;
export const EVIDENCE_EXCLUSION = `${EVIDENCE_SCHEME}:exclusion`;

// Bounds max_age_sec so the seconds arithmetic below cannot wrap.  An absurdly
// large age is a grammar error, not a wrap-around freshness answer.
export const MAX_EVIDENCE_AGE_SECONDS = 1_000_000_000; // ~31.7 years

export const EVIDENCE_SATISFIED = 'satisfied';
export const EVIDENCE_VIOLATED = 'violated';
export const EVIDENCE_UNKNOWN = 'unknown';

export type EvidenceVerdict = typeof EVIDENCE_SATISFIED | typeof EVIDENCE_VIOLATED | typeof EVIDENCE_UNKNOWN;

// Go `EvidenceFact` — one natively verified artifact reduced to the fields the
// core may evaluate over.  Presenter labels are not represented at all, so they
// cannot be counted by accident.
export interface EvidenceFact {
    type: string;
    subject: string;
    issued_at: string;
    verified: boolean;
}

// Go `EvidenceContext` — the inputs the core does not read for itself.
export interface GoEvidenceContext {
    now?: string;
    initiator?: string;
    executor?: string;
}

export interface EvidenceEvaluation {
    constraint: string;
    verdict: EvidenceVerdict;
    reason?: string;
}

// RFC 8785 / RATS instants are RFC3339 *with* an offset.  A naive (offset-less)
// stamp is not an instant — Go rejects it at unmarshal time.
const UTC_Z_RE = /Z$/;

function isUTCInstantString(s: unknown): boolean {
    if (typeof s !== 'string') return false;
    return UTC_Z_RE.test(s);
}


function parseRFC3339(s?: string | null): Date | null {
    if (!s || typeof s !== 'string') return null;
    if (!RFC3339_RE.test(s)) return null;
    const t = Date.parse(s);
    return Number.isNaN(t) ? null : new Date(t);
}

// Go's zero `time.Time` (year 1).  A context that pinned no clock reads as this
// instant, which is how the freshness comparisons below fail closed.
const ZERO_TIME = new Date(-62135596800000);

// Go `ValidateEvidenceConstraint(c) error` — the closed value grammar of the
// four evidence-side types.  An unrecognized (scheme,type) is an error, never a
// silent pass.
export function validateEvidenceConstraint(c: string): void {
    const parts = c.split(':');
    if (parts.length < 2) {
        throw new SemanticsError(`invalid_evidence_constraint: ${JSON.stringify(c)}`);
    }
    const identity = `${parts[0]}:${parts[1]}`;
    if (identity === EVIDENCE_FRESHNESS) {
        if (parts.length !== 4 || parts[2] !== 'sec') {
            throw new SemanticsError(
                `invalid_evidence_constraint: ${JSON.stringify(c)} (want ${EVIDENCE_SCHEME}:freshness:sec:<n>)`);
        }
        if (!isStrictJSONInteger(parts[3])) {
            throw new SemanticsError(
                `invalid_evidence_constraint: ${JSON.stringify(c)} (max age must be a non-negative integer)`);
        }
        if (Number(parts[3]) > MAX_EVIDENCE_AGE_SECONDS) {
            throw new SemanticsError(
                `invalid_evidence_constraint: ${JSON.stringify(c)} (max age exceeds ${MAX_EVIDENCE_AGE_SECONDS} seconds)`);
        }
    } else if (identity === EVIDENCE_CONSUMPTION) {
        if (parts.length !== 3 || parts[2] !== 'once') {
            throw new SemanticsError(
                `invalid_evidence_constraint: ${JSON.stringify(c)} (want ${EVIDENCE_SCHEME}:consumption:once)`);
        }
    } else if (identity === EVIDENCE_QUORUM) {
        if (parts.length !== 4 || parts[2] !== 'distinct') {
            throw new SemanticsError(
                `invalid_evidence_constraint: ${JSON.stringify(c)} (want ${EVIDENCE_SCHEME}:quorum:distinct:<n>)`);
        }
        if (!isStrictJSONInteger(parts[3]) || Number(parts[3]) < 2) {
            throw new SemanticsError(
                `invalid_evidence_constraint: ${JSON.stringify(c)} (a quorum is greater than one)`);
        }
    } else if (identity === EVIDENCE_EXCLUSION) {
        if (parts.length !== 3 || (parts[2] !== 'initiator' && parts[2] !== 'executor')) {
            throw new SemanticsError(
                `invalid_evidence_constraint: ${JSON.stringify(c)} (want ${EVIDENCE_SCHEME}:exclusion:initiator|executor)`);
        }
    } else {
        throw new SemanticsError(`invalid_evidence_constraint: ${JSON.stringify(c)}`);
    }
}

// Go `eligible` — keeps the facts a verifier actually established
// (AEC §9.4.f: only eligible components contribute).
function evidenceEligible(facts: EvidenceFact[]): EvidenceFact[] {
    return facts.filter((f) => f.verified === true);
}

// Go `distinctSubjects` — counts integrity-protected subject identifiers.  An
// empty subject is ineligible.
function distinctSubjects(facts: EvidenceFact[]): Set<string> {
    const out = new Set<string>();
    for (const f of evidenceEligible(facts)) {
        if (f.subject) out.add(f.subject);
    }
    return out;
}

// Go `EvaluateEvidenceConstraint(c, facts, ctx) (EvidenceEvaluation, error)`.
//
// Evaluates one evidence constraint over the eligible facts of a single
// evidence role.  A malformed constraint throws; a recognized-but-external one
// returns verdict=unknown with reason `evidence_not_core_evaluated`.
export function evaluateEvidenceConstraint(
    c: string,
    facts: EvidenceFact[],
    ctx: GoEvidenceContext = {},
): EvidenceEvaluation {
    validateEvidenceConstraint(c);
    const parts = c.split(':');
    const identity = `${parts[0]}:${parts[1]}`;
    const out: EvidenceEvaluation = { constraint: c, verdict: EVIDENCE_SATISFIED };

    if (identity === EVIDENCE_FRESHNESS) {
        const maxAge = Number(parts[3]) * 1000;
        // Go takes `ctx.Now` from the caller; an absent clock reads as the zero
        // instant, which makes any real issuance "future" — fail closed, never
        // a silent pass.
        const now = parseRFC3339(ctx.now) ?? ZERO_TIME;
        const fs = evidenceEligible(facts);
        for (const f of fs) {
            const t = parseRFC3339(f.issued_at);
            if (t === null) {
                out.verdict = EVIDENCE_VIOLATED; out.reason = 'freshness:no_issuance_time'; return out;
            }
            if (t > now) {
                out.verdict = EVIDENCE_VIOLATED; out.reason = 'freshness:future_issued'; return out;
            }
            if (now.getTime() - t.getTime() > maxAge) {
                out.verdict = EVIDENCE_VIOLATED; out.reason = 'freshness:stale'; return out;
            }
        }
        if (fs.length === 0) {
            // Nothing eligible to be fresh: the requirement is unfilled.
            out.verdict = EVIDENCE_VIOLATED; out.reason = 'freshness:no_eligible_fact'; return out;
        }
        return out;
    }

    if (identity === EVIDENCE_QUORUM) {
        const threshold = Number(parts[3]);
        const distinct = distinctSubjects(facts);
        if (distinct.size < threshold) {
            out.verdict = EVIDENCE_VIOLATED;
            out.reason = `quorum:distinct_subjects=${distinct.size}<threshold=${threshold}`;
            return out;
        }
        return out;
    }

    if (identity === EVIDENCE_EXCLUSION) {
        const who = parts[2];
        const excluded = who === 'initiator' ? ctx.initiator : ctx.executor;
        if (!excluded) {
            // The boundary-owned identity was not supplied.  Absence is never
            // "not excluded": exclusion cannot be established, so it is unknown.
            out.verdict = EVIDENCE_UNKNOWN; out.reason = 'exclusion:identity_not_supplied'; return out;
        }
        for (const subject of distinctSubjects(facts)) {
            if (subject === excluded) {
                out.verdict = EVIDENCE_VIOLATED; out.reason = `exclusion:${who}_is_approver`; return out;
            }
        }
        return out;
    }

    // evidenceConsumption: durable one-time state lives at the enforcement
    // point; the core must not answer it.  Reported as a residual obligation,
    // never as satisfied.
    out.verdict = EVIDENCE_UNKNOWN;
    out.reason = 'evidence_not_core_evaluated';
    return out;
}

// Go `CoreEvaluatesEvidenceConstraint(c) bool` — whether this revision has an
// evaluator for the constraint.  Unrecognized constraints report false.
export function coreEvaluatesEvidenceConstraint(c: string): boolean {
    try {
        validateEvidenceConstraint(c);
    } catch {
        return false;
    }
    const parts = c.split(':');
    return `${parts[0]}:${parts[1]}` !== EVIDENCE_CONSUMPTION;
}

// Go `EvidenceFactsOfRole(facts, role) []EvidenceFact` — selects the facts
// filling one evidence role; callers scope first and evaluate second.
export function evidenceFactsOfRole(facts: EvidenceFact[], role: string): EvidenceFact[] {
    return facts.filter((f) => f.type === role);
}


// --- register/semantics/record.go --------------------------------------------
//
// Representation note: Go carries `Digest.Value` as `[]byte`, which
// json.Marshal renders as standard base64 with padding.  This port therefore
// carries the digest value as that same base64 text, so a canonical
// re-encoding of a record is byte-identical to Go's and round-trips without a
// lossy bytes<->string step.

export const RECORD_LANG = 'clc-v1';
export const DIGEST_ALG_SHA256 = 'sha-256';

export interface Digest {
    alg: string;
    value: string;
}

// Go `Digest` — a hash over a canonical byte string.  `value` is the
// standard-base64 text of the digest bytes.
export function digest(alg: string = DIGEST_ALG_SHA256, value = ''): Digest {
    return { alg, value };
}

// Go `(Digest) Equal(o)`.
export function digestEqual(d: Digest | undefined | null, other: Digest | undefined | null): boolean {
    return (d?.alg ?? '') === (other?.alg ?? '') && (d?.value ?? '') === (other?.value ?? '');
}

// Go `DigestOf(v) (Digest, error)` — the SHA-256 of v's canonical (JCS,
// RFC 8785) JSON encoding.
export function digestOf(value: unknown): Digest {
    const raw = Buffer.from(canonicalJSON(value), 'utf8');
    return { alg: DIGEST_ALG_SHA256, value: createHash('sha256').update(raw).digest('base64') };
}

// Go `DigestOfCanonical(canonical []byte) Digest` — hashes bytes already known
// to be canonical, so Record does not encode the inputs twice.
export function digestOfCanonical(canonical: string | Uint8Array): Digest {
    const raw = typeof canonical === 'string' ? Buffer.from(canonical, 'utf8') : Buffer.from(canonical);
    return { alg: DIGEST_ALG_SHA256, value: createHash('sha256').update(raw).digest('base64') };
}

// Go `digestUsable(d) bool` — an algorithm tag and a non-empty value.
export function digestUsable(d?: Digest | null): d is Digest {
    return !!d && !!d.alg && !!d.value;
}

function digestHex(value: unknown): string {
    // Go's `hex.EncodeToString(d.Value)`.  A value that is not decodable
    // base64 is keyed literally: it can never equal a valid digest's key, so a
    // malformed digest stays refused rather than silently colliding with a
    // real one.
    if (typeof value !== 'string' || value === '') return String(value ?? '');
    try {
        // Node's base64 decoder accepts both the standard and the urlsafe
        // alphabet, so hex-identical digests key identically regardless of
        // which spelling produced them.
        const raw = Buffer.from(value, 'base64');
        const want = value.replace(/=+$/, '');
        if (raw.toString('base64').replace(/=+$/, '') !== want &&
            raw.toString('base64url').replace(/=+$/, '') !== want) {
            // A stray non-alphabet character would have been silently
            // discarded; refuse the value instead of letting two digests share
            // a key.
            return value;
        }
        return raw.toString('hex');
    } catch {
        return value;
    }
}

// Go `digestKey(d) string` — `alg + ":" + hex(value)`.
export function digestKey(d?: Digest | null): string {
    return `${d?.alg ?? ''}:${digestHex(d?.value)}`;
}

// Helper: build a Digest from the hex form used by in-toto subjects.
export function digestFromHex(alg: string, hexvalue: string): Digest {
    return { alg, value: Buffer.from(hexvalue, 'hex').toString('base64') };
}


// --- register/semantics/context.go -------------------------------------------

// Go `EpochIDOf(v uint64) *uint64`.
//
// Go uses a pointer so a legitimate epoch id of zero is distinguishable from
// "not used"; TypeScript carries that distinction as the literal `0` versus an
// absent key, so the function is an identity with the documented contract.
export function epochIDOf(v: number): number {
    return v;
}

export interface DecisionContext {
    at?: string;
    max_age_sec?: number;
    nonce?: string;
    epoch_id?: number;
    snapshot_digest?: Digest;
}

export function decisionContext(
    at = '', maxAgeSec = 0, nonce = '',
    epochId?: number, snapshotDigest?: Digest,
): DecisionContext {
    const ctx: DecisionContext = { at, max_age_sec: maxAgeSec, nonce };
    if (epochId !== undefined) ctx.epoch_id = epochId;
    if (snapshotDigest !== undefined) ctx.snapshot_digest = snapshotDigest;
    return ctx;
}

// Bounds a nonce the same way §6.2 bounds other inputs, so a hostile peer
// cannot inflate the record.
export const MAX_CONTEXT_NONCE_BYTES = 512;

// Go `(DecisionContext) IsZero() bool` — pins no freshness mechanism.
export function contextIsZero(ctx: DecisionContext): boolean {
    // `At` is a `time.Time`, so Go's JSON encoding always writes it: a context
    // that pinned no clock reads back as year 1's zero instant, which must not
    // be mistaken for a pinned `at`.
    const parsed = ctx.at ? parseRFC3339(ctx.at) : null;
    const atIsZero = !ctx.at
        ? true
        : parsed !== null && parsed.getTime() === parseRFC3339(ZERO_TIME_INSTANT)!.getTime();
    return atIsZero && !ctx.nonce && ctx.epoch_id === undefined;
}

// Go `(DecisionContext) Validate() error`.
export function validateDecisionContext(ctx: DecisionContext): void {
    if ((ctx.max_age_sec ?? 0) < 0) throw new SemanticsError('context_shape: negative max_age_sec');
    if ((ctx.max_age_sec ?? 0) > 0 && !ctx.at) throw new SemanticsError('context_shape: max_age_sec without at');
    if (contextIsZero(ctx)) throw new SemanticsError('context_missing');
    if (ctx.at) {
        const atp = parseRFC3339(ctx.at);
        if (atp === null) {
            throw new SemanticsError('context_not_utc: at carries an unparseable instant');
        }
        if (!isUTCInstantString(ctx.at)) {
            throw new SemanticsError('context_not_utc: at carries location ');
        }
    }
    if (ctx.snapshot_digest !== undefined && !digestUsable(ctx.snapshot_digest)) {
        throw new SemanticsError('context_shape: incomplete snapshot digest');
    }
    if (ctx.nonce && Buffer.byteLength(ctx.nonce, 'utf8') > MAX_CONTEXT_NONCE_BYTES) {
        throw new SemanticsError(`context_shape: nonce longer than ${MAX_CONTEXT_NONCE_BYTES} bytes`);
    }
}

// Go `(DecisionContext) Fresh(now time.Time) error`.
//
// `now` is supplied by the caller (the core never reads a clock).  A context
// that pinned only a nonce or an epoch id has no clock claim to check: this
// throws `context_no_clock` rather than passing.
export function freshContext(ctx: DecisionContext, now: string): void {
    validateDecisionContext(ctx);
    const at = parseRFC3339(ctx.at);
    if (at === null) throw new SemanticsError('context_no_clock');
    const when = parseRFC3339(now);
    if (when === null) throw new SemanticsError('invalid_timestamp');
    if (when < at) {
        throw new SemanticsError(`context_future: context at ${ctx.at}, checking instant ${now}`);
    }
    const maxAge = ctx.max_age_sec ?? 0;
    if (maxAge > 0) {
        const age = (when.getTime() - at.getTime()) / 1000;
        if (age > maxAge) throw new SemanticsError(`context_stale: age ${fmtDuration(age)} exceeds ${fmtDuration(maxAge)}`);
    }
}

// Go `(DecisionContext) Digest() (Digest, error)` — binds the context so a
// record can identify exactly which freshness input it was decided under.
function durationFrac(value: number, base: number, digits: number): string {
    if (value === 0) return '';
    const whole = Math.floor(value / base);
    const frac = value % base;
    if (frac === 0) return String(whole);
    return `${whole}.${String(frac).padStart(digits, '0').replace(/0+$/, '')}`;
}

// Go's `time.Duration.String()`: the reference prints an age or a bound in unit
// form (`2m0s`, `1m0s`), never as a raw count of seconds.
function fmtDuration(seconds: number): string {
    let ns = Math.round(seconds * 1e9);
    if (ns === 0) return '0s';
    const neg = ns < 0;
    if (neg) ns = -ns;
    let body: string;
    if (ns < 1e3) body = `${ns}ns`;
    else if (ns < 1e6) body = `${durationFrac(ns, 1e3, 3)}µs`;
    else if (ns < 1e9) body = `${durationFrac(ns, 1e6, 6)}ms`;
    else {
        const secs = Math.floor(ns / 1e9);
        const frac = durationFrac(ns % 1e9, 1e9, 9);
        if (secs < 60) body = `${secs}${frac}s`;
        else if (secs < 3600) body = `${Math.floor(secs / 60)}m${secs % 60}${frac}s`;
        else body = `${Math.floor(secs / 3600)}h${Math.floor(secs % 3600 / 60)}m${secs % 60}${frac}s`;
    }
    return neg ? `-${body}` : body;
}

// Go's `DecisionContext` JSON.  `At` is a `time.Time` struct, which
// encoding/json never omits, so a context without a pinned instant still
// carries year 1's zero time.
export const ZERO_TIME_INSTANT = '0001-01-01T00:00:00Z';

export function contextWire(ctx: DecisionContext): DecisionContext {
    const out: DecisionContext = { ...ctx, at: ctx.at || ZERO_TIME_INSTANT };
    if (!out.max_age_sec) delete out.max_age_sec;
    if (!out.nonce) delete out.nonce;
    if (out.epoch_id === undefined) delete out.epoch_id;
    if (out.snapshot_digest === undefined) delete out.snapshot_digest;
    return out;
}

export function contextDigest(ctx: DecisionContext): Digest {
    validateDecisionContext(ctx);
    return digestOf(contextWire(ctx));
}


// --- register/semantics/sources.go -------------------------------------------

export interface SourceRef {
    kind: string;
    id: string;
    issuer?: string;
    digest: Digest;
    references?: Digest[];
}

export interface SourceLink {
    from: Digest;
    to: Digest;
}

export interface SourceChain {
    sources: SourceRef[];
    links?: SourceLink[];
}

function referencesDigest(refs: Digest[] | undefined, want: Digest): boolean {
    return (refs ?? []).some((r) => digestEqual(r, want));
}

function detectCycle(byDigest: Map<string, SourceRef>, edges: Map<string, string[]>): void {
    const WHITE = 0, GREY = 1, BLACK = 2;
    const color = new Map<string, number>();

    const visit = (node: string): void => {
        color.set(node, GREY);
        for (const nxt of edges.get(node) ?? []) {
            const state = color.get(nxt) ?? WHITE;
            if (state === GREY) throw new SemanticsError(`source_chain_cycle: ${byDigest.get(nxt)?.id}`);
            if (state === WHITE) visit(nxt);
        }
        color.set(node, BLACK);
    };

    for (const node of edges.keys()) {
        if ((color.get(node) ?? WHITE) === WHITE) visit(node);
    }
}

// Go `(SourceChain) Validate() error` — the chain's structure and, in
// particular, that every claimed relation is backed by the source's own
// references.
export function validateSourceChain(chain: SourceChain): void {
    const sources = chain.sources ?? [];
    if (sources.length === 0) throw new SemanticsError('source_chain_empty');
    const byDigest = new Map<string, SourceRef>();
    for (const s of sources) {
        if (!s.kind || !s.id) {
            throw new SemanticsError(`source_shape: kind/id required (got "${s.kind ?? ''}"/"${s.id ?? ''}")`);
        }
        if (!digestUsable(s.digest)) {
            throw new SemanticsError(`source_shape: source ${s.kind}/${s.id} has no usable digest`);
        }
        const key = digestKey(s.digest);
        if (byDigest.has(key)) throw new SemanticsError(`source_duplicate: ${key}`);
        byDigest.set(key, s);
    }

    const edges = new Map<string, string[]>();
    for (const l of chain.links ?? []) {
        const fromKey = digestKey(l.from), toKey = digestKey(l.to);
        const src = byDigest.get(fromKey), dst = byDigest.get(toKey);
        if (!src || !dst) throw new SemanticsError(`source_dangling_link: ${fromKey} -> ${toKey}`);
        if (!referencesDigest(src.references, dst.digest)) {
            throw new SemanticsError(`source_edge_unbacked: ${src.id} does not name ${dst.id}`);
        }
        if (!edges.has(fromKey)) edges.set(fromKey, []);
        edges.get(fromKey)!.push(toKey);
    }

    detectCycle(byDigest, edges);
}

// Go `(SourceChain) Digest() (Digest, error)` — the sorted node identities plus
// the sorted links, hashed, never the inline material.
export function sourceChainDigest(chain: SourceChain): Digest {
    validateSourceChain(chain);
    // Go builds `nodeID{kind,id,alg,hex(value)}` and sorts on the hex value, so
    // the sort key and the hashed bytes are both hex here.
    const nodes = (chain.sources ?? []).map((s) => ({
        kind: s.kind, id: s.id, alg: s.digest.alg, value: digestHex(s.digest.value),
    }));
    nodes.sort((a, b) =>
        a.kind < b.kind ? -1 : a.kind > b.kind ? 1 :
        a.id < b.id ? -1 : a.id > b.id ? 1 :
        a.value < b.value ? -1 : a.value > b.value ? 1 : 0);
    const links = (chain.links ?? [])
        .map((l) => `${digestKey(l.from)}->${digestKey(l.to)}`)
        .sort();
    const payload: Record<string, unknown> = { sources: nodes };
    if (links.length > 0) payload.links = links;
    return digestOf(payload);
}

// Go `(SourceChain) StandingOn(from Digest) ([]SourceRef, error)`.
//
// The walk follows the "artifact names authority" direction, so it returns the
// artifact first and ends at a source that names nothing.  A source that names
// more than one other source in the chain has no single path.
export function standingOn(chain: SourceChain, from: Digest): SourceRef[] {
    validateSourceChain(chain);
    const byDigest = new Map<string, SourceRef>();
    for (const s of chain.sources) byDigest.set(digestKey(s.digest), s);
    const named = new Map<string, SourceRef[]>();
    for (const l of chain.links ?? []) {
        const fromKey = digestKey(l.from), toKey = digestKey(l.to);
        if (!named.has(fromKey)) named.set(fromKey, []);
        named.get(fromKey)!.push(byDigest.get(toKey)!);
    }

    let key = digestKey(from);
    if (!byDigest.has(key)) throw new SemanticsError(`source_dangling_link: ${key}`);
    let current = byDigest.get(key)!;
    const path: SourceRef[] = [];
    const seen = new Set<string>();
    for (;;) {
        key = digestKey(current.digest);
        if (seen.has(key)) throw new SemanticsError(`source_chain_cycle: ${current.id}`);
        seen.add(key);
        path.push(current);
        const next = named.get(key) ?? [];
        if (next.length === 0) return path;
        if (next.length === 1) { current = next[0]; continue; }
        throw new SemanticsError(`source_chain_branch: ${current.id} names ${next.length} sources`);
    }
}


// --- register/semantics/record.go (record construction) ----------------------

export interface RecordInputs {
    grants: Grant[];
    operations: Operation[];
    context?: DecisionContext;
    sources?: SourceChain;
    requirement_digest?: Digest;
}

export interface DecisionRecord {
    ver: string;
    lang: string;
    inputs: RecordInputs;
    input_digest: Digest;
    verdict: string;
    reason?: string;
    // `RecordConstraints.Unresolved` is `,omitempty`: an empty residual
    // channel writes as `{}` and never as `{"unresolved": []}`.
    constraints: { unresolved?: string[] };
}

export interface RecordOptions {
    context?: DecisionContext;
    sources?: SourceChain;
    requirement?: Requirement;
}

// Go `RecordInputs` — the frozen input of a decision.  The field names are the
// record's public schema, not an internal detail.
// Go's `Grant` JSON: only the declared members exist, and the optional ones
// carry `,omitempty`, so a null or empty `params` is not written at all.  The
// record hashes the bytes a Go holder would have written.
function grantWire(g: Grant): Grant {
    const out: Grant = { id: g.id ?? '' };
    if (g.params) out.params = g.params;
    if (g.param_bounds) out.param_bounds = g.param_bounds;
    if (g.constraints && g.constraints.length) out.constraints = [...g.constraints];
    return out;
}

function operationWire(op: Operation): Operation {
    const out: Operation = { id: op.id ?? '' };
    if (op.params) out.params = op.params;
    return out;
}

function digestWire(d?: Digest | null): Digest {
    return { alg: d?.alg ?? '', value: d?.value } as Digest;
}

function refWire(r: SourceRef): SourceRef {
    const out: SourceRef = { kind: r.kind ?? '', id: r.id ?? '', digest: digestWire(r.digest) } as SourceRef;
    if (r.issuer) out.issuer = r.issuer;
    if (r.references && r.references.length) out.references = r.references.map(digestWire);
    return out;
}

function sourcesWire(ch: SourceChain): SourceChain {
    const out: SourceChain = { sources: (ch.sources ?? []).map(refWire) } as SourceChain;
    if (ch.links && ch.links.length) {
        out.links = ch.links.map((l) => ({ from: digestWire(l.from), to: digestWire(l.to) }));
    }
    return out;
}

export function recordInputs(
    grants: Grant[], op: Operation,
    context?: DecisionContext, sources?: SourceChain, requirementDigest?: Digest,
): RecordInputs {
    const out: RecordInputs = {
        grants: grants.map(grantWire), operations: [operationWire(op)],
    };
    if (context !== undefined) out.context = contextWire(context);
    if (sources !== undefined) out.sources = sourcesWire(sources);
    if (requirementDigest !== undefined) out.requirement_digest = requirementDigest;
    return out;
}

// Go `record(grants, op, opts, requirementDigest) (DecisionRecord, error)`.
//
// The verdict/reason/unresolved are copied from AuthorizeSet unchanged, never
// recomputed or reworded here.
function buildRecord(
    grants: Grant[], op: Operation,
    context?: DecisionContext, sources?: SourceChain,
    requirement?: Requirement,
): DecisionRecord {
    // Normalize before encoding: a null slice would encode as null and then
    // hash differently from the empty list it decodes back to.
    const g: Grant[] = grants ?? [];
    const reqDigest = requirement !== undefined ? requirementDigest(requirement) : undefined;
    const inputs = recordInputs(g, op, context, sources, reqDigest);
    const canonical = canonicalJSON(inputs);
    const frozen = JSON.parse(canonical) as RecordInputs;
    if (!frozen.grants) frozen.grants = [];

    const rec: DecisionRecord = {
        ver: CLC_REVISION,
        lang: RECORD_LANG,
        inputs: frozen,
        input_digest: digestOfCanonical(canonical),
        verdict: '',
        constraints: {},
    };
    const decision = authorizeSet(frozen.grants, frozen.operations[0]);
    rec.verdict = decision.verdict;
    if (decision.reason) rec.reason = decision.reason;
    rec.constraints = (decision.unresolved ?? []).length
        ? { unresolved: [...(decision.unresolved ?? [])] } : {};
    return rec;
}

// Go `RecordWith(grants, op, opts) (DecisionRecord, error)`.
//
// Both the freshness context and the authorization source chain are validated
// before anything is written: a chain whose claimed relations its own bytes do
// not back is refused, not recorded.
export function recordWith(grants: Grant[], op: Operation, opts: RecordOptions = {}): DecisionRecord {
    if (opts.context !== undefined) validateDecisionContext(opts.context);
    if (opts.sources !== undefined) validateSourceChain(opts.sources);
    return buildRecord(grants, op, opts.context, opts.sources, opts.requirement);
}

// Go `Record(grants, op) (DecisionRecord, error)`.
export function record(grants: Grant[], op: Operation): DecisionRecord {
    return recordWith(grants, op);
}

// Go `RecordWithContext(grants, op, ctx) (DecisionRecord, error)`.
export function recordWithContext(grants: Grant[], op: Operation, ctx: DecisionContext): DecisionRecord {
    return recordWith(grants, op, { context: ctx });
}

// Go `(DecisionRecord) CanonicalBytes() ([]byte, error)` — the stable handle a
// later step signs, or compares between implementations.
export function recordCanonicalBytes(rec: DecisionRecord): string {
    return canonicalJSON(rec);
}

// Go `(DecisionRecord) Recompute() (Decision, error)` — re-runs the language
// over the record's frozen inputs.  It needs nothing outside the record.
export function recordRecompute(rec: DecisionRecord): Decision {
    const operations = rec.inputs?.operations ?? [];
    if (operations.length !== 1) {
        throw new SemanticsError(`record_operation_count: ${operations.length} operations`);
    }
    if (!revisionCompatible(rec.ver)) {
        throw new SemanticsError(`record_unsupported_revision: ${rec.ver}`);
    }
    return authorizeSet(rec.inputs.grants ?? [], operations[0]);
}

// Go `(DecisionRecord) Verify() error` — the digest must match the frozen
// inputs, and re-running the language must reproduce the verdict, reason and
// residual obligations byte for byte.
export function recordVerify(rec: DecisionRecord): void {
    const recomputed = recordRecompute(rec);
    const want = digestOf(rec.inputs);
    const recorded = rec.input_digest ?? { alg: '', value: '' };
    if (!digestEqual(want, recorded)) {
        throw new SemanticsError(
            `record_input_digest_mismatch: recorded ${recorded.alg}/${recorded.value}, ` +
            `recomputed ${want.alg}/${want.value}`);
    }
    if (recomputed.verdict !== rec.verdict || (recomputed.reason ?? '') !== (rec.reason ?? '')) {
        throw new SemanticsError(
            `record_verdict_mismatch: recorded ${JSON.stringify(rec.verdict)}/${JSON.stringify(rec.reason)}, ` +
            `recomputed ${JSON.stringify(recomputed.verdict)}/${JSON.stringify(recomputed.reason)}`);
    }
    const got = [...(rec.constraints?.unresolved ?? [])];
    const wantUnresolved = [...(recomputed.unresolved ?? [])];
    if (got.length !== wantUnresolved.length || got.some((v, i) => v !== wantUnresolved[i])) {
        throw new SemanticsError(
            `record_verdict_mismatch: recorded unresolved ${JSON.stringify(got)}, ` +
            `recomputed ${JSON.stringify(wantUnresolved)}`);
    }
}

// Go `(DecisionRecord) VerifyAsOf(now) error` — additionally requires the
// decision context to still be fresh at `now` (RATS §10).
export function recordVerifyAsOf(rec: DecisionRecord, now: string): void {
    recordVerify(rec);
    const ctx = rec.inputs?.context;
    if (!ctx) throw new SemanticsError('context_missing');
    freshContext(ctx, now);
}


// --- register/semantics/requirement.go ---------------------------------------

export const REQUIREMENT_VERSION = 'CLC-REQUIREMENT-v1';

export const MAX_REQUIREMENT_EXPRESSION_BYTES = 512;
export const MAX_REQUIREMENT_NODES = 64;
export const MAX_REQUIREMENT_DEPTH = 8;

// Reason codes that are not already carried by a constraint evaluation.
export const SATISFACTION_REASON_EXPRESSION_FALSE = 'requirement:expression_false';
export const SATISFACTION_REASON_UNSATISFIED = 'requirement:unsatisfied';

export const SATISFACTION_SATISFIED = 'SATISFIED';
export const SATISFACTION_UNSATISFIED = 'UNSATISFIED';

export interface Requirement {
    '@version': string;
    requirement_id: string;
    purpose?: string;
    expression: string;
    constraints?: Array<{ role: string; constraint: string }>;
}

export interface RequirementResult {
    requirement_id?: string;
    digest: Digest;
    verdict: EvidenceVerdict;
    expression: boolean;
    missing_roles?: string[];
    constraints?: EvidenceEvaluation[];
}

const REQUIREMENT_KNOWN_MEMBERS = new Set([
    '@version', 'requirement_id', 'purpose', 'expression', 'constraints',
]);

// Go `isIdentByte` — letters, digits and the separators . : - _.
function isIdentByte(c: number): boolean {
    if ((c >= 0x61 && c <= 0x7A) || (c >= 0x41 && c <= 0x5A) || (c >= 0x30 && c <= 0x39)) return true;
    return c === 0x2E || c === 0x3A || c === 0x2D || c === 0x5F;
}

// Go `tokenizeRequirement`.
function tokenizeRequirement(src: string): string[] {
    const tokens: string[] = [];
    const data = Buffer.from(src, 'utf8');
    let i = 0;
    const n = data.length;
    while (i < n) {
        const c = data[i];
        if (c === 0x20 || c === 0x09 || c === 0x0A || c === 0x0D) {
            i++;
        } else if (c === 0x28 || c === 0x29) { // ( )
            tokens.push(String.fromCharCode(c));
            i++;
        } else if (c === 0x26 || c === 0x7C) { // & |
            // The grammar's symbolic operators are doubled; a single one is not
            // a token.
            if (i + 1 >= n || data[i + 1] !== c) {
                throw new SemanticsError(`requirement_expression: stray ${JSON.stringify(String.fromCharCode(c))}`);
            }
            tokens.push(String.fromCharCode(c).repeat(2));
            i += 2;
        } else if (isIdentByte(c)) {
            const start = i;
            while (i < n && isIdentByte(data[i])) i++;
            tokens.push(data.subarray(start, i).toString('utf8'));
        } else {
            throw new SemanticsError(`requirement_expression: unexpected character ${JSON.stringify(String.fromCharCode(c))}`);
        }
    }
    if (tokens.length === 0) throw new SemanticsError('requirement_expression: empty expression');
    return tokens;
}

type ReqNode = { ident: string } | { op: 'AND' | 'OR'; left: ReqNode; right: ReqNode };

function requirementOperator(tok: string): 'AND' | 'OR' | null {
    if (tok === 'AND' || tok === '&&') return 'AND';
    if (tok === 'OR' || tok === '||') return 'OR';
    return null;
}

// Go `requirementParser` — a bounded, left-to-right parser (AEC §8).
class RequirementParser {
    pos = 0;
    nodes = 0;
    readonly tokens: string[];

    constructor(tokens: string[]) {
        this.tokens = tokens;
    }

    parseExpr(depth: number): ReqNode {
        if (depth > MAX_REQUIREMENT_DEPTH) {
            throw new SemanticsError(`requirement_shape: nesting deeper than ${MAX_REQUIREMENT_DEPTH}`);
        }
        let left = this.parseTerm(depth);
        while (this.pos < this.tokens.length) {
            const op = requirementOperator(this.tokens[this.pos]);
            if (op === null) break;
            this.pos++;
            const right = this.parseTerm(depth);
            this.nodes++;
            if (this.nodes > MAX_REQUIREMENT_NODES) {
                throw new SemanticsError(`requirement_shape: more than ${MAX_REQUIREMENT_NODES} terms`);
            }
            left = { op, left, right };
        }
        return left;
    }

    parseTerm(depth: number): ReqNode {
        if (this.pos >= this.tokens.length) {
            throw new SemanticsError('requirement_expression: unexpected end of expression');
        }
        const tok = this.tokens[this.pos];
        if (tok === '(') {
            this.pos++;
            const inner = this.parseExpr(depth + 1);
            if (this.pos >= this.tokens.length || this.tokens[this.pos] !== ')') {
                throw new SemanticsError('requirement_expression: missing )');
            }
            this.pos++;
            return inner;
        }
        if (tok === ')' || requirementOperator(tok) !== null) {
            throw new SemanticsError(`requirement_expression: expected a term, got ${JSON.stringify(tok)}`);
        }
        this.pos++;
        return { ident: tok };
    }
}

// Go `parseRequirementExpression(in) (*requirementExpr, error)`.
function parseRequirementExpression(src: string): ReqNode {
    if (!src.trim()) throw new SemanticsError('requirement_expression: empty expression');
    const parser = new RequirementParser(tokenizeRequirement(src));
    const expr = parser.parseExpr(0);
    if (parser.pos !== parser.tokens.length) {
        throw new SemanticsError(`requirement_expression: unexpected ${JSON.stringify(parser.tokens[parser.pos])}`);
    }
    return expr;
}

// Go `(requirementExpr) eval(present)` — left-to-right, equal binding.
function exprEval(node: ReqNode, present: (role: string) => boolean): boolean {
    if ('ident' in node) return present(node.ident);
    if (node.op === 'AND') return exprEval(node.left, present) && exprEval(node.right, present);
    return exprEval(node.left, present) || exprEval(node.right, present);
}

function exprRoles(node: ReqNode, acc: Set<string>): void {
    if ('ident' in node) { acc.add(node.ident); return; }
    exprRoles(node.left, acc);
    exprRoles(node.right, acc);
}

// Go `(Requirement) Validate() error` — the version, the identifiers, every
// constraint's value grammar, and that the expression parses within the bounded
// grammar.
export function validateRequirement(req: Requirement): void {
    if (req['@version'] !== REQUIREMENT_VERSION) {
        throw new SemanticsError(`requirement_version: ${JSON.stringify(req['@version'])}`);
    }
    if (!req.requirement_id) throw new SemanticsError('requirement_shape: requirement_id required');
    const expression = req.expression ?? '';
    if (Buffer.byteLength(expression, 'utf8') > MAX_REQUIREMENT_EXPRESSION_BYTES) {
        throw new SemanticsError(`requirement_shape: expression longer than ${MAX_REQUIREMENT_EXPRESSION_BYTES} bytes`);
    }
    parseRequirementExpression(expression);
    const seen = new Set<string>();
    for (const c of req.constraints ?? []) {
        if (!c.role) throw new SemanticsError('requirement_shape: constraint without a role');
        validateEvidenceConstraint(c.constraint ?? '');
        const key = `${c.role}\x00${c.constraint}`;
        if (seen.has(key)) {
            throw new SemanticsError(`requirement_shape: duplicate constraint for role ${JSON.stringify(c.role)}`);
        }
        seen.add(key);
    }
}

// Go `(Requirement) Digest() (Digest, error)` — the requirement profile digest:
// the JCS digest of the complete object.
export function requirementDigest(req: Requirement): Digest {
    validateRequirement(req);
    return digestOf(req);
}

// Go `(Requirement) Roles() ([]string, error)` — the sorted distinct role
// identifiers the expression names.
export function requirementRoles(req: Requirement): string[] {
    const expr = parseRequirementExpression(req.expression ?? '');
    const acc = new Set<string>();
    exprRoles(expr, acc);
    return [...acc].sort();
}

// Go `ParseRequirement(raw []byte) (Requirement, error)`.
//
// Decodes a requirement as a closed object: a member this revision does not
// define is an error, never silently dropped.
export function parseRequirement(raw: unknown): Requirement {
    let obj: unknown;
    if (typeof raw === 'string' || raw instanceof Uint8Array) {
        const text = typeof raw === 'string' ? raw : Buffer.from(raw).toString('utf8');
        obj = JSON.parse(text);
    } else {
        obj = raw;
    }
    if (!isPlainObject(obj)) throw new SemanticsError('requirement_shape: not an object');
    const unknown = Object.keys(obj).filter((k) => !REQUIREMENT_KNOWN_MEMBERS.has(k));
    if (unknown.length > 0) {
        // Go's decoder reports the first unknown member it reaches, spelled the
        // way encoding/json spells it: `json: unknown field "extra"`.
        throw new SemanticsError(`requirement_shape: json: unknown field ${JSON.stringify([...unknown].sort()[0])}`);
    }
    validateRequirement(obj as unknown as Requirement);
    return obj as unknown as Requirement;
}

// Go `EvaluateRequirement(req, facts, ctx) (RequirementResult, error)`.
//
// Decides whether the presented facts fill the relying party's bar.  The
// requirement must come from relying-party configuration: this function takes
// it as an argument and never reads it from the evidence.
//
// Precedence is violated > unknown > satisfied, so no failure degrades toward
// admission.
export function evaluateRequirement(
    req: Requirement, facts: EvidenceFact[], ctx: GoEvidenceContext = {},
): RequirementResult {
    validateRequirement(req);
    const out: RequirementResult = {
        requirement_id: req.requirement_id,
        digest: requirementDigest(req),
        verdict: EVIDENCE_SATISFIED,
        expression: true,
    };

    const expr = parseRequirementExpression(req.expression ?? '');
    const present = (role: string): boolean =>
        evidenceFactsOfRole(facts, role).some((f) => f.verified === true);

    out.expression = exprEval(expr, present);
    if (!out.expression) {
        out.missing_roles = requirementRoles(req).filter((r) => !present(r));
    }

    let unknown = false;
    let violated = false;
    const evaluations: EvidenceEvaluation[] = [];
    for (const c of req.constraints ?? []) {
        const evaluation = evaluateEvidenceConstraint(
            c.constraint, evidenceFactsOfRole(facts, c.role), ctx);
        evaluations.push(evaluation);
        if (evaluation.verdict === EVIDENCE_VIOLATED) violated = true;
        else if (evaluation.verdict === EVIDENCE_UNKNOWN) unknown = true;
    }
    if (evaluations.length > 0) out.constraints = evaluations;

    if (violated || !out.expression) out.verdict = EVIDENCE_VIOLATED;
    else if (unknown) out.verdict = EVIDENCE_UNKNOWN;
    else out.verdict = EVIDENCE_SATISFIED;
    return out;
}

// Go `(RequirementResult) Satisfied() bool` — only an explicit satisfied
// verdict counts, so "unknown" can never be read as "yes".
export function requirementSatisfied(result: RequirementResult): boolean {
    return result.verdict === EVIDENCE_SATISFIED;
}

// Go `(RequirementResult) Satisfaction() Satisfaction` — §10's binary report
// form.
export function requirementSatisfaction(result: RequirementResult): { verdict: string; reason?: string } {
    if (result.verdict === EVIDENCE_SATISFIED) return { verdict: SATISFACTION_SATISFIED };
    if (!result.expression) {
        return { verdict: SATISFACTION_UNSATISFIED, reason: SATISFACTION_REASON_EXPRESSION_FALSE };
    }
    for (const c of result.constraints ?? []) {
        if (c.verdict === EVIDENCE_VIOLATED || c.verdict === EVIDENCE_UNKNOWN) {
            return { verdict: SATISFACTION_UNSATISFIED, reason: c.reason ?? '' };
        }
    }
    return { verdict: SATISFACTION_UNSATISFIED, reason: SATISFACTION_REASON_UNSATISFIED };
}


// --- register/semantics/challenge.go -----------------------------------------

export const CHALLENGE_VERSION = 'CLC-CHALLENGE-v1';

export const MIN_CHALLENGE_NONCE_BYTES = 8;
export const MAX_CHALLENGE_NONCE_BYTES = 128;
export const MAX_CHALLENGE_JITTER_SEC = 300;

export interface ChallengeRetryTiming {
    not_before: string;
    jitter_sec: number;
}

export interface ChallengeRequired {
    id: string;
    constraint?: string;
    reason: string;
}

export interface Challenge {
    '@version': string;
    challenge_id: string;
    nonce: string;
    audience?: string;
    action_digest?: Digest;
    requirement_id?: string;
    requirement_digest?: Digest;
    required: ChallengeRequired[];
    obtain_hints?: string[];
    retry_timing?: ChallengeRetryTiming;
    expires_at: string;
}

export interface ChallengeParams {
    id?: string;
    nonce?: string;
    audience?: string;
    action_digest?: Digest;
    requirementId?: string;
    obtain_hints?: string[];
    retry_timing?: ChallengeRetryTiming;
    now: string;
    ttl_sec?: number;
}

function requireUTC(s: unknown, what: string): Date {
    const str = typeof s === 'string' ? s : null;
    if (what === 'expires_at') {
        if (!str || str === '') throw new SemanticsError('challenge_shape: expires_at required');
    }
    const t = parseRFC3339(str);
    if (t === null) {
        throw new SemanticsError(`challenge_shape: ${what} must be a UTC instant`);
    }
    if (typeof str === 'string' && !isUTCInstantString(str)) {
        if (what === 'expires_at') {
            throw new SemanticsError('challenge_shape: expires_at must be UTC');
        }
        throw new SemanticsError(`challenge_shape: ${what} must be a UTC instant`);
    }
    return t;
}

function isoUTC(t: Date): string {
    return new Date(t.getTime()).toISOString().replace(/\.\d{3}Z$/, 'Z');
}

// Go `(Challenge) Authorizes() bool` — always false; the method exists so that
// call sites cannot read a challenge as a verdict by accident.
export function challengeAuthorizes(_c: Challenge): boolean {
    return false;
}

// Go `(Challenge) Validate() error` — shape and bindings.
export function validateChallenge(c: Challenge): void {
    if (c['@version'] !== CHALLENGE_VERSION) {
        throw new SemanticsError(`challenge_shape: version ${JSON.stringify(c['@version'])}`);
    }
    if (!c.challenge_id) throw new SemanticsError('challenge_shape: challenge_id required');
    const n = Buffer.byteLength(c.nonce ?? '', 'utf8');
    if (n < MIN_CHALLENGE_NONCE_BYTES || n > MAX_CHALLENGE_NONCE_BYTES) {
        throw new SemanticsError(`challenge_shape: nonce must be ${MIN_CHALLENGE_NONCE_BYTES}..${MAX_CHALLENGE_NONCE_BYTES} bytes`);
    }
    if (!digestUsable(c.action_digest)) throw new SemanticsError('challenge_shape: action_digest required');
    if (c.requirement_digest !== undefined && !digestUsable(c.requirement_digest)) {
        throw new SemanticsError('challenge_shape: unusable requirement_digest');
    }
    if (!c.required || c.required.length === 0) throw new SemanticsError('challenge_shape: nothing required');
    for (const item of c.required) {
        if (!item.id) throw new SemanticsError('challenge_shape: required item without an id');
    }
    const expires = requireUTC(c.expires_at, 'expires_at');
    if (c.retry_timing) {
        const notBefore = requireUTC(c.retry_timing.not_before, 'retry_timing.not_before');
        const jitter = c.retry_timing.jitter_sec;
        if (jitter < 0 || jitter > MAX_CHALLENGE_JITTER_SEC) {
            throw new SemanticsError('challenge_shape: jitter_sec out of range');
        }
        if (notBefore > expires) {
            throw new SemanticsError('challenge_shape: retry_timing.not_before is after expiry');
        }
    }
}

// Go `(Challenge) Usable(now time.Time) error` — an expired challenge is dead:
// retrying against it is the load amplification the specification warns about.
export function challengeUsable(c: Challenge, now: string): void {
    validateChallenge(c);
    const when = requireUTC(now, 'now');
    const expires = requireUTC(c.expires_at, 'expires_at');
    if (!(when < expires)) {
        throw new SemanticsError(`challenge_expired: expired at ${c.expires_at}`);
    }
    if (c.retry_timing && when < requireUTC(c.retry_timing.not_before, 'retry_timing.not_before')) {
        throw new SemanticsError(`challenge_retry_not_before: opens at ${c.retry_timing.not_before}`);
    }
}

// Go `(Challenge) Digest() (Digest, error)` — binds the challenge so a caller
// can identify exactly which challenge it answered.
export function challengeDigest(c: Challenge): Digest {
    validateChallenge(c);
    return digestOf(c);
}

function sortedChallengeItems(items: ChallengeRequired[]): ChallengeRequired[] {
    return [...items].sort((a, b) => {
        const ka = `${a.id}\x00${a.constraint ?? ''}\x00${a.reason}`;
        const kb = `${b.id}\x00${b.constraint ?? ''}\x00${b.reason}`;
        return ka < kb ? -1 : ka > kb ? 1 : 0;
    });
}

function buildChallenge(versionItems: ChallengeRequired[], params: ChallengeParams): Challenge {
    const ttl = (params.ttl_sec ?? (params as any).ttlSec ?? 0);
    const c: Challenge = {
        '@version': CHALLENGE_VERSION,
        challenge_id: params.id ?? '',
        nonce: params.nonce ?? '',
        required: sortedChallengeItems(versionItems),
        expires_at: isoUTC(new Date(requireUTC(params.now, 'now').getTime() + ttl * 1000)),
    };
    if (params.audience) c.audience = params.audience;
    if ((params as any).action_digest !== undefined) c.action_digest = (params as any).action_digest; else if ((params as any).actionDigest !== undefined) c.action_digest = (params as any).actionDigest;
    if ((params as any).obtain_hints !== undefined) c.obtain_hints = (params as any).obtain_hints; else if ((params as any).obtainHints !== undefined) c.obtain_hints = (params as any).obtainHints;
    if ((params as any).retry_timing !== undefined) c.retry_timing = (params as any).retry_timing; else if ((params as any).retryTiming !== undefined) c.retry_timing = (params as any).retryTiming;
    validateChallenge(c);
    return c;
}

// Go `BuildChallengeFromRequirement(req, result, params) (Challenge, error)`.
//
// A satisfied result needs no challenge, and a hard denial with nothing missing
// is reported as such rather than dressed up as a retryable request.
export function buildChallengeFromRequirement(
    req: Requirement, result: RequirementResult, params: ChallengeParams,
): Challenge {
    validateRequirement(req);
    if (result.verdict === EVIDENCE_SATISFIED) {
        throw new SemanticsError(`challenge_not_outstanding: requirement ${req.requirement_id} is satisfied`);
    }

    const required: ChallengeRequired[] = [];
    for (const role of result.missing_roles ?? []) {
        required.push({ id: role, reason: 'role_unfilled' });
    }
    for (const evaluation of result.constraints ?? []) {
        if (evaluation.verdict === EVIDENCE_SATISFIED) continue;
        required.push({
            id: evaluation.constraint,
            constraint: evaluation.constraint,
            reason: evaluation.reason ?? '',
        });
    }
    if (required.length === 0) {
        throw new SemanticsError(
            `challenge_not_outstanding: requirement ${req.requirement_id} reported no outstanding item`);
    }

    const c = buildChallenge(required, params);
    c.requirement_id = req.requirement_id;
    c.requirement_digest = requirementDigest(req);
    validateChallenge(c);
    return c;
}

// Go `BuildChallengeFromDecision(d, params) (Challenge, error)` — for an
// authorization decision carrying §8.4 residual obligations.
export function buildChallengeFromDecision(d: Decision, params: ChallengeParams): Challenge {
    checkDecisionShape(d);
    if (d.verdict !== VERDICT_ALLOW_UNRESOLVED) {
        throw new SemanticsError(
            `challenge_not_outstanding: verdict ${d.verdict} carries no residual obligation`);
    }
    const items: ChallengeRequired[] = obligations(d).map((o) => ({
        id: constraintIdentity(o),
        constraint: o,
        reason: 'obligation_undischarged',
    }));
    return buildChallenge(items, params);
}


// --- register/semantics/envelope.go ------------------------------------------

export const PAYLOAD_TYPE_IN_TOTO = 'application/vnd.in-toto+json';
export const STATEMENT_TYPE_IN_TOTO = 'https://in-toto.io/Statement/v1';
export const PREDICATE_TYPE_CLC_DECISION = 'https://varwof.com/clc/v1/decision-record';

// subjectNameAction / subjectNameInputs — the two subject entries the profile
// pins, so an envelope whose statement does not carry the decision's own
// action/input digests is re-targetable and is refused.
export const SUBJECT_NAME_ACTION = 'action';
export const SUBJECT_NAME_INPUTS = 'clc-inputs';

const IN_TOTO_ALGS: Record<string, string> = {
    [DIGEST_ALG_SHA256]: 'sha256',
    'sha-384': 'sha384',
    'sha-512': 'sha512',
};

export interface InTotoStatement {
    _type: string;
    subject: Array<{ name: string; digest: Record<string, string> }>;
    predicateType: string;
    predicate: DecisionRecord;
}

// `payload` and `sig` hold the *decoded* text of Go's in-memory `[]byte`, not
// the bytes encoding/json would put on the wire.  Go writes them as base64;
// these ports write the same bytes as inline JSON strings, so a port-produced
// envelope is not byte-identical to a Go-produced one.  The signature is over
// PAE(payloadType, payload) — the raw bytes — which is identical either way,
// so verification is unaffected.
export interface EnvelopeSignatureEntry {
    keyid?: string;
    sig: string;
}

export interface Envelope {
    payload: string;
    payloadType: string;
    signatures: EnvelopeSignatureEntry[];
}

// Go `PAE(payloadType, payload) []byte` — the DSSE v1 pre-authentication
// encoding:
//
//     PAE(type, body) = "DSSEv1" SP LEN(type) SP type SP LEN(body) SP body
//
// DSSE signs these bytes, not the payload alone, so a payload cannot be
// reinterpreted under a different type.
export function pae(payloadType: string, payload: string | Uint8Array): Buffer {
    const body = typeof payload === 'string' ? Buffer.from(payload, 'utf8') : Buffer.from(payload);
    const type = Buffer.from(payloadType, 'utf8');
    const out: Buffer[] = [Buffer.from('DSSEv1', 'ascii')];
    for (const part of [type, body]) {
        out.push(Buffer.from(' ', 'ascii'), Buffer.from(String(part.length), 'ascii'), Buffer.from(' ', 'ascii'), part);
    }
    return Buffer.concat(out);
}

// Go `NewStatement(rec) (Statement, error)` — the in-toto statement for a
// decision record.  The subjects are the action and the decision's own input
// digest, so both are covered by any signature over the statement.
export function newStatement(rec: DecisionRecord): InTotoStatement {
    const operations = rec.inputs?.operations ?? [];
    if (operations.length !== 1) {
        throw new SemanticsError(`envelope_shape: ${operations.length} operations`);
    }
    if (!rec.input_digest?.alg || !rec.input_digest?.value) {
        throw new SemanticsError('envelope_shape: record carries no input digest');
    }
    const alg = IN_TOTO_ALGS[rec.input_digest.alg];
    if (alg === undefined) {
        throw new SemanticsError(`envelope_shape: unsupported digest algorithm ${JSON.stringify(rec.input_digest.alg)}`);
    }
    const actionBytes = Buffer.from(canonicalJSON(operations), 'utf8');
    const actionDigest = createHash('sha256').update(actionBytes).digest('hex');
    return {
        _type: STATEMENT_TYPE_IN_TOTO,
        subject: [
            { name: SUBJECT_NAME_ACTION, digest: { [alg]: actionDigest } },
            { name: SUBJECT_NAME_INPUTS,
              digest: { [alg]: Buffer.from(rec.input_digest.value, 'base64').toString('hex') } },
        ],
        predicateType: PREDICATE_TYPE_CLC_DECISION,
        predicate: rec,
    };
}

// Go `NewEnvelope(rec) (Envelope, error)` — wraps a decision record in an
// unsigned DSSE envelope.
export function newEnvelope(rec: DecisionRecord): Envelope {
    const st = newStatement(rec);
    return { payload: canonicalJSON(st), payloadType: PAYLOAD_TYPE_IN_TOTO, signatures: [] };
}

// Go `(Envelope) Statement() (Statement, error)`.
export function envelopeStatement(e: Envelope): InTotoStatement {
    if (e.payloadType !== PAYLOAD_TYPE_IN_TOTO) {
        throw new SemanticsError(`envelope_payload_type: ${JSON.stringify(e.payloadType)}`);
    }
    if (!e.payload) throw new SemanticsError('envelope_shape: empty payload');
    try {
        return JSON.parse(e.payload) as InTotoStatement;
    } catch (exc) {
        throw new SemanticsError(`envelope_shape: ${exc instanceof Error ? exc.message : exc}`);
    }
}

// Go `(Envelope) DecisionRecord() (DecisionRecord, error)` — the record carried
// as the predicate.
export function envelopeDecisionRecord(e: Envelope): DecisionRecord {
    return envelopeStatement(e).predicate;
}

// Go `(Envelope) Sign(keyID, sign) error` — appends a signature over
// PAE(payloadType, payload).  The signing primitive is supplied by the caller:
// DSSE deliberately leaves the signature format to the out-of-band agreement.
export function envelopeSign(
    e: Envelope, keyId: string, sign?: (paeBytes: Buffer) => string,
): void {
    if (!sign) throw new SemanticsError('envelope_shape: nil signer');
    const sig = sign(pae(e.payloadType, e.payload));
    e.signatures.push({ keyid: keyId, sig });
}

function matchSubject(got: InTotoStatement['subject'], want: InTotoStatement['subject'][number]): void {
    for (const s of got) {
        if (s.name !== want.name) continue;
        for (const [alg, value] of Object.entries(want.digest ?? {})) {
            if ((s.digest ?? {})[alg] !== value) {
                throw new SemanticsError(`envelope_subject_mismatch: subject ${JSON.stringify(want.name)} digest mismatch`);
            }
            return;
        }
    }
    throw new SemanticsError(`envelope_subject_mismatch: subject ${JSON.stringify(want.name)} missing`);
}

// Go `(Envelope) Check() error` — internal consistency without any signature:
// payload type, statement shape, subject binding to the decision, and the
// record's own digest/recomputation.
export function envelopeCheck(e: Envelope): void {
    const st = envelopeStatement(e);
    if (st._type !== STATEMENT_TYPE_IN_TOTO) {
        throw new SemanticsError(`envelope_shape: statement type ${JSON.stringify(st._type)}`);
    }
    if (st.predicateType !== PREDICATE_TYPE_CLC_DECISION) {
        throw new SemanticsError(`envelope_shape: predicate type ${JSON.stringify(st.predicateType)}`);
    }
    recordVerify(st.predicate);
    const want = newStatement(st.predicate);
    for (const w of want.subject) matchSubject(st.subject ?? [], w);
}

// Go `(Envelope) VerifyRecord(verify) error` — checks the envelope and then
// requires at least one signature to verify.  `verify` is the caller's
// signature primitive; it receives the KEYID hint (which MUST NOT be trusted on
// its own) and the PAE bytes.
export function envelopeVerifyRecord(
    e: Envelope,
    verify?: (keyId: string | undefined, paeBytes: Buffer, sig: string) => void,
): void {
    envelopeCheck(e);
    const signatures = e.signatures ?? [];
    if (signatures.length === 0) throw new SemanticsError('envelope_signature: no signatures');
    if (!verify) throw new SemanticsError('envelope_signature: nil verifier');
    const paeBytes = pae(e.payloadType, e.payload);
    let firstError: Error | null = null;
    for (const sig of signatures) {
        if (!sig.sig) {
            if (firstError === null) firstError = new SemanticsError('envelope_signature: empty signature');
            continue;
        }
        try {
            verify(sig.keyid, paeBytes, sig.sig);
            return;
        } catch (exc) {
            // Any verifier failure is a refusal.
            if (firstError === null) {
                firstError = new SemanticsError(`envelope_signature: ${exc instanceof Error ? exc.message : exc}`);
            }
        }
    }
    if (firstError !== null) throw firstError;
}


// --- register/semantics/match.go ---------------------------------------------

export const SUITE_JCS_SHA256 = 'jcs-sha256';
export const ACTION_ID_PREFIX = 'clc-action:1';

export const MATCH_EXACT = 'MATCH';
export const MATCH_NOT_EQUIVALENT = 'NOT_EQUIVALENT';
export const MATCH_INDETERMINATE = 'INDETERMINATE';

export type MatchVerdict = typeof MATCH_EXACT | typeof MATCH_NOT_EQUIVALENT | typeof MATCH_INDETERMINATE;

const SHA256_SIZE = 32;

export interface ActionTypeDefinition {
    type: string;
    material_fields: string[];
}

export interface ActionId {
    type: string;
    suite: string;
    digest: Digest;
}

export interface ActionMappingProfile {
    id: string;
    digest?: Digest;
}

// Go `ActionTypeDefinition` — the declared material field set of one action
// type.  Required and optional-but-included fields are both listed here.
export function actionTypeDefinition(type: string, materialFields: string[]): ActionTypeDefinition {
    return { type, material_fields: [...materialFields] };
}

// Go `(ActionTypeDefinition) Validate() error`.
export function validateActionTypeDefinition(d: ActionTypeDefinition): void {
    if (!d.type) throw new SemanticsError('action_shape: action type required');
    const fields = d.material_fields ?? [];
    if (fields.length === 0) {
        throw new SemanticsError(`action_shape: action type ${d.type} declares no material fields`);
    }
    const seen = new Set<string>();
    for (const f of fields) {
        if (!f) throw new SemanticsError('action_shape: empty material field name');
        if (seen.has(f)) throw new SemanticsError(`action_shape: duplicate material field ${JSON.stringify(f)}`);
        seen.add(f);
    }
}

// Go `ActionId` — a typed, suite-tagged content identity for the material
// content of one action.
export function actionId(type: string, suite: string, digestValue: Digest): ActionId {
    return { type, suite, digest: digestValue };
}

function suiteValid(suite: string): boolean {
    return suite === SUITE_JCS_SHA256;
}

function digestAlgOf(suite: string): string {
    return suite === SUITE_JCS_SHA256 ? DIGEST_ALG_SHA256 : '';
}

// Go's `base64.RawURLEncoding.DecodeString`: alphabet only, no padding
// character, and a length that could not be produced by encoding bytes.
// Node's `Buffer.from(..., 'base64')` is permissive and returns an empty
// buffer instead of failing, so `!!` must be refused up front.
const B64URL_RE = /^[A-Za-z0-9_-]*$/;

function b64urlStrict(s: string): boolean {
    return B64URL_RE.test(s) && s.length % 4 !== 1;
}

function b64urlPad(s: string): string {
    return s + '='.repeat((4 - (s.length % 4)) % 4);
}

// Go `(ActionId) Validate() error` — the identifier's own shape.
export function validateActionId(a: ActionId): void {
    if (!a.type) throw new SemanticsError('action_shape: action type required');
    if (!suiteValid(a.suite)) throw new SemanticsError(`action_suite: ${JSON.stringify(a.suite)}`);
    const d = a.digest;
    if (!d?.alg || !d?.value) throw new SemanticsError('action_shape: action digest required');
    // The digest length is suite-pinned: for jcs-sha256 the value must be
    // exactly 32 bytes.
    const raw = Buffer.from(b64urlPad(d.value), 'base64');
    if (a.suite === SUITE_JCS_SHA256 && raw.length !== SHA256_SIZE) {
        throw new SemanticsError(`action_shape: ${a.suite} digest must be ${SHA256_SIZE} bytes, got ${raw.length}`);
    }
}

// Go `(ActionId) String() string` — clc-action:1:<type>:<suite>:<digest-b64url>.
export function actionIdString(a: ActionId): string {
    return `${ACTION_ID_PREFIX}:${a.type}:${a.suite}:${a.digest?.value ?? ''}`;
}

// Go `ParseActionId(s) (ActionId, error)` — parses the string form.
export function parseActionId(s: string): ActionId {
    const parts = s.split(':');
    if (parts.length !== 5 || parts[0] !== 'clc-action' || parts[1] !== '1') {
        throw new SemanticsError(`action_shape: ${JSON.stringify(s)}`);
    }
    if (!b64urlStrict(parts[4])) {
        throw new SemanticsError(`action_shape: digest is not base64url: ${JSON.stringify(s)}`);
    }
    const raw: Buffer = Buffer.from(b64urlPad(parts[4]), 'base64');
    const ident = actionId(parts[2], parts[3], { alg: digestAlgOf(parts[3]), value: parts[4] });
    validateActionId(ident);
    if (Buffer.compare(Buffer.from(b64urlPad(ident.digest.value), 'base64'), raw) !== 0) {
        throw new SemanticsError(`action_shape: digest is not base64url: ${JSON.stringify(s)}`);
    }
    return ident;
}

// Go `MaterialProjection(def, action) (map[string]any, error)` — the map
// ComputeActionID hashes, so a caller can disclose exactly what entered the
// identity.
export function materialProjection(
    d: ActionTypeDefinition, action: Record<string, unknown>,
): Record<string, unknown> {
    validateActionTypeDefinition(d);
    const out: Record<string, unknown> = {};
    for (const field of d.material_fields) {
        if (!(field in action)) {
            throw new SemanticsError(`action_not_matchable: material field ${JSON.stringify(field)} absent for ${d.type}`);
        }
        out[field] = action[field];
    }
    return out;
}


// Go `MaterialFieldDigest(def, action) ([]string, error)` — the per-field
// digests of the material projection in a deterministic order.
export function materialFieldDigest(
    d: ActionTypeDefinition, action: Record<string, unknown>,
): string[] {
    const projection = materialProjection(d, action);
    return Object.keys(projection).sort().map((field) =>
        `${field}:${createHash('sha256').update(Buffer.from(canonicalJSON(projection[field]), 'utf8')).digest('hex')}`);
}

// Go `Match(observed, evidence) MatchVerdict` — compares a natively verified
// evidence identity with the executor's observed identity.  It never guesses:
// anything it cannot decide is INDETERMINATE.
export function match(observed: ActionId, evidence: ActionId): MatchVerdict {
    try {
        validateActionId(observed);
        validateActionId(evidence);
    } catch {
        return MATCH_INDETERMINATE;
    }
    if (observed.type !== evidence.type || observed.suite !== evidence.suite) {
        // Cross-type or cross-suite comparison is a mapping problem, not an
        // inequality.
        return MATCH_INDETERMINATE;
    }
    return digestEqual(observed.digest, evidence.digest) ? MATCH_EXACT : MATCH_NOT_EQUIVALENT;
}

// Go `ActionMappingProfile` — names a projection by its content hash and is
// pinned by the relying party.
export function actionMappingProfile(id: string, digestValue?: Digest): ActionMappingProfile {
    const p: ActionMappingProfile = { id };
    if (digestValue !== undefined) p.digest = digestValue;
    return p;
}

// Go `(ActionMappingProfile) Pinned() bool` — a profile without a usable digest
// cannot be pinned, and an unpinned profile establishes nothing.
export function mappingProfilePinned(profile?: ActionMappingProfile | null): boolean {
    if (!profile) return false;
    return !!profile.id && digestUsable(profile.digest);
}

// Go `MapAndMatch(profile, projector, evidence, expected) MatchVerdict`.
//
// Every failure mode — unpinned profile, projector error, or a projection that
// changes material content — is INDETERMINATE, never MATCH.
export function mapAndMatch(
    profile: ActionMappingProfile | null | undefined,
    projector: ((p: ActionMappingProfile, ev: ActionId) => ActionId) | null | undefined,
    evidence: ActionId,
    expected: ActionId,
): MatchVerdict {
    if (!profile || !mappingProfilePinned(profile) || !projector) return MATCH_INDETERMINATE;
    let projected: ActionId;
    try {
        projected = projector(profile, evidence);
    } catch {
        return MATCH_INDETERMINATE;
    }
    if (!projected || projected.type !== expected.type || projected.suite !== expected.suite) {
        return MATCH_INDETERMINATE;
    }
    return match(expected, projected);
}
