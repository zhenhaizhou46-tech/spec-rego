// L070-base64-hex: base64.encode, .decode, .is_valid, base64url.encode, .encode_no_pad, .decode, hex.encode, .decode
// (UTF-8 bytes in strings). Its row is in DESIGN.md "Leaves".
//
// OPA's base64 and hex builtins (topdown) are Go's encoding/base64 and encoding/hex over the string's UTF-8
// bytes. base64 is the standard alphabet with padding required on decode (carriage returns and line feeds
// ignored, as Go ignores them); base64url is the URL alphabet, padded on encode, and its decode accepts the
// padding present or absent. A decode failure is Go's error in OPA's builtin words:
// `base64.decode: illegal base64 data at input byte N`, `hex.decode: encoding/hex: invalid byte: U+0067 'g'`,
// `hex.decode: encoding/hex: odd length hex string`. Decoded bytes that are not valid UTF-8 become one
// U+FFFD per invalid byte, as Go's rune iteration and JSON encoding read them. base64.is_valid answers
// whether the standard decoder accepts the string; every operand must be a string.

import { builtinError, operandOf } from '../core/operands.js';
import { defineBuiltin } from '../core/registry.js';

const STD = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

/** The UTF-8 bytes of `s`; a lone surrogate encodes as U+FFFD, as Go ranges an invalid string. */
function utf8Bytes(s) {
  const bytes = [];
  for (const ch of s) {
    let cp = ch.codePointAt(0);
    if (cp >= 0xd800 && cp <= 0xdfff) cp = 0xfffd;
    if (cp < 0x80) bytes.push(cp);
    else if (cp < 0x800) bytes.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
    else if (cp < 0x10000) bytes.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
    else {
      bytes.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3f), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
    }
  }
  return bytes;
}

/** The length of the valid UTF-8 sequence starting at `i`, or 0 when the byte there starts none. */
function sequenceLength(bytes, i) {
  const b = bytes[i];
  const len = b >= 0xc2 && b <= 0xdf ? 2 : (b >= 0xe0 && b <= 0xef ? 3 : (b >= 0xf0 && b <= 0xf4 ? 4 : 0));
  if (len === 0 || i + len > bytes.length) return 0;
  const lo = b === 0xe0 || b === 0xf0 ? (b === 0xe0 ? 0xa0 : 0x90) : 0x80;
  const hi = b === 0xed ? 0x9f : (b === 0xf4 ? 0x8f : 0xbf);
  if (bytes[i + 1] < lo || bytes[i + 1] > hi) return 0;
  for (let j = 2; j < len; j += 1) {
    if (bytes[i + j] < 0x80 || bytes[i + j] > 0xbf) return 0;
  }
  return len;
}

/** The string of UTF-8 `bytes`, one U+FFFD for each byte that starts no valid sequence. */
function bytesToString(bytes) {
  let out = '';
  let i = 0;
  while (i < bytes.length) {
    if (bytes[i] < 0x80) {
      out += String.fromCodePoint(bytes[i]);
      i += 1;
      continue;
    }
    const len = sequenceLength(bytes, i);
    if (len === 0) {
      out += '�';
      i += 1;
      continue;
    }
    let cp = bytes[i] & (0x7f >> len);
    for (let j = 1; j < len; j += 1) cp = (cp << 6) | (bytes[i + j] & 0x3f);
    out += String.fromCodePoint(cp);
    i += len;
  }
  return out;
}

function encodeBase64(bytes, alphabet, pad) {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const triple = [bytes[i], bytes[i + 1] ?? 0, bytes[i + 2] ?? 0];
    const n = (triple[0] << 16) | (triple[1] << 8) | triple[2];
    out += alphabet[(n >> 18) & 63] + alphabet[(n >> 12) & 63];
    out += i + 1 < bytes.length ? alphabet[(n >> 6) & 63] : (pad ? '=' : '');
    out += i + 2 < bytes.length ? alphabet[n & 63] : (pad ? '=' : '');
  }
  return out;
}

function finishGroup(bytes, group, pads, length) {
  if (group.length === 0) return pads > 0 ? { at: length } : { bytes };
  if (pads !== 4 - group.length) return { at: length - group.length };
  if (group.length === 2) bytes.push((group[0] << 2) | (group[1] >> 4));
  else if (group.length === 3) {
    bytes.push((group[0] << 2) | (group[1] >> 4), ((group[1] & 15) << 4) | (group[2] >> 2));
  } else return { at: length };
  return { bytes };
}

/**
 * Go's base64 decode of `s` in `alphabet` with padding required: {bytes}, or {at} the input byte Go's
 * CorruptInputError names. Carriage returns and line feeds are skipped and never counted as corrupt, but
 * they do count in the byte offset.
 */
function decodeBase64(s, alphabet) {
  const value = new Map([...alphabet].map((ch, i) => [ch, i]));
  const bytes = [];
  let group = [];
  let pads = 0;
  for (let i = 0; i < s.length; i += 1) {
    const ch = s[i];
    if (ch === '\r' || ch === '\n') continue;
    if (ch === '=') {
      if (group.length < 2 || pads >= 4 - group.length) return { at: i };
      pads += 1;
      continue;
    }
    if (pads > 0) return { at: i };
    if (!value.has(ch) || group.length === 4) return { at: i };
    group.push(value.get(ch));
    if (group.length === 4) {
      bytes.push((group[0] << 2) | (group[1] >> 4), ((group[1] & 15) << 4) | (group[2] >> 2),
        ((group[2] & 3) << 6) | group[3]);
      group = [];
    }
  }
  return finishGroup(bytes, group, pads, s.length);
}

function decodeOrThrow(name, s, alphabet) {
  const decoded = decodeBase64(s, alphabet);
  if (decoded.at !== undefined) {
    throw builtinError(name, `illegal base64 data at input byte ${decoded.at}`);
  }
  return bytesToString(decoded.bytes);
}

/** base64UrlDecode(text): the bytes of the base64url `text`, padded or not, or null. */
export function base64UrlDecode(text) {
  if (typeof text !== 'string') return null;
  const padded = text.length % 4 === 0 ? text : text + '='.repeat(4 - (text.length % 4));
  const decoded = decodeBase64(padded, URL);
  return decoded.at === undefined ? decoded.bytes : null;
}

function decodeUrl(s) {
  const bytes = base64UrlDecode(s);
  if (bytes === null) {
    const padded = s.length % 4 === 0 ? s : s + '='.repeat(4 - (s.length % 4));
    throw builtinError('base64url.decode', `illegal base64 data at input byte ${decodeBase64(padded, URL).at}`);
  }
  return bytesToString(bytes);
}

const HEX = '0123456789abcdef';

function hexValue(ch) {
  const at = HEX.indexOf(ch.toLowerCase());
  return at === -1 ? null : at;
}

function decodeHex(s) {
  const bytes = [];
  const pairs = Math.floor(s.length / 2);
  for (let i = 0; i < pairs; i += 1) {
    const hi = hexValue(s[2 * i]);
    const lo = hexValue(s[2 * i + 1]);
    const bad = hi === null ? s[2 * i] : (lo === null ? s[2 * i + 1] : null);
    if (bad !== null) {
      const cp = bad.codePointAt(0);
      const named = cp >= 0x20 && cp < 0x7f ? ` '${bad}'` : '';
      const hex = cp.toString(16).toUpperCase().padStart(4, '0');
      throw builtinError('hex.decode', `encoding/hex: invalid byte: U+${hex}${named}`);
    }
    bytes.push((hi << 4) | lo);
  }
  if (s.length % 2 === 1) throw builtinError('hex.decode', 'encoding/hex: odd length hex string');
  return bytesToString(bytes);
}

const stringOperand = (name, x) => operandOf(name, 1, x, 'string');

defineBuiltin('base64.encode', {
  fn: ([x]) => encodeBase64(utf8Bytes(stringOperand('base64.encode', x)), STD, true),
});
defineBuiltin('base64.decode', {
  fn: ([x]) => decodeOrThrow('base64.decode', stringOperand('base64.decode', x), STD),
});
defineBuiltin('base64.is_valid', {
  fn: ([x]) => decodeBase64(stringOperand('base64.is_valid', x), STD).at === undefined,
});
defineBuiltin('base64url.encode', {
  fn: ([x]) => encodeBase64(utf8Bytes(stringOperand('base64url.encode', x)), URL, true),
});
defineBuiltin('base64url.encode_no_pad', {
  fn: ([x]) => encodeBase64(utf8Bytes(stringOperand('base64url.encode_no_pad', x)), URL, false),
});
defineBuiltin('base64url.decode', {
  fn: ([x]) => decodeUrl(stringOperand('base64url.decode', x)),
});
defineBuiltin('hex.encode', {
  fn: ([x]) => utf8Bytes(stringOperand('hex.encode', x)).map((b) => HEX[b >> 4] + HEX[b & 15]).join(''),
});
defineBuiltin('hex.decode', {
  fn: ([x]) => decodeHex(stringOperand('hex.decode', x)),
});
