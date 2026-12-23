// Viewer-side helpers for pairing a phone or tablet with a TailRemote host
// over NetBird or LAN. Pure functions, no DOM: the rules mirror
// windows/host/DeviceGrants.h so the viewer rejects what the host would.
// The pairing code is sent only in a POST body, never in a URL.

const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'; // Crockford base32
export const PAIRING_CODE_LENGTH = 24;
export const MAX_LABEL_BYTES = 64;

// Returns the canonical 24-character code, or null. Accepts lower case,
// '-' and spaces as separators, and the look-alikes O->0, I/L->1.
export function normalizePairingCode(text) {
  if (typeof text !== 'string' || text.length > 64) return null;
  let out = '';
  for (let ch of text) {
    if (ch === '-' || ch === ' ') continue;
    ch = ch.toUpperCase();
    if (ch === 'O') ch = '0';
    if (ch === 'I' || ch === 'L') ch = '1';
    if (!ALPHABET.includes(ch) || ch.length !== 1) return null;
    out += ch;
    if (out.length > PAIRING_CODE_LENGTH) return null;
  }
  return out.length === PAIRING_CODE_LENGTH ? out : null;
}

// "0MN4-YX4S-..." for display and for typing on a phone keyboard.
export function formatPairingCode(code) {
  const canonical = normalizePairingCode(code);
  return canonical ? canonical.match(/.{4}/g).join('-') : '';
}

function isForbiddenCodePoint(cp) {
  return cp < 0x20 || (cp >= 0x7f && cp < 0xa0) || (cp >= 0x200b && cp <= 0x200f) ||
    (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069) || cp === 0xfeff ||
    cp === 0x2028 || cp === 0x2029 || (cp >= 0xd800 && cp <= 0xdfff);
}

// Same limits as the host: 1-64 UTF-8 bytes, no control, bidi-override or
// zero-width characters (they could disguise a device in the host's list).
export function validDeviceLabel(label) {
  if (typeof label !== 'string' || label.length === 0) return false;
  let bytes = 0;
  for (const ch of label) {
    const cp = ch.codePointAt(0);
    if (isForbiddenCodePoint(cp)) return false;
    bytes += cp < 0x80 ? 1 : cp < 0x800 ? 2 : cp < 0x10000 ? 3 : 4;
    if (bytes > MAX_LABEL_BYTES) return false;
  }
  return true;
}

// A generic suggestion from the user agent, without model numbers or other
// identifying detail. The person can edit it before pairing.
export function suggestDeviceLabel(userAgent = '') {
  const ua = String(userAgent);
  const platform = /iPad/.test(ua) ? 'iPad'
    : /iPhone|iPod/.test(ua) ? 'iPhone'
    : /Android/.test(ua) ? 'Android'
    : /Macintosh|Mac OS X/.test(ua) ? 'Mac'
    : /Windows/.test(ua) ? 'Windows'
    : /Linux/.test(ua) ? 'Linux' : '';
  const browser = /EdgA?\//.test(ua) ? 'Edge'
    : /(CriOS|Chrome)\//.test(ua) ? 'Chrome'
    : /(FxiOS|Firefox)\//.test(ua) ? 'Firefox'
    : /Safari\//.test(ua) ? 'Safari' : '';
  const label = [browser, platform].filter(Boolean).join(' ');
  return label || 'Browser';
}

// JSON body for the host's pairing endpoint. Throws on invalid input so a
// caller can never send a malformed or URL-borne code.
export function buildPairRequest(code, label) {
  const canonical = normalizePairingCode(code);
  if (!canonical) throw new Error('invalid-code');
  if (!validDeviceLabel(label)) throw new Error('invalid-label');
  return JSON.stringify({ code: canonical, label });
}

export const CAPABILITIES = Object.freeze(['view', 'control', 'files', 'clipboard']);

// Normalizes a capability list from the host: known names only, in a fixed
// order, View required. Returns null for anything unexpected.
export function parseCapabilities(list) {
  if (!Array.isArray(list) || list.length === 0 || list.length > CAPABILITIES.length) return null;
  const seen = new Set();
  for (const name of list) {
    if (!CAPABILITIES.includes(name) || seen.has(name)) return null;
    seen.add(name);
  }
  if (!seen.has('view')) return null;
  return CAPABILITIES.filter((name) => seen.has(name));
}
