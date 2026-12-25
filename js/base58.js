(function (root) {
  'use strict';

  const ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  const ALPHABET_CODES = new Uint8Array(58);
  const CHAR_MAP = new Int16Array(128).fill(-1);
  for (let i = 0; i < 58; i++) {
    const code = ALPHABET.charCodeAt(i);
    ALPHABET_CODES[i] = code;
    CHAR_MAP[code] = i;
  }

  const TWO_POW_288 = 1n << 288n;
  const TWO_POW_32 = 1n << 32n;
  const POW58 = new Array(52);
  POW58[0] = 1n;
  for (let i = 1; i < POW58.length; i++) {
    POW58[i] = POW58[i - 1] * 58n;
  }

  const INVALID_REPLACEMENTS = {
    '0': '0 (нет в Base58) → попробуйте удалить или заменить на цифру 1-9',
    'O': 'O (нет в Base58) → используйте строчную o',
    'I': 'I (нет в Base58) → используйте 1, строчную i или заглавную L',
    'l': 'l (нет в Base58) → используйте заглавную L или 1',
  };

  function isValidBase58Char(ch) {
    if (!ch || ch.length !== 1) return false;
    const c = ch.charCodeAt(0);
    return c < 128 && CHAR_MAP[c] !== -1;
  }

  function findInvalidBase58Chars(str) {
    const bad = [];
    const seen = new Set();
    for (let i = 0; i < str.length; i++) {
      const ch = str[i];
      if (!isValidBase58Char(ch) && !seen.has(ch)) {
        seen.add(ch);
        bad.push(ch);
      }
    }
    return bad;
  }

  function sanitizeBase58(str) {
    let out = '';
    for (let i = 0; i < str.length; i++) {
      const ch = str[i];
      if (isValidBase58Char(ch)) {
        out += ch;
      } else if (ch === 'l') {
        out += 'L';
      } else if (ch === 'I') {
        out += '1';
      } else if (ch === 'O') {
        // No close valid char in Base58 (0 and o/O are all missing)
      }
    }
    return out;
  }

  /**
   * Expand a string into case-variants containing only valid Base58 chars.
   * For example, 'lod' -> ['Lod']? Wait: 'o' is invalid in Base58!
   * 'cat' (case-insensitive) -> 8 variants ('cat','Cat','cAt','CAt',...).
   * 'al' (case-insensitive) -> only 'aL' and 'AL' (because 'l' is invalid, 'L' is valid!).
   * 'hi' (case-insensitive) -> only 'hi' and 'Hi' (because 'I' is invalid, 'i' is valid!).
   */
  function getValidCharCases(ch, caseSensitive) {
    if (!caseSensitive) {
      const lo = ch.toLowerCase();
      const hi = ch.toUpperCase();
      const res = [];
      if (isValidBase58Char(lo)) res.push(lo);
      if (hi !== lo && isValidBase58Char(hi)) res.push(hi);
      return res;
    }
    return isValidBase58Char(ch) ? [ch] : [];
  }

  function canMatchInBase58(str, caseSensitive) {
    for (let i = 0; i < str.length; i++) {
      if (getValidCharCases(str[i], caseSensitive).length === 0) {
        return false;
      }
    }
    return true;
  }

  /**
   * Fast Base58 encoder for arbitrary Uint8Array.
   */
  function encodeBase58(bytes) {
    if (bytes.length === 0) return '';
    let zeros = 0;
    while (zeros < bytes.length && bytes[zeros] === 0) {
      zeros++;
    }

    // Worst-case length: ceil(len * 138 / 100) + 1
    const size = (((bytes.length - zeros) * 138) / 100 + 1) | 0;
    const b58 = new Uint8Array(size);
    let length = 0;

    for (let p = zeros; p < bytes.length; p++) {
      let carry = bytes[p];
      let i = 0;
      for (let j = size - 1; (carry !== 0 || i < length) && j >= 0; j--, i++) {
        carry += 256 * b58[j];
        b58[j] = carry % 58;
        carry = (carry / 58) | 0;
      }
      length = i;
    }

    let start = size - length;
    while (start < size && b58[start] === 0) {
      start++;
    }

    let out = '';
    for (let i = 0; i < zeros; i++) out += '1';
    for (let i = start; i < size; i++) out += ALPHABET[b58[i]];
    return out;
  }

  /**
   * Encode bytes into Base58 into a reusable Uint8Array buffer (ASCII codes),
   * returning the written length. Zero allocations in hot loops.
   */
  function encodeBase58Into(bytes, outCodes, scratch) {
    const len = bytes.length;
    let zeros = 0;
    while (zeros < len && bytes[zeros] === 0) zeros++;

    scratch.fill(0);
    const size = scratch.length;
    let length = 0;

    for (let p = zeros; p < len; p++) {
      let carry = bytes[p];
      let i = 0;
      for (let j = size - 1; (carry !== 0 || i < length) && j >= 0; j--, i++) {
        carry += 256 * scratch[j];
        scratch[j] = carry % 58;
        carry = (carry / 58) | 0;
      }
      length = i;
    }

    let start = size - length;
    while (start < size && scratch[start] === 0) start++;

    let outIdx = 0;
    for (let i = 0; i < zeros; i++) outCodes[outIdx++] = 49; // '1'
    for (let i = start; i < size; i++) outCodes[outIdx++] = ALPHABET_CODES[scratch[i]];
    return outIdx;
  }

  function decodeBase58(str) {
    if (str.length === 0) return new Uint8Array(0);
    let zeros = 0;
    while (zeros < str.length && str[zeros] === '1') zeros++;

    const size = (((str.length - zeros) * 733) / 1000 + 1) | 0;
    const b256 = new Uint8Array(size);
    let length = 0;

    for (let p = zeros; p < str.length; p++) {
      const code = str.charCodeAt(p);
      const val = code < 128 ? CHAR_MAP[code] : -1;
      if (val === -1) {
        throw new Error('Invalid Base58 character: ' + str[p]);
      }
      let carry = val;
      let i = 0;
      for (let j = size - 1; (carry !== 0 || i < length) && j >= 0; j--, i++) {
        carry += 58 * b256[j];
        b256[j] = carry & 0xff;
        carry >>= 8;
      }
      length = i;
    }

    let start = size - length;
    while (start < size && b256[start] === 0) start++;

    const out = new Uint8Array(zeros + (size - start));
    for (let i = start; i < size; i++) {
      out[zeros + (i - start)] = b256[i];
    }
    return out;
  }

  function encodeBase58Check(payload, prefix, sha256Fn) {
    const hash1 = sha256Fn(payload);
    const hash2 = sha256Fn(hash1);
    const full = new Uint8Array(payload.length + 4);
    full.set(payload, 0);
    full[payload.length] = hash2[0];
    full[payload.length + 1] = hash2[1];
    full[payload.length + 2] = hash2[2];
    full[payload.length + 3] = hash2[3];
    return prefix + '_' + encodeBase58(full);
  }

  function decodeBase58Check(encoded, expectedPrefix, sha256Fn) {
    const idx = encoded.indexOf('_');
    if (idx <= 0) throw new Error('Missing prefix separator _');
    const prefix = encoded.slice(0, idx);
    if (expectedPrefix && prefix !== expectedPrefix) {
      throw new Error('Expected prefix ' + expectedPrefix + '_, got ' + prefix + '_');
    }
    const raw = decodeBase58(encoded.slice(idx + 1));
    if (raw.length < 4) throw new Error('Decoded payload too short');
    const payload = raw.subarray(0, raw.length - 4);
    const checksum = raw.subarray(raw.length - 4);
    const hash2 = sha256Fn(sha256Fn(payload));
    for (let i = 0; i < 4; i++) {
      if (checksum[i] !== hash2[i]) {
        throw new Error('Invalid Base58Check checksum');
      }
    }
    return { prefix, payload };
  }

  /**
   * Convert a 256-bit BigInt to 32-byte big-endian Uint8Array.
   */
  function bigIntToBytes32(n) {
    const out = new Uint8Array(32);
    let v = n;
    for (let i = 31; i >= 0; i--) {
      out[i] = Number(v & 0xffn);
      v >>= 8n;
    }
    return out;
  }

  /**
   * Merge overlapping or adjacent BigInt intervals [lo, hi] (inclusive).
   */
  function mergeIntervals(intervals) {
    if (intervals.length <= 1) return intervals;
    intervals.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
    const merged = [intervals[0].slice()];
    for (let i = 1; i < intervals.length; i++) {
      const cur = intervals[i];
      const prev = merged[merged.length - 1];
      if (cur[0] <= prev[1] + 1n) {
        if (cur[1] > prev[1]) prev[1] = cur[1];
      } else {
        merged.push(cur.slice());
      }
    }
    return merged;
  }

  /**
   * Compute EXACT 288-bit integer intervals [lo, hi] (inclusive) of the 36-byte
   * (pubkey32 || checksum4) payload whose Base58 string starts with `prefix`.
   *
   * Also handles leading '1's (which encode leading 0x00 bytes).
   */
  function prefixToValueIntervals(prefix) {
    if (!prefix) {
      return [[0n, TWO_POW_288 - 1n]];
    }
    for (let i = 0; i < prefix.length; i++) {
      if (!isValidBase58Char(prefix[i])) return [];
    }

    let leadingOnes = 0;
    while (leadingOnes < prefix.length && prefix[leadingOnes] === '1') {
      leadingOnes++;
    }

    const rest = prefix.slice(leadingOnes);
    const intervals = [];

    if (leadingOnes > 0) {
      // Exact leading zeros = leadingOnes bytes (each byte = 0x00)
      const maxBytes = 36 - leadingOnes;
      if (maxBytes < 0) return [];
      const domainMax = (1n << BigInt(maxBytes * 8)) - 1n;

      if (rest.length === 0) {
        // Any string starting with at least `leadingOnes` '1's
        // corresponds to value <= domainMax
        intervals.push([0n, domainMax]);
      } else {
        // Next byte MUST be non-zero, so exact length of rest-encoded number is in [1, maxDigits]
        let pVal = 0n;
        for (let i = 0; i < rest.length; i++) {
          pVal = pVal * 58n + BigInt(CHAR_MAP[rest.charCodeAt(i)]);
        }
        const minNonZeroByte = 1n << BigInt((maxBytes - 1) * 8);
        const k = rest.length;
        // Total digits L of base58(rest-part)
        for (let L = k; L <= 50; L++) {
          const shift = L - k;
          const mult = POW58[shift];
          let lo = pVal * mult;
          let hi = (pVal + 1n) * mult - 1n;
          const lenMin = POW58[L - 1];
          const lenMax = POW58[L] - 1n;
          if (lo < lenMin) lo = lenMin;
          if (hi > lenMax) hi = lenMax;
          if (lo < minNonZeroByte) lo = minNonZeroByte;
          if (hi > domainMax) hi = domainMax;
          if (lo <= hi) {
            intervals.push([lo, hi]);
          }
        }
      }
      return mergeIntervals(intervals);
    }

    // No leading '1': first byte of 36-byte payload MUST be >= 0x01 (value >= 2^280)
    const minVal = 1n << 280n;
    const maxVal = TWO_POW_288 - 1n;

    let pVal = 0n;
    for (let i = 0; i < prefix.length; i++) {
      pVal = pVal * 58n + BigInt(CHAR_MAP[prefix.charCodeAt(i)]);
    }
    const k = prefix.length;

    // A number in [2^280, 2^288-1] has Base58 length either 48, 49, or 50.
    // Compute exact bounds for all lengths L >= k up to 50.
    for (let L = Math.max(k, 48); L <= 50; L++) {
      const shift = L - k;
      const mult = POW58[shift];
      let lo = pVal * mult;
      let hi = (pVal + 1n) * mult - 1n;
      const lenMin = POW58[L - 1];
      const lenMax = POW58[L] - 1n;
      if (lo < lenMin) lo = lenMin;
      if (hi > lenMax) hi = lenMax;
      if (lo < minVal) lo = minVal;
      if (hi > maxVal) hi = maxVal;
      if (lo <= hi) {
        intervals.push([lo, hi]);
      }
    }

    return mergeIntervals(intervals);
  }

  /**
   * Exact probability that a uniformly random 36-byte payload encodes to a
   * Base58 string starting with `prefix`.
   */
  function exactPrefixProbability(prefix) {
    const intervals = prefixToValueIntervals(prefix);
    if (intervals.length === 0) return 0;
    let count = 0n;
    for (let i = 0; i < intervals.length; i++) {
      count += intervals[i][1] - intervals[i][0] + 1n;
    }
    // High-precision float division via scaling
    const SCALE = 10n ** 18n;
    const scaled = (count * SCALE) / TWO_POW_288;
    if (scaled > 0n) {
      return Number(scaled) / 1e18;
    }
    // Extremely rare prefix: fallback to floating-point exponent scaling
    const SCALE2 = 10n ** 40n;
    const scaled2 = (count * SCALE2) / TWO_POW_288;
    if (scaled2 > 0n) {
      return Number(scaled2) / 1e40;
    }
    // Ultimate fallback using string length for ultra-long prefixes
    return Number(count) / Math.pow(2, 288);
  }

  /**
   * Exact probability that a uniformly random 36-byte payload encodes to a
   * Base58 string matching `prefix` with optional `skipFirst` leading chars ignored.
   * For skipFirst === 1 (e.g. `ak_?word`), sums over all 58 possible first chars.
   */
  function exactPrefixProbabilityWithWildcard(prefix, skipFirst) {
    if (!skipFirst || skipFirst <= 0) {
      return exactPrefixProbability(prefix);
    }
    if (skipFirst === 1) {
      let total = 0;
      // Only '1', '2'..'z' are possible first chars; exact sum is fast (58 calls)
      // Optimization: only first chars '1'..'z' in len 48-50 matter
      let sumCount = 0n;
      for (let i = 0; i < 58; i++) {
        const ivs = prefixToValueIntervals(ALPHABET[i] + prefix);
        for (let j = 0; j < ivs.length; j++) {
          sumCount += ivs[j][1] - ivs[j][0] + 1n;
        }
      }
      const SCALE = 10n ** 18n;
      const scaled = (sumCount * SCALE) / TWO_POW_288;
      if (scaled > 0n) return Number(scaled) / 1e18;
      return Number(sumCount) / Math.pow(2, 288);
    }
    // For larger wildcard offsets, characters are effectively uniform 1/58 each
    return Math.pow(1 / 58, prefix.length);
  }

  /**
   * Convert exact 288-bit value intervals into conservative 32-byte pubkey
   * intervals [lo32, hi32] for ultra-fast pre-filtering (NO SHA-256 / NO Base58!).
   * Every pubkey whose checksummed Base58 matches will fall inside one of these ranges.
   */
  function prefixToPubkeyRanges(prefix) {
    const valIntervals = prefixToValueIntervals(prefix);
    if (valIntervals.length === 0) return [];
    const pubIntervals = valIntervals.map(([lo, hi]) => [lo >> 32n, hi >> 32n]);
    const merged = mergeIntervals(pubIntervals);
    return merged.map(([lo, hi]) => ({
      lo: bigIntToBytes32(lo),
      hi: bigIntToBytes32(hi),
      loWords: bytes32ToU32BE(bigIntToBytes32(lo)),
      hiWords: bytes32ToU32BE(bigIntToBytes32(hi)),
    }));
  }

  function bytes32ToU32BE(b) {
    const w = new Uint32Array(8);
    for (let i = 0; i < 8; i++) {
      w[i] = ((b[i * 4] << 24) | (b[i * 4 + 1] << 16) | (b[i * 4 + 2] << 8) | b[i * 4 + 3]) >>> 0;
    }
    return w;
  }

  /**
   * Compare two 32-byte arrays lexicographically (unsigned).
   * Returns -1 if a < b, 0 if a == b, 1 if a > b.
   */
  function cmpBytes32(a, b) {
    for (let i = 0; i < 32; i++) {
      if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
    }
    return 0;
  }

  function pubkeyInRange(pubkey, range) {
    return cmpBytes32(pubkey, range.lo) >= 0 && cmpBytes32(pubkey, range.hi) <= 0;
  }

  /**
   * Build merged pubkey filter ranges from an array of Base58 prefix strings.
   */
  function buildMergedPubkeyRanges(prefixes) {
    const all = [];
    for (let i = 0; i < prefixes.length; i++) {
      const ivs = prefixToValueIntervals(prefixes[i]);
      for (let j = 0; j < ivs.length; j++) {
        all.push([ivs[j][0] >> 32n, ivs[j][1] >> 32n]);
      }
    }
    if (all.length === 0) return [];
    const merged = mergeIntervals(all);
    return merged.map(([lo, hi]) => {
      const loB = bigIntToBytes32(lo);
      const hiB = bigIntToBytes32(hi);
      return {
        lo: loB,
        hi: hiB,
        loWords: bytes32ToU32BE(loB),
        hiWords: bytes32ToU32BE(hiB),
      };
    });
  }

  const api = {
    ALPHABET,
    ALPHABET_CODES,
    CHAR_MAP,
    INVALID_REPLACEMENTS,
    isValidBase58Char,
    findInvalidBase58Chars,
    sanitizeBase58,
    getValidCharCases,
    canMatchInBase58,
    encodeBase58,
    encodeBase58Into,
    decodeBase58,
    encodeBase58Check,
    decodeBase58Check,
    prefixToValueIntervals,
    exactPrefixProbability,
    exactPrefixProbabilityWithWildcard,
    prefixToPubkeyRanges,
    buildMergedPubkeyRanges,
    pubkeyInRange,
    cmpBytes32,
    bigIntToBytes32,
    bytes32ToU32BE,
  };

  root.AEBase58 = api;
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  }
})(typeof self !== 'undefined' ? self : globalThis);
