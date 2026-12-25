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

  // Case-folded Base58 index tables [0..57] (or 255 if invalid):
  // - FOLD_CS1: exact Base58 index (case-sensitive)
  // - FOLD_CS0: case-insensitive canonical index in [0..57] where:
  //     A-Z (except L, I, O) fold to a-z
  //     'L' (76) and 'l' (108) both fold to 'L' (index 19)
  //     'I' (73) and 'i' (105) both fold to 'i' (index 41)
  //     'O' (79) and 'o' (111) both fold to 'o' (index 46)
  const FOLD_CS1 = new Uint8Array(128).fill(255);
  const FOLD_CS0 = new Uint8Array(128).fill(255);
  for (let c = 0; c < 128; c++) {
    if (CHAR_MAP[c] !== -1) {
      FOLD_CS1[c] = CHAR_MAP[c];
    }
    let ch = String.fromCharCode(c);
    const lo = ch.toLowerCase();
    const hi = ch.toUpperCase();
    if (CHAR_MAP[lo.charCodeAt(0)] !== -1) {
      FOLD_CS0[c] = CHAR_MAP[lo.charCodeAt(0)];
    } else if (CHAR_MAP[hi.charCodeAt(0)] !== -1) {
      FOLD_CS0[c] = CHAR_MAP[hi.charCodeAt(0)];
    }
  }

  // Precomputed radix-58^4 (11,316,496) digit decomposition tables for fast Base58 encoding
  const RADIX_58_4 = 11316496; // 58^4
  const RADIX_58_2 = 3364;     // 58^2
  const DIV58_TABLE = new Uint8Array(3364);
  const REM58_TABLE = new Uint8Array(3364);
  for (let i = 0; i < 3364; i++) {
    DIV58_TABLE[i] = (i / 58) | 0;
    REM58_TABLE[i] = i % 58;
  }

  const TWO_POW_288 = 1n << 288n;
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
        out += 'o';
      }
    }
    return out;
  }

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
   * General Base58 encoder for arbitrary Uint8Array.
   */
  function encodeBase58(bytes) {
    if (bytes.length === 0) return '';
    if (bytes.length === 36) {
      const tmp = new Uint8Array(56);
      const len = encodeBase58_36Fast(bytes, tmp);
      let s = '';
      for (let i = 0; i < len; i++) s += String.fromCharCode(tmp[i]);
      return s;
    }
    let zeros = 0;
    while (zeros < bytes.length && bytes[zeros] === 0) {
      zeros++;
    }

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

  // Reusable scratch buffer for 36-byte fast radix-58^4 encoder (13 limbs * 4 digits = 52 digits max)
  const _limbs58_4 = new Uint32Array(13);

  /**
   * Ultra-fast zero-allocation Base58 encoder specialized for 36-byte payloads
   * (32-byte key + 4-byte checksum). Processes 3 bytes (24 bits) at a time in
   * radix 58^4 = 11,316,496 using exact IEEE-754 Float64 arithmetic
   * (max carry = 11,316,496 * 2^24 = 1.898e14 << 2^53 = 9.007e15).
   * ~8-10x fewer divisions than standard byte-by-byte Base58!
   */
  function encodeBase58_36Fast(bytes36, outCodes) {
    let zeros = 0;
    while (zeros < 36 && bytes36[zeros] === 0) zeros++;

    for (let i = 0; i < 13; i++) _limbs58_4[i] = 0;
    let length = 0;
    let p = zeros;
    const remBytes = 36 - p;
    const lead = remBytes % 3;

    if (lead === 1) {
      let carry = bytes36[p++];
      let i = 0;
      for (let j = 12; (carry !== 0 || i < length) && j >= 0; j--, i++) {
        carry += 256 * _limbs58_4[j];
        const rem = carry % RADIX_58_4;
        _limbs58_4[j] = rem;
        carry = (carry - rem) / RADIX_58_4;
      }
      length = i;
    } else if (lead === 2) {
      let carry = (bytes36[p] << 8) | bytes36[p + 1];
      p += 2;
      let i = 0;
      for (let j = 12; (carry !== 0 || i < length) && j >= 0; j--, i++) {
        carry += 65536 * _limbs58_4[j];
        const rem = carry % RADIX_58_4;
        _limbs58_4[j] = rem;
        carry = (carry - rem) / RADIX_58_4;
      }
      length = i;
    }

    for (; p < 36; p += 3) {
      let carry = ((bytes36[p] << 16) | (bytes36[p + 1] << 8) | bytes36[p + 2]) >>> 0;
      let i = 0;
      for (let j = 12; (carry !== 0 || i < length) && j >= 0; j--, i++) {
        carry += 16777216 * _limbs58_4[j];
        const rem = carry % RADIX_58_4;
        _limbs58_4[j] = rem;
        carry = (carry - rem) / RADIX_58_4;
      }
      length = i;
    }

    let start = 13 - length;
    while (start < 13 && _limbs58_4[start] === 0) start++;

    let outIdx = 0;
    for (let i = 0; i < zeros; i++) outCodes[outIdx++] = 49; // '1'

    if (start < 13) {
      // Unpack first non-zero base-58^4 limb skipping leading zero base-58 digits
      const first = _limbs58_4[start++];
      const hi2 = (first / RADIX_58_2) | 0;
      const lo2 = first - hi2 * RADIX_58_2;
      if (hi2 !== 0) {
        const d0 = DIV58_TABLE[hi2];
        const d1 = REM58_TABLE[hi2];
        if (d0 !== 0) outCodes[outIdx++] = ALPHABET_CODES[d0];
        outCodes[outIdx++] = ALPHABET_CODES[d1];
        outCodes[outIdx++] = ALPHABET_CODES[DIV58_TABLE[lo2]];
        outCodes[outIdx++] = ALPHABET_CODES[REM58_TABLE[lo2]];
      } else {
        const d2 = DIV58_TABLE[lo2];
        const d3 = REM58_TABLE[lo2];
        if (d2 !== 0) outCodes[outIdx++] = ALPHABET_CODES[d2];
        outCodes[outIdx++] = ALPHABET_CODES[d3];
      }

      // Unpack remaining full 4-digit limbs via table lookups (zero divisions!)
      for (let i = start; i < 13; i++) {
        const v = _limbs58_4[i];
        const h2 = (v / RADIX_58_2) | 0;
        const l2 = v - h2 * RADIX_58_2;
        outCodes[outIdx++] = ALPHABET_CODES[DIV58_TABLE[h2]];
        outCodes[outIdx++] = ALPHABET_CODES[REM58_TABLE[h2]];
        outCodes[outIdx++] = ALPHABET_CODES[DIV58_TABLE[l2]];
        outCodes[outIdx++] = ALPHABET_CODES[REM58_TABLE[l2]];
      }
    }
    return outIdx;
  }

  /**
   * Encode bytes into Base58 into a reusable Uint8Array buffer (ASCII codes),
   * returning the written length. Uses the fast 36-byte path when len === 36.
   */
  function encodeBase58Into(bytes, outCodes, scratch) {
    if (bytes.length === 36) {
      return encodeBase58_36Fast(bytes, outCodes);
    }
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

  /**
   * Compute (288-bit big-endian integer bytes36) mod 3364 (= 58^2) in 9 steps!
   * Note: 2^32 % 3364 === 480. Since 3363 * 480 + 2^32 < 2^33 << 2^53,
   * `(rem * 480 + word) % 3364` is 100% exact in IEEE-754 Float64!
   */
  function mod3364_36(bytes36) {
    let rem = 0;
    for (let i = 0; i < 36; i += 4) {
      const w = ((bytes36[i] << 24) | (bytes36[i + 1] << 16) | (bytes36[i + 2] << 8) | bytes36[i + 3]) >>> 0;
      rem = (rem * 480 + w) % 3364;
    }
    return rem;
  }

  /**
   * Build a 3,364-bit (106 x u32) exact bitmask of valid `(payload mod 58^2)` values
   * for an array of suffix strings. Any 36-byte payload whose `mod3364_36` bit is 0
   * is GUARANTEED not to end with any of the target suffixes!
   */
  function buildSuffixMod3364Mask(suffixes, caseSensitive) {
    const mask = new Uint32Array(106);
    for (let s = 0; s < suffixes.length; s++) {
      const suf = suffixes[s];
      if (!suf) continue;
      if (suf.length === 1) {
        const lastChoices = getValidCharCases(suf[0], caseSensitive);
        for (let c = 0; c < lastChoices.length; c++) {
          const d1 = CHAR_MAP[lastChoices[c].charCodeAt(0)];
          for (let d0 = 0; d0 < 58; d0++) {
            const bit = d0 * 58 + d1;
            mask[bit >>> 5] |= 1 << (bit & 31);
          }
        }
      } else {
        const ch0Choices = getValidCharCases(suf[suf.length - 2], caseSensitive);
        const ch1Choices = getValidCharCases(suf[suf.length - 1], caseSensitive);
        for (let i = 0; i < ch0Choices.length; i++) {
          const d0 = CHAR_MAP[ch0Choices[i].charCodeAt(0)];
          for (let j = 0; j < ch1Choices.length; j++) {
            const d1 = CHAR_MAP[ch1Choices[j].charCodeAt(0)];
            const bit = d0 * 58 + d1;
            mask[bit >>> 5] |= 1 << (bit & 31);
          }
        }
      }
    }
    return mask;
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

  function bigIntToBytes32(n) {
    const out = new Uint8Array(32);
    let v = n;
    for (let i = 31; i >= 0; i--) {
      out[i] = Number(v & 0xffn);
      v >>= 8n;
    }
    return out;
  }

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
      const maxBytes = 36 - leadingOnes;
      if (maxBytes < 0) return [];
      const domainMax = (1n << BigInt(maxBytes * 8)) - 1n;

      if (rest.length === 0) {
        intervals.push([0n, domainMax]);
      } else {
        let pVal = 0n;
        for (let i = 0; i < rest.length; i++) {
          pVal = pVal * 58n + BigInt(CHAR_MAP[rest.charCodeAt(i)]);
        }
        const minNonZeroByte = 1n << BigInt((maxBytes - 1) * 8);
        const k = rest.length;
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

    const minVal = 1n << 280n;
    const maxVal = TWO_POW_288 - 1n;

    let pVal = 0n;
    for (let i = 0; i < prefix.length; i++) {
      pVal = pVal * 58n + BigInt(CHAR_MAP[prefix.charCodeAt(i)]);
    }
    const k = prefix.length;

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

  function exactPrefixProbability(prefix) {
    const intervals = prefixToValueIntervals(prefix);
    if (intervals.length === 0) return 0;
    let count = 0n;
    for (let i = 0; i < intervals.length; i++) {
      count += intervals[i][1] - intervals[i][0] + 1n;
    }
    const SCALE = 10n ** 18n;
    const scaled = (count * SCALE) / TWO_POW_288;
    if (scaled > 0n) {
      return Number(scaled) / 1e18;
    }
    const SCALE2 = 10n ** 40n;
    const scaled2 = (count * SCALE2) / TWO_POW_288;
    if (scaled2 > 0n) {
      return Number(scaled2) / 1e40;
    }
    return Number(count) / Math.pow(2, 288);
  }

  function exactPrefixProbabilityWithWildcard(prefix, skipFirst) {
    if (!skipFirst || skipFirst <= 0) {
      return exactPrefixProbability(prefix);
    }
    if (skipFirst === 1) {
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
    return Math.pow(1 / 58, prefix.length);
  }

  function prefixToPubkeyRanges(prefix) {
    const valIntervals = prefixToValueIntervals(prefix);
    if (valIntervals.length === 0) return [];
    const pubIntervals = valIntervals.map(([lo, hi]) => [lo >> 32n, hi >> 32n]);
    const merged = mergeIntervals(pubIntervals);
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

  function bytes32ToU32BE(b) {
    const w = new Uint32Array(8);
    for (let i = 0; i < 8; i++) {
      w[i] = ((b[i * 4] << 24) | (b[i * 4 + 1] << 16) | (b[i * 4 + 2] << 8) | b[i * 4 + 3]) >>> 0;
    }
    return w;
  }

  function cmpBytes32(a, b) {
    for (let i = 0; i < 32; i++) {
      if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
    }
    return 0;
  }

  function cmpOffsetBytes32(buf, off, target32) {
    for (let i = 0; i < 32; i++) {
      const a = buf[off + i];
      const b = target32[i];
      if (a !== b) return a < b ? -1 : 1;
    }
    return 0;
  }

  function pubkeyInRange(pubkey, range) {
    return cmpBytes32(pubkey, range.lo) >= 0 && cmpBytes32(pubkey, range.hi) <= 0;
  }

  /**
   * O(log N) binary search over sorted, merged, disjoint 32-byte pubkey ranges!
   */
  function pubkeyInSortedRanges(pubBuf, off, ranges) {
    let left = 0;
    let right = ranges.length - 1;
    while (left <= right) {
      const mid = (left + right) >>> 1;
      const r = ranges[mid];
      if (cmpOffsetBytes32(pubBuf, off, r.lo) < 0) {
        right = mid - 1;
      } else if (cmpOffsetBytes32(pubBuf, off, r.hi) > 0) {
        left = mid + 1;
      } else {
        return true;
      }
    }
    return false;
  }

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
    FOLD_CS0,
    FOLD_CS1,
    INVALID_REPLACEMENTS,
    isValidBase58Char,
    findInvalidBase58Chars,
    sanitizeBase58,
    getValidCharCases,
    canMatchInBase58,
    encodeBase58,
    encodeBase58Into,
    encodeBase58_36Fast,
    mod3364_36,
    buildSuffixMod3364Mask,
    decodeBase58,
    encodeBase58Check,
    decodeBase58Check,
    prefixToValueIntervals,
    exactPrefixProbability,
    exactPrefixProbabilityWithWildcard,
    prefixToPubkeyRanges,
    buildMergedPubkeyRanges,
    pubkeyInRange,
    pubkeyInSortedRanges,
    cmpBytes32,
    bigIntToBytes32,
    bytes32ToU32BE,
  };

  root.AEBase58 = api;
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  }
})(typeof self !== 'undefined' ? self : globalThis);
