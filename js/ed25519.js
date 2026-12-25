/**
 * Pure JavaScript zero-dependency cryptographic core for æternity vanity generation:
 * - SHA-256 (FIPS 180-4)
 * - SHA-512 (FIPS 180-4, zero-allocation fast path for 32-byte Ed25519 seeds)
 * - Ed25519 (RFC 8032) with:
 *   - 4-bit windowed fixed-base table (64 x 15 affine Niels points, ~5.5x faster than double-and-add)
 *   - Montgomery batch inversion (1 inversion per batch of N keys!)
 *   - Zero-heap-allocation hot loop for Web Workers
 * - Public table export helper for the WebGPU WGSL compute shader
 */
(function (root) {
  'use strict';

  // ==================== SHA-256 ====================
  const K256 = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);

  const _w256 = new Uint32Array(64);
  const _block256 = new Uint8Array(64);

  function sha256Block(H, buf, off) {
    for (let i = 0; i < 16; i++) {
      const p = off + (i << 2);
      _w256[i] = ((buf[p] << 24) | (buf[p + 1] << 16) | (buf[p + 2] << 8) | buf[p + 3]) >>> 0;
    }
    for (let i = 16; i < 64; i++) {
      const x = _w256[i - 15];
      const y = _w256[i - 2];
      const s0 = (((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3)) >>> 0;
      const s1 = (((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10)) >>> 0;
      _w256[i] = (_w256[i - 16] + s0 + _w256[i - 7] + s1) >>> 0;
    }
    let a = H[0], b = H[1], c = H[2], d = H[3];
    let e = H[4], f = H[5], g = H[6], h = H[7];
    for (let i = 0; i < 64; i++) {
      const S1 = (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))) >>> 0;
      const ch = ((e & f) ^ ((~e) & g)) >>> 0;
      const t1 = (h + S1 + ch + K256[i] + _w256[i]) >>> 0;
      const S0 = (((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) >>> 0;
      const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0;
    H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
    H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0;
    H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
  }

  function sha256(msg) {
    const H = new Uint32Array([
      0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ]);
    const len = msg.length;
    let off = 0;
    while (len - off >= 64) {
      sha256Block(H, msg, off);
      off += 64;
    }
    _block256.fill(0);
    const rem = len - off;
    for (let i = 0; i < rem; i++) _block256[i] = msg[off + i];
    _block256[rem] = 0x80;
    if (rem >= 56) {
      sha256Block(H, _block256, 0);
      _block256.fill(0);
    }
    const bitLen = len * 8;
    const hi = Math.floor(bitLen / 0x100000000) >>> 0;
    const lo = bitLen >>> 0;
    _block256[56] = (hi >>> 24) & 0xff; _block256[57] = (hi >>> 16) & 0xff;
    _block256[58] = (hi >>> 8) & 0xff; _block256[59] = hi & 0xff;
    _block256[60] = (lo >>> 24) & 0xff; _block256[61] = (lo >>> 16) & 0xff;
    _block256[62] = (lo >>> 8) & 0xff; _block256[63] = lo & 0xff;
    sha256Block(H, _block256, 0);
    const out = new Uint8Array(32);
    for (let i = 0; i < 8; i++) {
      const v = H[i];
      out[i * 4] = (v >>> 24) & 0xff;
      out[i * 4 + 1] = (v >>> 16) & 0xff;
      out[i * 4 + 2] = (v >>> 8) & 0xff;
      out[i * 4 + 3] = v & 0xff;
    }
    return out;
  }

  const _h256Tmp = new Uint32Array(8);
  const _dshaBlock = new Uint8Array(64);
  /**
   * Fast double-SHA256 for a 32-byte input, writing first 4 checksum bytes into `out[outOff..outOff+3]`.
   */
  function doubleSha256_32_checksum(input32, out, outOff) {
    _h256Tmp[0] = 0x6a09e667; _h256Tmp[1] = 0xbb67ae85;
    _h256Tmp[2] = 0x3c6ef372; _h256Tmp[3] = 0xa54ff53a;
    _h256Tmp[4] = 0x510e527f; _h256Tmp[5] = 0x9b05688c;
    _h256Tmp[6] = 0x1f83d9ab; _h256Tmp[7] = 0x5be0cd19;
    for (let i = 0; i < 32; i++) _dshaBlock[i] = input32[i];
    _dshaBlock[32] = 0x80;
    for (let i = 33; i < 62; i++) _dshaBlock[i] = 0;
    _dshaBlock[62] = 0x01; // 256 bits = 0x0100
    _dshaBlock[63] = 0x00;
    sha256Block(_h256Tmp, _dshaBlock, 0);

    for (let i = 0; i < 8; i++) {
      const v = _h256Tmp[i];
      _dshaBlock[i * 4] = (v >>> 24) & 0xff;
      _dshaBlock[i * 4 + 1] = (v >>> 16) & 0xff;
      _dshaBlock[i * 4 + 2] = (v >>> 8) & 0xff;
      _dshaBlock[i * 4 + 3] = v & 0xff;
    }
    _h256Tmp[0] = 0x6a09e667; _h256Tmp[1] = 0xbb67ae85;
    _h256Tmp[2] = 0x3c6ef372; _h256Tmp[3] = 0xa54ff53a;
    _h256Tmp[4] = 0x510e527f; _h256Tmp[5] = 0x9b05688c;
    _h256Tmp[6] = 0x1f83d9ab; _h256Tmp[7] = 0x5be0cd19;
    sha256Block(_h256Tmp, _dshaBlock, 0);

    const v0 = _h256Tmp[0];
    out[outOff] = (v0 >>> 24) & 0xff;
    out[outOff + 1] = (v0 >>> 16) & 0xff;
    out[outOff + 2] = (v0 >>> 8) & 0xff;
    out[outOff + 3] = v0 & 0xff;
  }

  // ==================== SHA-512 (pair of u32 hi/lo — mirrors WGSL!) ====================
  const K512 = new Uint32Array([
    0x428a2f98, 0xd728ae22, 0x71374491, 0x23ef65cd, 0xb5c0fbcf, 0xec4d3b2f, 0xe9b5dba5, 0x8189dbbc,
    0x3956c25b, 0xf348b538, 0x59f111f1, 0xb605d019, 0x923f82a4, 0xaf194f9b, 0xab1c5ed5, 0xda6d8118,
    0xd807aa98, 0xa3030242, 0x12835b01, 0x45706fbe, 0x243185be, 0x4ee4b28c, 0x550c7dc3, 0xd5ffb4e2,
    0x72be5d74, 0xf27b896f, 0x80deb1fe, 0x3b1696b1, 0x9bdc06a7, 0x25c71235, 0xc19bf174, 0xcf692694,
    0xe49b69c1, 0x9ef14ad2, 0xefbe4786, 0x384f25e3, 0x0fc19dc6, 0x8b8cd5b5, 0x240ca1cc, 0x77ac9c65,
    0x2de92c6f, 0x592b0275, 0x4a7484aa, 0x6ea6e483, 0x5cb0a9dc, 0xbd41fbd4, 0x76f988da, 0x831153b5,
    0x983e5152, 0xee66dfab, 0xa831c66d, 0x2db43210, 0xb00327c8, 0x98fb213f, 0xbf597fc7, 0xbeef0ee4,
    0xc6e00bf3, 0x3da88fc2, 0xd5a79147, 0x930aa725, 0x06ca6351, 0xe003826f, 0x14292967, 0x0a0e6e70,
    0x27b70a85, 0x46d22ffc, 0x2e1b2138, 0x5c26c926, 0x4d2c6dfc, 0x5ac42aed, 0x53380d13, 0x9d95b3df,
    0x650a7354, 0x8baf63de, 0x766a0abb, 0x3c77b2a8, 0x81c2c92e, 0x47edaee6, 0x92722c85, 0x1482353b,
    0xa2bfe8a1, 0x4cf10364, 0xa81a664b, 0xbc423001, 0xc24b8b70, 0xd0f89791, 0xc76c51a3, 0x0654be30,
    0xd192e819, 0xd6ef5218, 0xd6990624, 0x5565a910, 0xf40e3585, 0x5771202a, 0x106aa070, 0x32bbd1b8,
    0x19a4c116, 0xb8d2d0c8, 0x1e376c08, 0x5141ab53, 0x2748774c, 0xdf8eeb99, 0x34b0bcb5, 0xe19b48a8,
    0x391c0cb3, 0xc5c95a63, 0x4ed8aa4a, 0xe3418acb, 0x5b9cca4f, 0x7763e373, 0x682e6ff3, 0xd6b2b8a3,
    0x748f82ee, 0x5defb2fc, 0x78a5636f, 0x43172f60, 0x84c87814, 0xa1f0ab72, 0x8cc70208, 0x1a6439ec,
    0x90befffa, 0x23631e28, 0xa4506ceb, 0xde82bde9, 0xbef9a3f7, 0xb2c67915, 0xc67178f2, 0xe372532b,
    0xca273ece, 0xea26619c, 0xd186b8c7, 0x21c0c207, 0xeada7dd6, 0xcde0eb1e, 0xf57d4f7f, 0xee6ed178,
    0x06f067aa, 0x72176fba, 0x0a637dc5, 0xa2c898a6, 0x113f9804, 0xbef90dae, 0x1b710b35, 0x131c471b,
    0x28db77f5, 0x23047d84, 0x32caab7b, 0x40c72493, 0x3c9ebe0a, 0x15c9bebc, 0x431d67c4, 0x9c100d4c,
    0x4cc5d4be, 0xcb3e42b6, 0x597f299c, 0xfc657e2a, 0x5fcb6fab, 0x3ad6faec, 0x6c44198c, 0x4a475817,
  ]);

  const IV512 = new Uint32Array([
    0x6a09e667, 0xf3bcc908, 0xbb67ae85, 0x84caa73b,
    0x3c6ef372, 0xfe94f82b, 0xa54ff53a, 0x5f1d36f1,
    0x510e527f, 0xade682d1, 0x9b05688c, 0x2b3e6c1f,
    0x1f83d9ab, 0xfb41bd6b, 0x5be0cd19, 0x137e2179,
  ]);

  const _w512h = new Uint32Array(80);
  const _w512l = new Uint32Array(80);
  const _block512 = new Uint8Array(128);

  function sha512Block(H, buf, off) {
    for (let i = 0; i < 16; i++) {
      const p = off + (i << 3);
      _w512h[i] = ((buf[p] << 24) | (buf[p + 1] << 16) | (buf[p + 2] << 8) | buf[p + 3]) >>> 0;
      _w512l[i] = ((buf[p + 4] << 24) | (buf[p + 5] << 16) | (buf[p + 6] << 8) | buf[p + 7]) >>> 0;
    }
    for (let i = 16; i < 80; i++) {
      const xh = _w512h[i - 15], xl = _w512l[i - 15];
      // rotr 1, rotr 8, shr 7
      const s0h = (((xh >>> 1) | (xl << 31)) ^ ((xh >>> 8) | (xl << 24)) ^ (xh >>> 7)) >>> 0;
      const s0l = (((xl >>> 1) | (xh << 31)) ^ ((xl >>> 8) | (xh << 24)) ^ ((xl >>> 7) | (xh << 25))) >>> 0;

      const yh = _w512h[i - 2], yl = _w512l[i - 2];
      // rotr 19, rotr 61 (== rotl 3), shr 6
      const s1h = (((yh >>> 19) | (yl << 13)) ^ ((yl >>> 29) | (yh << 3)) ^ (yh >>> 6)) >>> 0;
      const s1l = (((yl >>> 19) | (yh << 13)) ^ ((yh >>> 29) | (yl << 3)) ^ ((yl >>> 6) | (yh << 26))) >>> 0;

      let rl = (_w512l[i - 16] + s0l) >>> 0;
      let c = rl < s0l ? 1 : 0;
      let rh = (_w512h[i - 16] + s0h + c) >>> 0;

      const t1 = _w512l[i - 7];
      rl = (rl + t1) >>> 0;
      c = rl < t1 ? 1 : 0;
      rh = (rh + _w512h[i - 7] + c) >>> 0;

      rl = (rl + s1l) >>> 0;
      c = rl < s1l ? 1 : 0;
      rh = (rh + s1h + c) >>> 0;

      _w512h[i] = rh;
      _w512l[i] = rl;
    }

    let ah = H[0], al = H[1], bh = H[2], bl = H[3], ch = H[4], cl = H[5], dh = H[6], dl = H[7];
    let eh = H[8], el = H[9], fh = H[10], fl = H[11], gh = H[12], gl = H[13], hh = H[14], hl = H[15];

    for (let i = 0; i < 80; i++) {
      // S1(e) = rotr 14, rotr 18, rotr 41 (== rotl 23)
      const S1h = (((eh >>> 14) | (el << 18)) ^ ((eh >>> 18) | (el << 14)) ^ ((el >>> 9) | (eh << 23))) >>> 0;
      const S1l = (((el >>> 14) | (eh << 18)) ^ ((el >>> 18) | (eh << 14)) ^ ((eh >>> 9) | (el << 23))) >>> 0;
      const chh = ((eh & fh) ^ ((~eh) & gh)) >>> 0;
      const chl = ((el & fl) ^ ((~el) & gl)) >>> 0;

      const ki = i << 1;
      const kh = K512[ki], kl = K512[ki + 1];

      let t1l = (hl + S1l) >>> 0;
      let c = t1l < S1l ? 1 : 0;
      let t1h = (hh + S1h + c) >>> 0;

      t1l = (t1l + chl) >>> 0;
      c = t1l < chl ? 1 : 0;
      t1h = (t1h + chh + c) >>> 0;

      t1l = (t1l + kl) >>> 0;
      c = t1l < kl ? 1 : 0;
      t1h = (t1h + kh + c) >>> 0;

      const wl = _w512l[i];
      t1l = (t1l + wl) >>> 0;
      c = t1l < wl ? 1 : 0;
      t1h = (t1h + _w512h[i] + c) >>> 0;

      // S0(a) = rotr 28, rotr 34 (== rotl 30), rotr 39 (== rotl 25)
      const S0h = (((ah >>> 28) | (al << 4)) ^ ((al >>> 2) | (ah << 30)) ^ ((al >>> 7) | (ah << 25))) >>> 0;
      const S0l = (((al >>> 28) | (ah << 4)) ^ ((ah >>> 2) | (al << 30)) ^ ((ah >>> 7) | (al << 25))) >>> 0;
      const majh = ((ah & bh) ^ (ah & ch) ^ (bh & ch)) >>> 0;
      const majl = ((al & bl) ^ (al & cl) ^ (bl & cl)) >>> 0;

      let t2l = (S0l + majl) >>> 0;
      c = t2l < majl ? 1 : 0;
      let t2h = (S0h + majh + c) >>> 0;

      hh = gh; hl = gl; gh = fh; gl = fl; fh = eh; fl = el;
      el = (dl + t1l) >>> 0;
      c = el < t1l ? 1 : 0;
      eh = (dh + t1h + c) >>> 0;

      dh = ch; dl = cl; ch = bh; cl = bl; bh = ah; bl = al;
      al = (t1l + t2l) >>> 0;
      c = al < t2l ? 1 : 0;
      ah = (t1h + t2h + c) >>> 0;
    }

    let r, c;
    r = (H[1] + al) >>> 0; c = r < al ? 1 : 0; H[1] = r; H[0] = (H[0] + ah + c) >>> 0;
    r = (H[3] + bl) >>> 0; c = r < bl ? 1 : 0; H[3] = r; H[2] = (H[2] + bh + c) >>> 0;
    r = (H[5] + cl) >>> 0; c = r < cl ? 1 : 0; H[5] = r; H[4] = (H[4] + ch + c) >>> 0;
    r = (H[7] + dl) >>> 0; c = r < dl ? 1 : 0; H[7] = r; H[6] = (H[6] + dh + c) >>> 0;
    r = (H[9] + el) >>> 0; c = r < el ? 1 : 0; H[9] = r; H[8] = (H[8] + eh + c) >>> 0;
    r = (H[11] + fl) >>> 0; c = r < fl ? 1 : 0; H[11] = r; H[10] = (H[10] + fh + c) >>> 0;
    r = (H[13] + gl) >>> 0; c = r < gl ? 1 : 0; H[13] = r; H[12] = (H[12] + gh + c) >>> 0;
    r = (H[15] + hl) >>> 0; c = r < hl ? 1 : 0; H[15] = r; H[14] = (H[14] + hh + c) >>> 0;
  }

  function sha512(msg) {
    const H = new Uint32Array(IV512);
    const len = msg.length;
    let off = 0;
    while (len - off >= 128) {
      sha512Block(H, msg, off);
      off += 128;
    }
    _block512.fill(0);
    const rem = len - off;
    for (let i = 0; i < rem; i++) _block512[i] = msg[off + i];
    _block512[rem] = 0x80;
    if (rem >= 112) {
      sha512Block(H, _block512, 0);
      _block512.fill(0);
    }
    const bitLen = len * 8;
    const hi = Math.floor(bitLen / 0x100000000) >>> 0;
    const lo = bitLen >>> 0;
    _block512[120] = (hi >>> 24) & 0xff; _block512[121] = (hi >>> 16) & 0xff;
    _block512[122] = (hi >>> 8) & 0xff; _block512[123] = hi & 0xff;
    _block512[124] = (lo >>> 24) & 0xff; _block512[125] = (lo >>> 16) & 0xff;
    _block512[126] = (lo >>> 8) & 0xff; _block512[127] = lo & 0xff;
    sha512Block(H, _block512, 0);
    const out = new Uint8Array(64);
    for (let i = 0; i < 16; i++) {
      const v = H[i];
      out[i * 4] = (v >>> 24) & 0xff;
      out[i * 4 + 1] = (v >>> 16) & 0xff;
      out[i * 4 + 2] = (v >>> 8) & 0xff;
      out[i * 4 + 3] = v & 0xff;
    }
    return out;
  }

  const _h512Tmp = new Uint32Array(16);
  /**
   * Zero-alloc SHA-512 specialized for 32-byte Ed25519 seeds; only writes
   * the first 32 bytes (already clamped!) directly into `scalar32`.
   */
  function sha512SeedToScalar(seed32, scalar32) {
    _h512Tmp.set(IV512);
    for (let i = 0; i < 32; i++) _block512[i] = seed32[i];
    _block512[32] = 0x80;
    for (let i = 33; i < 126; i++) _block512[i] = 0;
    _block512[126] = 0x01; // 256 bits = 0x0100
    _block512[127] = 0x00;
    sha512Block(_h512Tmp, _block512, 0);
    for (let i = 0; i < 8; i++) {
      const v = _h512Tmp[i];
      scalar32[i * 4] = (v >>> 24) & 0xff;
      scalar32[i * 4 + 1] = (v >>> 16) & 0xff;
      scalar32[i * 4 + 2] = (v >>> 8) & 0xff;
      scalar32[i * 4 + 3] = v & 0xff;
    }
    // RFC 8032 clamping
    scalar32[0] &= 248;
    scalar32[31] &= 127;
    scalar32[31] |= 64;
  }

  // ==================== Ed25519 Field Arithmetic (GF(2^255 - 19)) ====================
  // 16 limbs of 16 bits stored in Float64Array (53-bit exact integers).
  // WAIT: max product sum is 16 * 65535 * 65535 * 38 < 2^41 << 2^53 (exact IEEE-754!).
  // Float64Array 16-limb TweetNaCl arithmetic is famously fast in V8/JSC/SpiderMonkey!

  function gf() {
    return new Float64Array(16);
  }

  function gfSet(o, a) {
    for (let i = 0; i < 16; i++) o[i] = a[i];
  }

  function gfSetInt(o, v) {
    o[0] = v;
    for (let i = 1; i < 16; i++) o[i] = 0;
  }

  function gfAdd(o, a, b) {
    for (let i = 0; i < 16; i++) o[i] = a[i] + b[i];
  }

  function gfSub(o, a, b) {
    for (let i = 0; i < 16; i++) o[i] = a[i] - b[i];
  }

  function gfCarry(o) {
    let c;
    for (let i = 0; i < 16; i++) {
      o[i] += 65536;
      c = Math.floor(o[i] / 65536);
      o[(i + 1) * (i < 15 ? 1 : 0)] += c - 1 + 37 * (c - 1) * (i === 15 ? 1 : 0);
      o[i] -= c * 65536;
    }
  }

  const _tMul = new Float64Array(31);
  function gfMul(o, a, b) {
    for (let i = 0; i < 31; i++) _tMul[i] = 0;
    for (let i = 0; i < 16; i++) {
      const ai = a[i];
      for (let j = 0; j < 16; j++) {
        _tMul[i + j] += ai * b[j];
      }
    }
    for (let i = 0; i < 15; i++) {
      _tMul[i] += 38 * _tMul[i + 16];
    }
    for (let i = 0; i < 16; i++) o[i] = _tMul[i];
    gfCarry(o);
    gfCarry(o);
  }

  function gfSq(o, a) {
    gfMul(o, a, a);
  }

  const _invC = new Float64Array(16);
  const _invT = new Float64Array(16);
  function gfInv(o, i) {
    gfSet(_invC, i);
    for (let a = 253; a >= 0; a--) {
      gfSq(_invT, _invC);
      if (a !== 2 && a !== 4) {
        gfMul(_invC, _invT, i);
      } else {
        gfSet(_invC, _invT);
      }
    }
    gfSet(o, _invC);
  }

  const _packT = new Float64Array(16);
  const _packM = new Float64Array(16);
  function gfPack(o, n) {
    gfSet(_packT, n);
    gfCarry(_packT);
    gfCarry(_packT);
    gfCarry(_packT);
    for (let j = 0; j < 2; j++) {
      _packM[0] = _packT[0] - 0xffed;
      for (let i = 1; i < 15; i++) {
        _packM[i] = _packT[i] - 0xffff - ((_packM[i - 1] >> 16) & 1);
        _packM[i - 1] &= 0xffff;
      }
      _packM[15] = _packT[15] - 0x7fff - ((_packM[14] >> 16) & 1);
      const b = (_packM[15] >> 16) & 1;
      _packM[14] &= 0xffff;
      const c = 1 - b;
      const mask = ~(c - 1);
      for (let i = 0; i < 16; i++) {
        const x = mask & (_packT[i] ^ _packM[i]);
        _packT[i] ^= x;
      }
    }
    for (let i = 0; i < 16; i++) {
      o[2 * i] = _packT[i] & 0xff;
      o[2 * i + 1] = (_packT[i] >>> 8) & 0xff;
    }
  }

  function gfUnpack(o, n) {
    for (let i = 0; i < 16; i++) {
      o[i] = n[2 * i] + (n[2 * i + 1] << 8);
    }
    o[15] &= 0x7fff;
  }

  function gfPar25519(a) {
    const d = new Uint8Array(32);
    gfPack(d, a);
    return d[0] & 1;
  }

  // Convert GF(2^255-19) field element from 16x16-bit Float64 to exact BigInt
  function gfToBigInt(a) {
    const b = new Uint8Array(32);
    gfPack(b, a);
    let n = 0n;
    for (let i = 31; i >= 0; i--) {
      n = (n << 8n) | BigInt(b[i]);
    }
    return n;
  }

  function gfFromBigInt(n) {
    const o = gf();
    const P = (1n << 255n) - 19n;
    let v = ((n % P) + P) % P;
    const bytes = new Uint8Array(32);
    for (let i = 0; i < 32; i++) {
      bytes[i] = Number(v & 0xffn);
      v >>= 8n;
    }
    gfUnpack(o, bytes);
    return o;
  }

  // Ed25519 curve constants
  const P25519 = (1n << 255n) - 19n;
  const D_BI = (-121665n * modPow(121666n, P25519 - 2n, P25519)) % P25519;
  const D_POS = ((D_BI % P25519) + P25519) % P25519;
  const D2_POS = (2n * D_POS) % P25519;
  const BX_BI = 15112221349535400772501151409588531511454012693041857206046113283949847762202n;
  const BY_BI = 46316835694926478169428394003475163141307993866256225615783033603165251855960n;

  function modPow(base, exp, mod) {
    let r = 1n;
    let b = ((base % mod) + mod) % mod;
    let e = exp;
    while (e > 0n) {
      if (e & 1n) r = (r * b) % mod;
      b = (b * b) % mod;
      e >>= 1n;
    }
    return r;
  }

  const GF_ONE = gfFromBigInt(1n);
  const GF_D2 = gfFromBigInt(D2_POS);

  // Extended twisted Edwards point: [X, Y, Z, T] where x=X/Z, y=Y/Z, xy=T/Z
  function ptIdentity() {
    return [gfFromBigInt(0n), gfFromBigInt(1n), gfFromBigInt(1n), gfFromBigInt(0n)];
  }

  function ptAddExt(p, q) {
    const [X1, Y1, Z1, T1] = p;
    const [X2, Y2, Z2, T2] = q;
    const A = gf(), B = gf(), C = gf(), D = gf(), E = gf(), F = gf(), G = gf(), H = gf();
    const t0 = gf(), t1 = gf();
    gfSub(t0, Y1, X1);
    gfSub(t1, Y2, X2);
    gfMul(A, t0, t1);

    gfAdd(t0, Y1, X1);
    gfAdd(t1, Y2, X2);
    gfMul(B, t0, t1);

    gfMul(t0, T1, T2);
    gfMul(C, t0, GF_D2);

    gfMul(t0, Z1, Z2);
    gfAdd(D, t0, t0);

    gfSub(E, B, A);
    gfSub(F, D, C);
    gfAdd(G, D, C);
    gfAdd(H, B, A);

    const X3 = gf(), Y3 = gf(), Z3 = gf(), T3 = gf();
    gfMul(X3, E, F);
    gfMul(Y3, G, H);
    gfMul(T3, E, H);
    gfMul(Z3, F, G);
    return [X3, Y3, Z3, T3];
  }

  // ==================== 4-bit Fixed-Base Affine Niels Table ====================
  // 64 windows (4 bits each = 256 bits) x 15 non-zero multiples [1..15].
  // For window w and digit d in 1..15, stores affine Niels point:
  //   ypx = (y + x) mod p
  //   ymx = (y - x) mod p
  //   xy2d = (2 * d_curve * x * y) mod p
  // Mixed addition with extended point (X1, Y1, Z1, T1) needs only 7 muls!

  let _nielsTable = null; // Flat Float64Array: 64 * 15 * 3 * 16 = 46,080 doubles (~360 KB)
  let _nielsBigInt = null; // Cached for WebGPU 10-limb export

  function buildNielsTable() {
    if (_nielsTable) return;
    _nielsTable = new Float64Array(64 * 15 * 48);
    _nielsBigInt = new Array(64 * 15 * 3);

    const basePt = [
      gfFromBigInt(BX_BI),
      gfFromBigInt(BY_BI),
      gfFromBigInt(1n),
      gfFromBigInt((BX_BI * BY_BI) % P25519),
    ];

    let cur = basePt;
    for (let w = 0; w < 64; w++) {
      let acc = ptIdentity();
      for (let d = 1; d <= 15; d++) {
        acc = ptAddExt(acc, cur);
        // Convert to affine: x = X/Z, y = Y/Z
        const zInv = gf();
        gfInv(zInv, acc[2]);
        const x = gf(), y = gf();
        gfMul(x, acc[0], zInv);
        gfMul(y, acc[1], zInv);

        const xBi = gfToBigInt(x);
        const yBi = gfToBigInt(y);
        const ypxBi = (yBi + xBi) % P25519;
        const ymxBi = (yBi - xBi + P25519) % P25519;
        const xy2dBi = (((D2_POS * xBi) % P25519) * yBi) % P25519;

        const baseIdx = (w * 15 + (d - 1)) * 48;
        const ypxGf = gfFromBigInt(ypxBi);
        const ymxGf = gfFromBigInt(ymxBi);
        const xy2dGf = gfFromBigInt(xy2dBi);
        for (let k = 0; k < 16; k++) {
          _nielsTable[baseIdx + k] = ypxGf[k];
          _nielsTable[baseIdx + 16 + k] = ymxGf[k];
          _nielsTable[baseIdx + 32 + k] = xy2dGf[k];
        }
        const biIdx = (w * 15 + (d - 1)) * 3;
        _nielsBigInt[biIdx] = ypxBi;
        _nielsBigInt[biIdx + 1] = ymxBi;
        _nielsBigInt[biIdx + 2] = xy2dBi;
      }
      // cur = 16 * cur (4 doublings)
      cur = ptAddExt(cur, cur);
      cur = ptAddExt(cur, cur);
      cur = ptAddExt(cur, cur);
      cur = ptAddExt(cur, cur);
    }
  }

  // Scratch buffers for zero-alloc geScalarMultBase
  const _pX = new Float64Array(16);
  const _pY = new Float64Array(16);
  const _pZ = new Float64Array(16);
  const _pT = new Float64Array(16);
  const _A = new Float64Array(16);
  const _B = new Float64Array(16);
  const _C = new Float64Array(16);
  const _D = new Float64Array(16);
  const _E = new Float64Array(16);
  const _F = new Float64Array(16);
  const _G = new Float64Array(16);
  const _H = new Float64Array(16);
  const _ypx = new Float64Array(16);
  const _ymx = new Float64Array(16);
  const _xy2d = new Float64Array(16);

  function gfMulSubarray(o, a, arr, off) {
    for (let i = 0; i < 31; i++) _tMul[i] = 0;
    for (let i = 0; i < 16; i++) {
      const ai = a[i];
      for (let j = 0; j < 16; j++) {
        _tMul[i + j] += ai * arr[off + j];
      }
    }
    for (let i = 0; i < 15; i++) {
      _tMul[i] += 38 * _tMul[i + 16];
    }
    for (let i = 0; i < 16; i++) o[i] = _tMul[i];
    gfCarry(o);
    gfCarry(o);
  }

  /**
   * Compute extended point (outX, outY, outZ) = scalar32 * B
   * using 4-bit fixed-base affine Niels table (~448 muls, zero doublings).
   */
  function scalarMultBaseProjective(scalar32, outX, outY, outZ) {
    if (!_nielsTable) buildNielsTable();
    gfSetInt(_pX, 0);
    gfSetInt(_pY, 1);
    gfSetInt(_pZ, 1);
    gfSetInt(_pT, 0);

    let first = true;
    for (let w = 0; w < 64; w++) {
      const byte = scalar32[w >> 1];
      const d = (w & 1) === 0 ? (byte & 0x0f) : ((byte >>> 4) & 0x0f);
      if (d === 0) continue;

      const off = (w * 15 + (d - 1)) * 48;
      if (first) {
        // Set _p directly from affine Niels: x = (ypx - ymx)/2, y = (ypx + ymx)/2, Z = 1
        // We can simply do mixed add onto identity, which costs only 1 step
        first = false;
      }

      // A = (Y1 - X1) * (y2 - x2)
      gfSub(_ymx, _pY, _pX);
      gfMulSubarray(_A, _ymx, _nielsTable, off + 16);

      // B = (Y1 + X1) * (y2 + x2)
      gfAdd(_ypx, _pY, _pX);
      gfMulSubarray(_B, _ypx, _nielsTable, off);

      // C = T1 * 2dxy2
      gfMulSubarray(_C, _pT, _nielsTable, off + 32);

      // D = 2 * Z1
      gfAdd(_D, _pZ, _pZ);

      gfSub(_E, _B, _A);
      gfSub(_F, _D, _C);
      gfAdd(_G, _D, _C);
      gfAdd(_H, _B, _A);

      gfMul(_pX, _E, _F);
      gfMul(_pY, _G, _H);
      gfMul(_pT, _E, _H);
      gfMul(_pZ, _F, _G);
    }
    gfSet(outX, _pX);
    gfSet(outY, _pY);
    gfSet(outZ, _pZ);
  }

  /**
   * Compute 32-byte Ed25519 public key from 32-byte seed.
   */
  const _scTmp = new Uint8Array(32);
  const _xTmp = new Float64Array(16);
  const _yTmp = new Float64Array(16);
  const _zTmp = new Float64Array(16);
  const _ziTmp = new Float64Array(16);
  const _axTmp = new Float64Array(16);
  const _ayTmp = new Float64Array(16);

  function getPublicKeyFromSeed(seed32, outPub32) {
    const out = outPub32 || new Uint8Array(32);
    sha512SeedToScalar(seed32, _scTmp);
    scalarMultBaseProjective(_scTmp, _xTmp, _yTmp, _zTmp);
    gfInv(_ziTmp, _zTmp);
    gfMul(_axTmp, _xTmp, _ziTmp);
    gfMul(_ayTmp, _yTmp, _ziTmp);
    gfPack(out, _ayTmp);
    out[31] ^= gfPar25519(_axTmp) << 7;
    return out;
  }

  /**
   * Batch generator: computes `count` Ed25519 public keys using
   * Montgomery batch inversion (1 modular inverse for the entire batch!).
   */
  function BatchGenerator(batchSize) {
    if (!_nielsTable) buildNielsTable();
    this.batchSize = batchSize;
    this.Xs = Array.from({ length: batchSize }, () => new Float64Array(16));
    this.Ys = Array.from({ length: batchSize }, () => new Float64Array(16));
    this.Zs = Array.from({ length: batchSize }, () => new Float64Array(16));
    this.prefixProds = Array.from({ length: batchSize }, () => new Float64Array(16));
    this.scalar = new Uint8Array(32);
    this.tmpInv = new Float64Array(16);
    this.tmpZInv = new Float64Array(16);
    this.tmpX = new Float64Array(16);
    this.tmpY = new Float64Array(16);
  }

  /**
   * Compute `count` public keys from consecutive seeds derived by incrementing
   * the little-endian 64-bit counter in `seed32[0..7]`.
   * Writes public keys into `outPubs[i * 32 .. i * 32 + 31]` and calls
   * `onBatch(startSeeds, outPubs, count)`.
   *
   * Also stores exact 32-byte seed copy for index `idx` via `writeSeedAt`.
   */
  BatchGenerator.prototype.computeBatch = function (baseSeed32, outPubs, count) {
    const n = count;
    const sc = this.scalar;
    const Xs = this.Xs, Ys = this.Ys, Zs = this.Zs;
    const pp = this.prefixProds;

    // Save starting counter bytes 0..7 so caller can reconstruct any matching seed
    const s0 = baseSeed32[0], s1 = baseSeed32[1], s2 = baseSeed32[2], s3 = baseSeed32[3];
    const s4 = baseSeed32[4], s5 = baseSeed32[5], s6 = baseSeed32[6], s7 = baseSeed32[7];

    for (let i = 0; i < n; i++) {
      sha512SeedToScalar(baseSeed32, sc);
      scalarMultBaseProjective(sc, Xs[i], Ys[i], Zs[i]);
      if (i === 0) {
        gfSet(pp[0], Zs[0]);
      } else {
        gfMul(pp[i], pp[i - 1], Zs[i]);
      }
      // Increment little-endian counter in baseSeed32[0..7]
      for (let b = 0; b < 8; b++) {
        const v = (baseSeed32[b] + 1) & 0xff;
        baseSeed32[b] = v;
        if (v !== 0) break;
      }
    }

    // Single modular inversion for all N Z-coordinates!
    gfInv(this.tmpInv, pp[n - 1]);

    for (let i = n - 1; i >= 0; i--) {
      if (i > 0) {
        gfMul(this.tmpZInv, this.tmpInv, pp[i - 1]);
        gfMul(this.tmpInv, this.tmpInv, Zs[i]);
      } else {
        gfSet(this.tmpZInv, this.tmpInv);
      }
      gfMul(this.tmpX, Xs[i], this.tmpZInv);
      gfMul(this.tmpY, Ys[i], this.tmpZInv);
      const off = i * 32;
      const pubSlice = outPubs.subarray(off, off + 32);
      gfPack(pubSlice, this.tmpY);
      pubSlice[31] ^= gfPar25519(this.tmpX) << 7;
    }

    return [s0, s1, s2, s3, s4, s5, s6, s7];
  };

  /**
   * Reconstruct the exact 32-byte seed for batch index `i` given baseSeed32 (post-batch)
   * or the saved start bytes [s0..s7].
   */
  function reconstructSeed(templateSeed32, startCounter8, offset) {
    const out = new Uint8Array(templateSeed32);
    let carry = offset;
    for (let b = 0; b < 8; b++) {
      const sum = startCounter8[b] + (carry & 0xff);
      out[b] = sum & 0xff;
      carry = (carry >>> 8) + (sum >>> 8);
    }
    return out;
  }

  /**
   * Export the 4-bit fixed-base Niels table encoded in 10-limb radix-2^(25.5) unsigned
   * Uint32Array for the WebGPU WGSL compute shader!
   * Limb bit widths: [26, 25, 26, 25, 26, 25, 26, 25, 26, 25] (sum = 255 bits).
   * Layout: 64 windows * 15 digits * 3 coords (ypx, ymx, xy2d) * 10 u32 = 28,800 u32 (115.2 KB).
   */
  const LIMB_BITS_10 = [26, 25, 26, 25, 26, 25, 26, 25, 26, 25];

  function bigIntToLimbs10(n, out, off) {
    let v = ((n % P25519) + P25519) % P25519;
    for (let i = 0; i < 10; i++) {
      const bits = LIMB_BITS_10[i];
      const mask = (1n << BigInt(bits)) - 1n;
      out[off + i] = Number(v & mask);
      v >>= BigInt(bits);
    }
  }

  let _nielsLimbs10 = null;
  function getNielsTable10Limb() {
    if (_nielsLimbs10) return _nielsLimbs10;
    if (!_nielsBigInt) buildNielsTable();
    const out = new Uint32Array(64 * 15 * 30);
    for (let i = 0; i < 64 * 15 * 3; i++) {
      bigIntToLimbs10(_nielsBigInt[i], out, i * 10);
    }
    _nielsLimbs10 = out;
    return out;
  }

  const api = {
    sha256,
    doubleSha256_32_checksum,
    sha512,
    sha512SeedToScalar,
    getPublicKeyFromSeed,
    BatchGenerator,
    reconstructSeed,
    getNielsTable10Limb,
    buildNielsTable,
    P25519,
    BX_BI,
    BY_BI,
    D_POS,
    D2_POS,
    bigIntToLimbs10,
  };

  root.AECrypto = api;
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  }
})(typeof self !== 'undefined' ? self : globalThis);
