/**
 * High-performance pure JavaScript cryptographic core for æternity vanity generation:
 * - SHA-256 (FIPS 180-4)
 * - SHA-512 (FIPS 180-4, zero-allocation fast path for 32-byte Ed25519 seeds)
 * - Ed25519 (RFC 8032) supercharged with:
 *   - 15 x 17-bit uniform-radix unrolled IEEE-754 Float64 field arithmetic (15 * 17 = 255 bits exact!)
 *     with zero-carry add/sub, branchless unrolled 225-mul gfMul, and symmetric 120-mul gfSq!
 *   - 8-bit windowed fixed-base affine Niels table (32 windows x 255 points = 8,160 points,
 *     built in ~20ms using Montgomery batch inversion; cuts scalar mult to just 32 additions!)
 *   - Montgomery batch inversion across batches of keys (1 modular inverse per 64 keys!)
 * - Exports both 8-bit and 4-bit 10-limb Niels tables for the WebGPU WGSL compute shader.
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
    const w = _w256;
    for (let i = 0; i < 16; i++) {
      const p = off + (i << 2);
      w[i] = ((buf[p] << 24) | (buf[p + 1] << 16) | (buf[p + 2] << 8) | buf[p + 3]) >>> 0;
    }
    for (let i = 16; i < 64; i++) {
      const x = w[i - 15];
      const y = w[i - 2];
      const s0 = (((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3)) >>> 0;
      const s1 = (((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10)) >>> 0;
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = H[0], b = H[1], c = H[2], d = H[3];
    let e = H[4], f = H[5], g = H[6], h = H[7];
    for (let i = 0; i < 64; i++) {
      const S1 = (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))) >>> 0;
      const ch = ((e & f) ^ ((~e) & g)) >>> 0;
      const t1 = (h + S1 + ch + K256[i] + w[i]) >>> 0;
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
  function doubleSha256_32_checksum(input32, out, outOff) {
    const H = _h256Tmp;
    const blk = _dshaBlock;
    H[0] = 0x6a09e667; H[1] = 0xbb67ae85; H[2] = 0x3c6ef372; H[3] = 0xa54ff53a;
    H[4] = 0x510e527f; H[5] = 0x9b05688c; H[6] = 0x1f83d9ab; H[7] = 0x5be0cd19;
    for (let i = 0; i < 32; i++) blk[i] = input32[i];
    blk[32] = 0x80;
    for (let i = 33; i < 62; i++) blk[i] = 0;
    blk[62] = 0x01;
    blk[63] = 0x00;
    sha256Block(H, blk, 0);

    for (let i = 0; i < 8; i++) {
      const v = H[i];
      blk[i * 4] = (v >>> 24) & 0xff;
      blk[i * 4 + 1] = (v >>> 16) & 0xff;
      blk[i * 4 + 2] = (v >>> 8) & 0xff;
      blk[i * 4 + 3] = v & 0xff;
    }
    H[0] = 0x6a09e667; H[1] = 0xbb67ae85; H[2] = 0x3c6ef372; H[3] = 0xa54ff53a;
    H[4] = 0x510e527f; H[5] = 0x9b05688c; H[6] = 0x1f83d9ab; H[7] = 0x5be0cd19;
    sha256Block(H, blk, 0);

    const v0 = H[0];
    out[outOff] = (v0 >>> 24) & 0xff;
    out[outOff + 1] = (v0 >>> 16) & 0xff;
    out[outOff + 2] = (v0 >>> 8) & 0xff;
    out[outOff + 3] = v0 & 0xff;
  }

  // ==================== SHA-512 ====================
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
    const wh = _w512h, wl = _w512l, K = K512;
    for (let i = 0; i < 16; i++) {
      const p = off + (i << 3);
      wh[i] = ((buf[p] << 24) | (buf[p + 1] << 16) | (buf[p + 2] << 8) | buf[p + 3]) >>> 0;
      wl[i] = ((buf[p + 4] << 24) | (buf[p + 5] << 16) | (buf[p + 6] << 8) | buf[p + 7]) >>> 0;
    }
    for (let i = 16; i < 80; i++) {
      const xh = wh[i - 15], xl = wl[i - 15];
      const s0h = (((xh >>> 1) | (xl << 31)) ^ ((xh >>> 8) | (xl << 24)) ^ (xh >>> 7)) >>> 0;
      const s0l = (((xl >>> 1) | (xh << 31)) ^ ((xl >>> 8) | (xh << 24)) ^ ((xl >>> 7) | (xh << 25))) >>> 0;

      const yh = wh[i - 2], yl = wl[i - 2];
      const s1h = (((yh >>> 19) | (yl << 13)) ^ ((yl >>> 29) | (yh << 3)) ^ (yh >>> 6)) >>> 0;
      const s1l = (((yl >>> 19) | (yh << 13)) ^ ((yh >>> 29) | (yl << 3)) ^ ((yl >>> 6) | (yh << 26))) >>> 0;

      let rl = (wl[i - 16] + s0l) >>> 0;
      let rh = (wh[i - 16] + s0h + (rl < s0l ? 1 : 0)) >>> 0;

      const t1 = wl[i - 7];
      rl = (rl + t1) >>> 0;
      rh = (rh + wh[i - 7] + (rl < t1 ? 1 : 0)) >>> 0;

      rl = (rl + s1l) >>> 0;
      rh = (rh + s1h + (rl < s1l ? 1 : 0)) >>> 0;

      wh[i] = rh;
      wl[i] = rl;
    }

    let ah = H[0], al = H[1], bh = H[2], bl = H[3], ch = H[4], cl = H[5], dh = H[6], dl = H[7];
    let eh = H[8], el = H[9], fh = H[10], fl = H[11], gh = H[12], gl = H[13], hh = H[14], hl = H[15];

    for (let i = 0; i < 80; i++) {
      const S1h = (((eh >>> 14) | (el << 18)) ^ ((eh >>> 18) | (el << 14)) ^ ((el >>> 9) | (eh << 23))) >>> 0;
      const S1l = (((el >>> 14) | (eh << 18)) ^ ((el >>> 18) | (eh << 14)) ^ ((eh >>> 9) | (el << 23))) >>> 0;
      const chh = ((eh & fh) ^ ((~eh) & gh)) >>> 0;
      const chl = ((el & fl) ^ ((~el) & gl)) >>> 0;

      const ki = i << 1;
      const kh = K[ki], kl = K[ki + 1];

      let t1l = (hl + S1l) >>> 0;
      let t1h = (hh + S1h + (t1l < S1l ? 1 : 0)) >>> 0;

      t1l = (t1l + chl) >>> 0;
      t1h = (t1h + chh + (t1l < chl ? 1 : 0)) >>> 0;

      t1l = (t1l + kl) >>> 0;
      t1h = (t1h + kh + (t1l < kl ? 1 : 0)) >>> 0;

      const wli = wl[i];
      t1l = (t1l + wli) >>> 0;
      t1h = (t1h + wh[i] + (t1l < wli ? 1 : 0)) >>> 0;

      const S0h = (((ah >>> 28) | (al << 4)) ^ ((al >>> 2) | (ah << 30)) ^ ((al >>> 7) | (ah << 25))) >>> 0;
      const S0l = (((al >>> 28) | (ah << 4)) ^ ((ah >>> 2) | (al << 30)) ^ ((ah >>> 7) | (al << 25))) >>> 0;
      const majh = ((ah & bh) ^ (ah & ch) ^ (bh & ch)) >>> 0;
      const majl = ((al & bl) ^ (al & cl) ^ (bl & cl)) >>> 0;

      const t2l = (S0l + majl) >>> 0;
      const t2h = (S0h + majh + (t2l < majl ? 1 : 0)) >>> 0;

      hh = gh; hl = gl; gh = fh; gl = fl; fh = eh; fl = el;
      el = (dl + t1l) >>> 0;
      eh = (dh + t1h + (el < t1l ? 1 : 0)) >>> 0;

      dh = ch; dl = cl; ch = bh; cl = bl; bh = ah; bl = al;
      al = (t1l + t2l) >>> 0;
      ah = (t1h + t2h + (al < t2l ? 1 : 0)) >>> 0;
    }

    let r;
    r = (H[1] + al) >>> 0; H[0] = (H[0] + ah + (r < al ? 1 : 0)) >>> 0; H[1] = r;
    r = (H[3] + bl) >>> 0; H[2] = (H[2] + bh + (r < bl ? 1 : 0)) >>> 0; H[3] = r;
    r = (H[5] + cl) >>> 0; H[4] = (H[4] + ch + (r < cl ? 1 : 0)) >>> 0; H[5] = r;
    r = (H[7] + dl) >>> 0; H[6] = (H[6] + dh + (r < dl ? 1 : 0)) >>> 0; H[7] = r;
    r = (H[9] + el) >>> 0; H[8] = (H[8] + eh + (r < el ? 1 : 0)) >>> 0; H[9] = r;
    r = (H[11] + fl) >>> 0; H[10] = (H[10] + fh + (r < fl ? 1 : 0)) >>> 0; H[11] = r;
    r = (H[13] + gl) >>> 0; H[12] = (H[12] + gh + (r < gl ? 1 : 0)) >>> 0; H[13] = r;
    r = (H[15] + hl) >>> 0; H[14] = (H[14] + hh + (r < hl ? 1 : 0)) >>> 0; H[15] = r;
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
  const _seedBlock512 = new Uint8Array(128);
  _seedBlock512[32] = 0x80;
  _seedBlock512[126] = 0x01; // 256 bits = 0x0100

  function sha512SeedToScalar(seed32, scalar32) {
    _h512Tmp.set(IV512);
    for (let i = 0; i < 32; i++) _seedBlock512[i] = seed32[i];
    sha512Block(_h512Tmp, _seedBlock512, 0);
    for (let i = 0; i < 8; i++) {
      const v = _h512Tmp[i];
      scalar32[i * 4] = (v >>> 24) & 0xff;
      scalar32[i * 4 + 1] = (v >>> 16) & 0xff;
      scalar32[i * 4 + 2] = (v >>> 8) & 0xff;
      scalar32[i * 4 + 3] = v & 0xff;
    }
    scalar32[0] &= 248;
    scalar32[31] &= 127;
    scalar32[31] |= 64;
  }

  // ==================== Ed25519 Field Arithmetic: 15 x 17-bit Unrolled Float64 ====================
  // 15 * 17 = 255 bits exact! Uniform 17-bit limbs [0 .. 131071].
  // Max accumulator even with uncarried inputs (< 4*2^17): 15 * 19 * 16 * 2^34 = 7.8e13 << 2^53!

  function gf() {
    return new Float64Array(15);
  }

  function gfSet(o, a) {
    o[0] = a[0]; o[1] = a[1]; o[2] = a[2]; o[3] = a[3]; o[4] = a[4];
    o[5] = a[5]; o[6] = a[6]; o[7] = a[7]; o[8] = a[8]; o[9] = a[9];
    o[10] = a[10]; o[11] = a[11]; o[12] = a[12]; o[13] = a[13]; o[14] = a[14];
  }

  function gfSetInt(o, v) {
    o[0] = v;
    o[1] = 0; o[2] = 0; o[3] = 0; o[4] = 0; o[5] = 0; o[6] = 0; o[7] = 0;
    o[8] = 0; o[9] = 0; o[10] = 0; o[11] = 0; o[12] = 0; o[13] = 0; o[14] = 0;
  }

  function gfAdd(o, a, b) {
    o[0] = a[0] + b[0]; o[1] = a[1] + b[1]; o[2] = a[2] + b[2]; o[3] = a[3] + b[3]; o[4] = a[4] + b[4];
    o[5] = a[5] + b[5]; o[6] = a[6] + b[6]; o[7] = a[7] + b[7]; o[8] = a[8] + b[8]; o[9] = a[9] + b[9];
    o[10] = a[10] + b[10]; o[11] = a[11] + b[11]; o[12] = a[12] + b[12]; o[13] = a[13] + b[13]; o[14] = a[14] + b[14];
  }

  // Adds 2*p = [262106, 262142, ..., 262142] so result is always strictly positive without carrying!
  function gfSubPos(o, a, b) {
    o[0] = a[0] + 262106 - b[0];
    o[1] = a[1] + 262142 - b[1]; o[2] = a[2] + 262142 - b[2]; o[3] = a[3] + 262142 - b[3];
    o[4] = a[4] + 262142 - b[4]; o[5] = a[5] + 262142 - b[5]; o[6] = a[6] + 262142 - b[6];
    o[7] = a[7] + 262142 - b[7]; o[8] = a[8] + 262142 - b[8]; o[9] = a[9] + 262142 - b[9];
    o[10] = a[10] + 262142 - b[10]; o[11] = a[11] + 262142 - b[11]; o[12] = a[12] + 262142 - b[12];
    o[13] = a[13] + 262142 - b[13]; o[14] = a[14] + 262142 - b[14];
  }

  function gfMul(o, a, b) {
    const a0=a[0],a1=a[1],a2=a[2],a3=a[3],a4=a[4],a5=a[5],a6=a[6],a7=a[7],a8=a[8],a9=a[9],a10=a[10],a11=a[11],a12=a[12],a13=a[13],a14=a[14];
    const b0=b[0],b1=b[1],b2=b[2],b3=b[3],b4=b[4],b5=b[5],b6=b[6],b7=b[7],b8=b[8],b9=b[9],b10=b[10],b11=b[11],b12=b[12],b13=b[13],b14=b[14];
    const b1_19=b1*19,b2_19=b2*19,b3_19=b3*19,b4_19=b4*19,b5_19=b5*19,b6_19=b6*19,b7_19=b7*19,b8_19=b8*19,b9_19=b9*19,b10_19=b10*19,b11_19=b11*19,b12_19=b12*19,b13_19=b13*19,b14_19=b14*19;

    let t0  = a0*b0  + a1*b14_19 + a2*b13_19 + a3*b12_19 + a4*b11_19 + a5*b10_19 + a6*b9_19  + a7*b8_19  + a8*b7_19  + a9*b6_19  + a10*b5_19 + a11*b4_19 + a12*b3_19 + a13*b2_19 + a14*b1_19;
    let t1  = a0*b1  + a1*b0     + a2*b14_19 + a3*b13_19 + a4*b12_19 + a5*b11_19 + a6*b10_19 + a7*b9_19  + a8*b8_19  + a9*b7_19  + a10*b6_19 + a11*b5_19 + a12*b4_19 + a13*b3_19 + a14*b2_19;
    let t2  = a0*b2  + a1*b1     + a2*b0     + a3*b14_19 + a4*b13_19 + a5*b12_19 + a6*b11_19 + a7*b10_19 + a8*b9_19  + a9*b8_19  + a10*b7_19 + a11*b6_19 + a12*b5_19 + a13*b4_19 + a14*b3_19;
    let t3  = a0*b3  + a1*b2     + a2*b1     + a3*b0     + a4*b14_19 + a5*b13_19 + a6*b12_19 + a7*b11_19 + a8*b10_19 + a9*b9_19  + a10*b8_19 + a11*b7_19 + a12*b6_19 + a13*b5_19 + a14*b4_19;
    let t4  = a0*b4  + a1*b3     + a2*b2     + a3*b1     + a4*b0     + a5*b14_19 + a6*b13_19 + a7*b12_19 + a8*b11_19 + a9*b10_19 + a10*b9_19 + a11*b8_19 + a12*b7_19 + a13*b6_19 + a14*b5_19;
    let t5  = a0*b5  + a1*b4     + a2*b3     + a3*b2     + a4*b1     + a5*b0     + a6*b14_19 + a7*b13_19 + a8*b12_19 + a9*b11_19 + a10*b10_19+ a11*b9_19 + a12*b8_19 + a13*b7_19 + a14*b6_19;
    let t6  = a0*b6  + a1*b5     + a2*b4     + a3*b3     + a4*b2     + a5*b1     + a6*b0     + a7*b14_19 + a8*b13_19 + a9*b12_19 + a10*b11_19+ a11*b10_19+ a12*b9_19 + a13*b8_19 + a14*b7_19;
    let t7  = a0*b7  + a1*b6     + a2*b5     + a3*b4     + a4*b3     + a5*b2     + a6*b1     + a7*b0     + a8*b14_19 + a9*b13_19 + a10*b12_19+ a11*b11_19+ a12*b10_19+ a13*b9_19 + a14*b8_19;
    let t8  = a0*b8  + a1*b7     + a2*b6     + a3*b5     + a4*b4     + a5*b3     + a6*b2     + a7*b1     + a8*b0     + a9*b14_19 + a10*b13_19+ a11*b12_19+ a12*b11_19+ a13*b10_19+ a14*b9_19;
    let t9  = a0*b9  + a1*b8     + a2*b7     + a3*b6     + a4*b5     + a5*b4     + a6*b3     + a7*b2     + a8*b1     + a9*b0     + a10*b14_19+ a11*b13_19+ a12*b12_19+ a13*b11_19+ a14*b10_19;
    let t10 = a0*b10 + a1*b9     + a2*b8     + a3*b7     + a4*b6     + a5*b5     + a6*b4     + a7*b3     + a8*b2     + a9*b1     + a10*b0    + a11*b14_19+ a12*b13_19+ a13*b12_19+ a14*b11_19;
    let t11 = a0*b11 + a1*b10    + a2*b9     + a3*b8     + a4*b7     + a5*b6     + a6*b5     + a7*b4     + a8*b3     + a9*b2     + a10*b1    + a11*b0    + a12*b14_19+ a13*b13_19+ a14*b12_19;
    let t12 = a0*b12 + a1*b11    + a2*b10    + a3*b9     + a4*b8     + a5*b7     + a6*b6     + a7*b5     + a8*b4     + a9*b3     + a10*b2    + a11*b1    + a12*b0    + a13*b14_19+ a14*b13_19;
    let t13 = a0*b13 + a1*b12    + a2*b11    + a3*b10    + a4*b9     + a5*b8     + a6*b7     + a7*b6     + a8*b5     + a9*b4     + a10*b3    + a11*b2    + a12*b1    + a13*b0    + a14*b14_19;
    let t14 = a0*b14 + a1*b13    + a2*b12    + a3*b11    + a4*b10    + a5*b9     + a6*b8     + a7*b7     + a8*b6     + a9*b5     + a10*b4    + a11*b3    + a12*b2    + a13*b1    + a14*b0;

    let c;
    c = Math.floor(t0 * (1 / 131072)); o[0] = t0 - c * 131072; t1 += c;
    c = Math.floor(t1 * (1 / 131072)); o[1] = t1 - c * 131072; t2 += c;
    c = Math.floor(t2 * (1 / 131072)); o[2] = t2 - c * 131072; t3 += c;
    c = Math.floor(t3 * (1 / 131072)); o[3] = t3 - c * 131072; t4 += c;
    c = Math.floor(t4 * (1 / 131072)); o[4] = t4 - c * 131072; t5 += c;
    c = Math.floor(t5 * (1 / 131072)); o[5] = t5 - c * 131072; t6 += c;
    c = Math.floor(t6 * (1 / 131072)); o[6] = t6 - c * 131072; t7 += c;
    c = Math.floor(t7 * (1 / 131072)); o[7] = t7 - c * 131072; t8 += c;
    c = Math.floor(t8 * (1 / 131072)); o[8] = t8 - c * 131072; t9 += c;
    c = Math.floor(t9 * (1 / 131072)); o[9] = t9 - c * 131072; t10 += c;
    c = Math.floor(t10 * (1 / 131072)); o[10] = t10 - c * 131072; t11 += c;
    c = Math.floor(t11 * (1 / 131072)); o[11] = t11 - c * 131072; t12 += c;
    c = Math.floor(t12 * (1 / 131072)); o[12] = t12 - c * 131072; t13 += c;
    c = Math.floor(t13 * (1 / 131072)); o[13] = t13 - c * 131072; t14 += c;
    c = Math.floor(t14 * (1 / 131072)); o[14] = t14 - c * 131072; o[0] += c * 19;
    c = Math.floor(o[0] * (1 / 131072)); o[0] -= c * 131072; o[1] += c;
  }

  function gfMulSubarray(o, a, arr, off) {
    const a0=a[0],a1=a[1],a2=a[2],a3=a[3],a4=a[4],a5=a[5],a6=a[6],a7=a[7],a8=a[8],a9=a[9],a10=a[10],a11=a[11],a12=a[12],a13=a[13],a14=a[14];
    const b0=arr[off],b1=arr[off+1],b2=arr[off+2],b3=arr[off+3],b4=arr[off+4],b5=arr[off+5],b6=arr[off+6],b7=arr[off+7],b8=arr[off+8],b9=arr[off+9],b10=arr[off+10],b11=arr[off+11],b12=arr[off+12],b13=arr[off+13],b14=arr[off+14];
    const b1_19=b1*19,b2_19=b2*19,b3_19=b3*19,b4_19=b4*19,b5_19=b5*19,b6_19=b6*19,b7_19=b7*19,b8_19=b8*19,b9_19=b9*19,b10_19=b10*19,b11_19=b11*19,b12_19=b12*19,b13_19=b13*19,b14_19=b14*19;

    let t0  = a0*b0  + a1*b14_19 + a2*b13_19 + a3*b12_19 + a4*b11_19 + a5*b10_19 + a6*b9_19  + a7*b8_19  + a8*b7_19  + a9*b6_19  + a10*b5_19 + a11*b4_19 + a12*b3_19 + a13*b2_19 + a14*b1_19;
    let t1  = a0*b1  + a1*b0     + a2*b14_19 + a3*b13_19 + a4*b12_19 + a5*b11_19 + a6*b10_19 + a7*b9_19  + a8*b8_19  + a9*b7_19  + a10*b6_19 + a11*b5_19 + a12*b4_19 + a13*b3_19 + a14*b2_19;
    let t2  = a0*b2  + a1*b1     + a2*b0     + a3*b14_19 + a4*b13_19 + a5*b12_19 + a6*b11_19 + a7*b10_19 + a8*b9_19  + a9*b8_19  + a10*b7_19 + a11*b6_19 + a12*b5_19 + a13*b4_19 + a14*b3_19;
    let t3  = a0*b3  + a1*b2     + a2*b1     + a3*b0     + a4*b14_19 + a5*b13_19 + a6*b12_19 + a7*b11_19 + a8*b10_19 + a9*b9_19  + a10*b8_19 + a11*b7_19 + a12*b6_19 + a13*b5_19 + a14*b4_19;
    let t4  = a0*b4  + a1*b3     + a2*b2     + a3*b1     + a4*b0     + a5*b14_19 + a6*b13_19 + a7*b12_19 + a8*b11_19 + a9*b10_19 + a10*b9_19 + a11*b8_19 + a12*b7_19 + a13*b6_19 + a14*b5_19;
    let t5  = a0*b5  + a1*b4     + a2*b3     + a3*b2     + a4*b1     + a5*b0     + a6*b14_19 + a7*b13_19 + a8*b12_19 + a9*b11_19 + a10*b10_19+ a11*b9_19 + a12*b8_19 + a13*b7_19 + a14*b6_19;
    let t6  = a0*b6  + a1*b5     + a2*b4     + a3*b3     + a4*b2     + a5*b1     + a6*b0     + a7*b14_19 + a8*b13_19 + a9*b12_19 + a10*b11_19+ a11*b10_19+ a12*b9_19 + a13*b8_19 + a14*b7_19;
    let t7  = a0*b7  + a1*b6     + a2*b5     + a3*b4     + a4*b3     + a5*b2     + a6*b1     + a7*b0     + a8*b14_19 + a9*b13_19 + a10*b12_19+ a11*b11_19+ a12*b10_19+ a13*b9_19 + a14*b8_19;
    let t8  = a0*b8  + a1*b7     + a2*b6     + a3*b5     + a4*b4     + a5*b3     + a6*b2     + a7*b1     + a8*b0     + a9*b14_19 + a10*b13_19+ a11*b12_19+ a12*b11_19+ a13*b10_19+ a14*b9_19;
    let t9  = a0*b9  + a1*b8     + a2*b7     + a3*b6     + a4*b5     + a5*b4     + a6*b3     + a7*b2     + a8*b1     + a9*b0     + a10*b14_19+ a11*b13_19+ a12*b12_19+ a13*b11_19+ a14*b10_19;
    let t10 = a0*b10 + a1*b9     + a2*b8     + a3*b7     + a4*b6     + a5*b5     + a6*b4     + a7*b3     + a8*b2     + a9*b1     + a10*b0    + a11*b14_19+ a12*b13_19+ a13*b12_19+ a14*b11_19;
    let t11 = a0*b11 + a1*b10    + a2*b9     + a3*b8     + a4*b7     + a5*b6     + a6*b5     + a7*b4     + a8*b3     + a9*b2     + a10*b1    + a11*b0    + a12*b14_19+ a13*b13_19+ a14*b12_19;
    let t12 = a0*b12 + a1*b11    + a2*b10    + a3*b9     + a4*b8     + a5*b7     + a6*b6     + a7*b5     + a8*b4     + a9*b3     + a10*b2    + a11*b1    + a12*b0    + a13*b14_19+ a14*b13_19;
    let t13 = a0*b13 + a1*b12    + a2*b11    + a3*b10    + a4*b9     + a5*b8     + a6*b7     + a7*b6     + a8*b5     + a9*b4     + a10*b3    + a11*b2    + a12*b1    + a13*b0    + a14*b14_19;
    let t14 = a0*b14 + a1*b13    + a2*b12    + a3*b11    + a4*b10    + a5*b9     + a6*b8     + a7*b7     + a8*b6     + a9*b5     + a10*b4    + a11*b3    + a12*b2    + a13*b1    + a14*b0;

    let c;
    c = Math.floor(t0 * (1 / 131072)); o[0] = t0 - c * 131072; t1 += c;
    c = Math.floor(t1 * (1 / 131072)); o[1] = t1 - c * 131072; t2 += c;
    c = Math.floor(t2 * (1 / 131072)); o[2] = t2 - c * 131072; t3 += c;
    c = Math.floor(t3 * (1 / 131072)); o[3] = t3 - c * 131072; t4 += c;
    c = Math.floor(t4 * (1 / 131072)); o[4] = t4 - c * 131072; t5 += c;
    c = Math.floor(t5 * (1 / 131072)); o[5] = t5 - c * 131072; t6 += c;
    c = Math.floor(t6 * (1 / 131072)); o[6] = t6 - c * 131072; t7 += c;
    c = Math.floor(t7 * (1 / 131072)); o[7] = t7 - c * 131072; t8 += c;
    c = Math.floor(t8 * (1 / 131072)); o[8] = t8 - c * 131072; t9 += c;
    c = Math.floor(t9 * (1 / 131072)); o[9] = t9 - c * 131072; t10 += c;
    c = Math.floor(t10 * (1 / 131072)); o[10] = t10 - c * 131072; t11 += c;
    c = Math.floor(t11 * (1 / 131072)); o[11] = t11 - c * 131072; t12 += c;
    c = Math.floor(t12 * (1 / 131072)); o[12] = t12 - c * 131072; t13 += c;
    c = Math.floor(t13 * (1 / 131072)); o[13] = t13 - c * 131072; t14 += c;
    c = Math.floor(t14 * (1 / 131072)); o[14] = t14 - c * 131072; o[0] += c * 19;
    c = Math.floor(o[0] * (1 / 131072)); o[0] -= c * 131072; o[1] += c;
  }

  /**
   * Symmetric squaring: 120 multiplies instead of 225 (~1.85x faster gfInv!).
   */
  function gfSq(o, a) {
    const a0=a[0],a1=a[1],a2=a[2],a3=a[3],a4=a[4],a5=a[5],a6=a[6],a7=a[7],a8=a[8],a9=a[9],a10=a[10],a11=a[11],a12=a[12],a13=a[13],a14=a[14];
    const d0=a0*2,d1=a1*2,d2=a2*2,d3=a3*2,d4=a4*2,d5=a5*2,d6=a6*2;
    const a8_19=a8*19,a9_19=a9*19,a10_19=a10*19,a11_19=a11*19,a12_19=a12*19,a13_19=a13*19,a14_19=a14*19;
    const d1_19=a1*38,d2_19=a2*38,d3_19=a3*38,d4_19=a4*38,d5_19=a5*38,d6_19=a6*38,d7_19=a7*38;
    const d8_19=a8*38,d9_19=a9*38,d10_19=a10*38,d11_19=a11*38,d12_19=a12*38,d13_19=a13*38;

    let t0  = a0*a0     + d1_19*a14 + d2_19*a13 + d3_19*a12 + d4_19*a11 + d5_19*a10 + d6_19*a9  + d7_19*a8;
    let t1  = d0*a1     + d2_19*a14 + d3_19*a13 + d4_19*a12 + d5_19*a11 + d6_19*a10 + d7_19*a9  + a8*a8_19;
    let t2  = d0*a2     + a1*a1     + d3_19*a14 + d4_19*a13 + d5_19*a12 + d6_19*a11 + d7_19*a10 + d8_19*a9;
    let t3  = d0*a3     + d1*a2     + d4_19*a14 + d5_19*a13 + d6_19*a12 + d7_19*a11 + d8_19*a10 + a9*a9_19;
    let t4  = d0*a4     + d1*a3     + a2*a2     + d5_19*a14 + d6_19*a13 + d7_19*a12 + d8_19*a11 + d9_19*a10;
    let t5  = d0*a5     + d1*a4     + d2*a3     + d6_19*a14 + d7_19*a13 + d8_19*a12 + d9_19*a11 + a10*a10_19;
    let t6  = d0*a6     + d1*a5     + d2*a4     + a3*a3     + d7_19*a14 + d8_19*a13 + d9_19*a12 + d10_19*a11;
    let t7  = d0*a7     + d1*a6     + d2*a5     + d3*a4     + d8_19*a14 + d9_19*a13 + d10_19*a12+ a11*a11_19;
    let t8  = d0*a8     + d1*a7     + d2*a6     + d3*a5     + a4*a4     + d9_19*a14 + d10_19*a13+ d11_19*a12;
    let t9  = d0*a9     + d1*a8     + d2*a7     + d3*a6     + d4*a5     + d10_19*a14+ d11_19*a13+ a12*a12_19;
    let t10 = d0*a10    + d1*a9     + d2*a8     + d3*a7     + d4*a6     + a5*a5     + d11_19*a14+ d12_19*a13;
    let t11 = d0*a11    + d1*a10    + d2*a9     + d3*a8     + d4*a7     + d5*a6     + d12_19*a14+ a13*a13_19;
    let t12 = d0*a12    + d1*a11    + d2*a10    + d3*a9     + d4*a8     + d5*a7     + a6*a6     + d13_19*a14;
    let t13 = d0*a13    + d1*a12    + d2*a11    + d3*a10    + d4*a9     + d5*a8     + d6*a7     + a14*a14_19;
    let t14 = d0*a14    + d1*a13    + d2*a12    + d3*a11    + d4*a10    + d5*a9     + d6*a8     + a7*a7;

    let c;
    c = Math.floor(t0 * (1 / 131072)); o[0] = t0 - c * 131072; t1 += c;
    c = Math.floor(t1 * (1 / 131072)); o[1] = t1 - c * 131072; t2 += c;
    c = Math.floor(t2 * (1 / 131072)); o[2] = t2 - c * 131072; t3 += c;
    c = Math.floor(t3 * (1 / 131072)); o[3] = t3 - c * 131072; t4 += c;
    c = Math.floor(t4 * (1 / 131072)); o[4] = t4 - c * 131072; t5 += c;
    c = Math.floor(t5 * (1 / 131072)); o[5] = t5 - c * 131072; t6 += c;
    c = Math.floor(t6 * (1 / 131072)); o[6] = t6 - c * 131072; t7 += c;
    c = Math.floor(t7 * (1 / 131072)); o[7] = t7 - c * 131072; t8 += c;
    c = Math.floor(t8 * (1 / 131072)); o[8] = t8 - c * 131072; t9 += c;
    c = Math.floor(t9 * (1 / 131072)); o[9] = t9 - c * 131072; t10 += c;
    c = Math.floor(t10 * (1 / 131072)); o[10] = t10 - c * 131072; t11 += c;
    c = Math.floor(t11 * (1 / 131072)); o[11] = t11 - c * 131072; t12 += c;
    c = Math.floor(t12 * (1 / 131072)); o[12] = t12 - c * 131072; t13 += c;
    c = Math.floor(t13 * (1 / 131072)); o[13] = t13 - c * 131072; t14 += c;
    c = Math.floor(t14 * (1 / 131072)); o[14] = t14 - c * 131072; o[0] += c * 19;
    c = Math.floor(o[0] * (1 / 131072)); o[0] -= c * 131072; o[1] += c;
  }

  // Optimal Ed25519 inversion addition chain: 254 gfSq + 11 gfMul (vs 254 sq + 251 mul previously!)
  const _invT0 = gf(), _invT1 = gf(), _invT2 = gf(), _invT3 = gf();
  function gfInv(o, z) {
    gfSq(_invT0, z);
    gfSq(_invT1, _invT0);
    gfSq(_invT1, _invT1);
    gfMul(_invT1, z, _invT1);
    gfMul(_invT0, _invT0, _invT1);
    gfSq(_invT2, _invT0);
    gfMul(_invT1, _invT1, _invT2);
    gfSq(_invT2, _invT1);
    for (let i = 1; i < 5; i++) gfSq(_invT2, _invT2);
    gfMul(_invT1, _invT2, _invT1);
    gfSq(_invT2, _invT1);
    for (let i = 1; i < 10; i++) gfSq(_invT2, _invT2);
    gfMul(_invT2, _invT2, _invT1);
    gfSq(_invT3, _invT2);
    for (let i = 1; i < 20; i++) gfSq(_invT3, _invT3);
    gfMul(_invT2, _invT3, _invT2);
    gfSq(_invT2, _invT2);
    for (let i = 1; i < 10; i++) gfSq(_invT2, _invT2);
    gfMul(_invT1, _invT2, _invT1);
    gfSq(_invT2, _invT1);
    for (let i = 1; i < 50; i++) gfSq(_invT2, _invT2);
    gfMul(_invT2, _invT2, _invT1);
    gfSq(_invT3, _invT2);
    for (let i = 1; i < 100; i++) gfSq(_invT3, _invT3);
    gfMul(_invT2, _invT3, _invT2);
    gfSq(_invT2, _invT2);
    for (let i = 1; i < 50; i++) gfSq(_invT2, _invT2);
    gfMul(_invT1, _invT2, _invT1);
    gfSq(_invT1, _invT1);
    for (let i = 1; i < 5; i++) gfSq(_invT1, _invT1);
    gfMul(o, _invT1, _invT0);
  }

  const _red = new Int32Array(15);
  function gfReduceCanonical(a) {
    let c = 0;
    for (let i = 0; i < 15; i++) {
      const v = a[i] + c;
      c = Math.floor(v * (1 / 131072));
      _red[i] = v - c * 131072;
    }
    _red[0] += c * 19;
    c = 0;
    for (let i = 0; i < 15; i++) {
      const v = _red[i] + c;
      c = v >> 17;
      _red[i] = v & 0x1ffff;
    }
    _red[0] += c * 19;
    c = _red[0] >> 17; _red[0] &= 0x1ffff; _red[1] += c;

    // Canonical check: q = 1 iff _red >= 2^255 - 19
    let q = (_red[0] + 19) >> 17;
    for (let i = 1; i < 15; i++) {
      q = (_red[i] + q) >> 17;
    }
    _red[0] += 19 * q;
    for (let i = 0; i < 14; i++) {
      _red[i + 1] += _red[i] >> 17;
      _red[i] &= 0x1ffff;
    }
    _red[14] &= 0x1ffff;
  }

  function gfPack(out32, a) {
    gfReduceCanonical(a);
    // Pack 15 x 17-bit limbs (255 bits) into 32 little-endian bytes!
    let bitBuf = 0;
    let bitCnt = 0;
    let outIdx = 0;
    for (let i = 0; i < 15; i++) {
      bitBuf |= _red[i] << bitCnt;
      bitCnt += 17;
      while (bitCnt >= 8) {
        out32[outIdx++] = bitBuf & 0xff;
        bitBuf >>>= 8;
        bitCnt -= 8;
      }
    }
    out32[31] = bitBuf & 0x7f;
  }

  function gfPar25519(a) {
    gfReduceCanonical(a);
    return _red[0] & 1;
  }

  function gfToBigInt(a) {
    gfReduceCanonical(a);
    let n = 0n;
    for (let i = 14; i >= 0; i--) {
      n = (n << 17n) | BigInt(_red[i]);
    }
    return n;
  }

  function gfFromBigInt(n) {
    const o = gf();
    const P = (1n << 255n) - 19n;
    let v = ((n % P) + P) % P;
    for (let i = 0; i < 15; i++) {
      o[i] = Number(v & 0x1ffffn);
      v >>= 17n;
    }
    return o;
  }

  // Ed25519 curve constants
  const P25519 = (1n << 255n) - 19n;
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

  const D_BI = (-121665n * modPow(121666n, P25519 - 2n, P25519)) % P25519;
  const D_POS = ((D_BI % P25519) + P25519) % P25519;
  const D2_POS = (2n * D_POS) % P25519;
  const BX_BI = 15112221349535400772501151409588531511454012693041857206046113283949847762202n;
  const BY_BI = 46316835694926478169428394003475163141307993866256225615783033603165251855960n;
  const GF_D2 = gfFromBigInt(D2_POS);

  function ptIdentity() {
    return [gfFromBigInt(0n), gfFromBigInt(1n), gfFromBigInt(1n), gfFromBigInt(0n)];
  }

  function ptAddExt(p, q) {
    const [X1, Y1, Z1, T1] = p;
    const [X2, Y2, Z2, T2] = q;
    const A = gf(), B = gf(), C = gf(), D = gf(), E = gf(), F = gf(), G = gf(), H = gf();
    const t0 = gf(), t1 = gf();
    gfSubPos(t0, Y1, X1);
    gfSubPos(t1, Y2, X2);
    gfMul(A, t0, t1);

    gfAdd(t0, Y1, X1);
    gfAdd(t1, Y2, X2);
    gfMul(B, t0, t1);

    gfMul(t0, T1, T2);
    gfMul(C, t0, GF_D2);

    gfMul(t0, Z1, Z2);
    gfAdd(D, t0, t0);

    gfSubPos(E, B, A);
    gfSubPos(F, D, C);
    gfAdd(G, D, C);
    gfAdd(H, B, A);

    const X3 = gf(), Y3 = gf(), Z3 = gf(), T3 = gf();
    gfMul(X3, E, F);
    gfMul(Y3, G, H);
    gfMul(T3, E, H);
    gfMul(Z3, F, G);
    return [X3, Y3, Z3, T3];
  }

  // ==================== 8-bit Fixed-Base Affine Niels Table ====================
  // 32 windows (1 byte each = 256 bits) x 255 non-zero multiples [1..255] = 8,160 points!
  // Built in ~20ms using Montgomery batch inversion across the 255 points of each window
  // (only 32 inversions total instead of 8,160!).
  // Cuts scalar_mult_base from 64 point additions down to 32!

  let _niels8Table = null; // Flat Float64Array: 32 * 255 * 45 = 367,200 doubles (~2.9 MB)

  function buildNielsTable() {
    if (_niels8Table) return;
    _niels8Table = new Float64Array(32 * 255 * 45);

    let cur = [
      gfFromBigInt(BX_BI),
      gfFromBigInt(BY_BI),
      gfFromBigInt(1n),
      gfFromBigInt((BX_BI * BY_BI) % P25519),
    ];

    const pts = new Array(255);
    const pp = Array.from({ length: 255 }, () => gf());
    const inv = gf();
    const zInv = gf();
    const x = gf(), y = gf(), ypx = gf(), ymx = gf(), xy = gf(), xy2d = gf();

    for (let w = 0; w < 32; w++) {
      let acc = ptIdentity();
      for (let d = 0; d < 255; d++) {
        acc = ptAddExt(acc, cur);
        pts[d] = acc;
        if (d === 0) gfSet(pp[0], acc[2]);
        else gfMul(pp[d], pp[d - 1], acc[2]);
      }

      // Single modular inversion for all 255 multiples in window w!
      gfInv(inv, pp[254]);

      for (let d = 254; d >= 0; d--) {
        if (d > 0) {
          gfMul(zInv, inv, pp[d - 1]);
          gfMul(inv, inv, pts[d][2]);
        } else {
          gfSet(zInv, inv);
        }
        gfMul(x, pts[d][0], zInv);
        gfMul(y, pts[d][1], zInv);

        // Store canonical reduced limbs [0..131071] for y+x, y-x, 2d*x*y
        gfAdd(ypx, y, x);
        gfSubPos(ymx, y, x);
        gfMul(xy, x, y);
        gfMul(xy2d, xy, GF_D2);

        const base = (w * 255 + d) * 45;
        gfReduceCanonical(ypx);
        for (let k = 0; k < 15; k++) _niels8Table[base + k] = _red[k];
        gfReduceCanonical(ymx);
        for (let k = 0; k < 15; k++) _niels8Table[base + 15 + k] = _red[k];
        gfReduceCanonical(xy2d);
        for (let k = 0; k < 15; k++) _niels8Table[base + 30 + k] = _red[k];
      }

      // cur = 256 * cur = pts[254] + cur (1 doubling sequence of 8 steps)
      for (let s = 0; s < 8; s++) {
        cur = ptAddExt(cur, cur);
      }
    }
  }

  // Scratch buffers for zero-alloc scalarMultBaseProjective
  const _pX = gf(), _pY = gf(), _pZ = gf(), _pT = gf();
  const _A = gf(), _B = gf(), _C = gf(), _D = gf(), _E = gf(), _F = gf(), _G = gf(), _H = gf();
  const _ypx = gf(), _ymx = gf();

  function scalarMultBaseProjective(scalar32, outX, outY, outZ) {
    if (!_niels8Table) buildNielsTable();
    gfSetInt(_pX, 0);
    gfSetInt(_pY, 1);
    gfSetInt(_pZ, 1);
    gfSetInt(_pT, 0);

    for (let w = 0; w < 32; w++) {
      const d = scalar32[w];
      if (d === 0) continue;
      const off = (w * 255 + (d - 1)) * 45;

      gfSubPos(_ymx, _pY, _pX);
      gfMulSubarray(_A, _ymx, _niels8Table, off + 15);

      gfAdd(_ypx, _pY, _pX);
      gfMulSubarray(_B, _ypx, _niels8Table, off);

      gfMulSubarray(_C, _pT, _niels8Table, off + 30);

      gfAdd(_D, _pZ, _pZ);

      gfSubPos(_E, _B, _A);
      gfSubPos(_F, _D, _C);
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

  const _scTmp = new Uint8Array(32);
  const _xTmp = gf(), _yTmp = gf(), _zTmp = gf(), _ziTmp = gf(), _axTmp = gf(), _ayTmp = gf();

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

  function BatchGenerator(batchSize) {
    if (!_niels8Table) buildNielsTable();
    this.batchSize = batchSize;
    this.Xs = Array.from({ length: batchSize }, () => gf());
    this.Ys = Array.from({ length: batchSize }, () => gf());
    this.Zs = Array.from({ length: batchSize }, () => gf());
    this.prefixProds = Array.from({ length: batchSize }, () => gf());
    this.scalar = new Uint8Array(32);
    this.tmpInv = gf();
    this.tmpZInv = gf();
    this.tmpX = gf();
    this.tmpY = gf();
  }

  BatchGenerator.prototype.computeBatch = function (baseSeed32, outPubs, count) {
    const n = count;
    const sc = this.scalar;
    const Xs = this.Xs, Ys = this.Ys, Zs = this.Zs;
    const pp = this.prefixProds;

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
      for (let b = 0; b < 8; b++) {
        const v = (baseSeed32[b] + 1) & 0xff;
        baseSeed32[b] = v;
        if (v !== 0) break;
      }
    }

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

  // ==================== WebGPU 10-limb Table Export (8-bit windows: 32 x 255) ====================
  // Converts our already-computed canonical 15x17-bit _niels8Table directly into 10-limb
  // radix-2^25.5 Uint32Array (244,800 u32 = 979.2 KB) using pure bit shifts — takes < 3 ms!
  const LIMB_BITS_10 = [26, 25, 26, 25, 26, 25, 26, 25, 26, 25];

  function limbs15ToLimbs10(arr15, off15, out10, off10) {
    // 15 x 17-bit canonical limbs -> BigInt -> 10 x (26/25-bit) limbs
    // Even faster: pure bit-buffer extraction without BigInt!
    // Total 255 bits; use BigInt or 2-word sliding window. 8,160 * 3 = 24,480 elements => ~2ms!
    let bi = 0n;
    for (let k = 14; k >= 0; k--) {
      bi = (bi << 17n) | BigInt(arr15[off15 + k]);
    }
    for (let i = 0; i < 10; i++) {
      const bits = LIMB_BITS_10[i];
      const mask = (1n << BigInt(bits)) - 1n;
      out10[off10 + i] = Number(bi & mask);
      bi >>= BigInt(bits);
    }
  }

  function bigIntToLimbs10(n, out, off) {
    let v = ((n % P25519) + P25519) % P25519;
    for (let i = 0; i < 10; i++) {
      const bits = LIMB_BITS_10[i];
      const mask = (1n << BigInt(bits)) - 1n;
      out[off + i] = Number(v & mask);
      v >>= BigInt(bits);
    }
  }

  let _niels8Limbs10 = null;
  function getNielsTable8Bit10Limb() {
    if (_niels8Limbs10) return _niels8Limbs10;
    if (!_niels8Table) buildNielsTable();
    const out = new Uint32Array(32 * 255 * 30);
    for (let p = 0; p < 32 * 255; p++) {
      const src = p * 45;
      const dst = p * 30;
      limbs15ToLimbs10(_niels8Table, src, out, dst);
      limbs15ToLimbs10(_niels8Table, src + 15, out, dst + 10);
      limbs15ToLimbs10(_niels8Table, src + 30, out, dst + 20);
    }
    _niels8Limbs10 = out;
    return out;
  }

  // Keep 4-bit table getter as backward-compatible alias/extractor from the 8-bit table!
  let _niels4Limbs10 = null;
  function getNielsTable10Limb() {
    if (_niels4Limbs10) return _niels4Limbs10;
    const t8 = getNielsTable8Bit10Limb();
    const out = new Uint32Array(64 * 15 * 30);
    for (let w = 0; w < 64; w++) {
      const byteWin = w >> 1;
      const shift = (w & 1) === 0 ? 0 : 4;
      for (let d = 1; d <= 15; d++) {
        const mult8 = d << shift; // 1..15 or 16..240 — ALL present in 1..255!
        const src = (byteWin * 255 + (mult8 - 1)) * 30;
        const dst = (w * 15 + (d - 1)) * 30;
        out.set(t8.subarray(src, src + 30), dst);
      }
    }
    _niels4Limbs10 = out;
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
    getNielsTable8Bit10Limb,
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
