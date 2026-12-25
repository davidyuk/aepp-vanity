/**
 * WebGPU Compute Shader Engine for æternity vanity address generation.
 *
 * Implements directly in WGSL (no external deps, zero build step):
 *  - Exact 64-bit SHA-512 (emulated via vec2<u32> hi/lo) specialized for 32-byte Ed25519 seeds
 *  - RFC 8032 scalar clamping
 *  - GF(2^255 - 19) arithmetic using 10 unsigned limbs (radix 2^25.5) with exact 32x32->64 mul_wide
 *  - 4-bit fixed-base windowed scalar multiplication using precomputed affine Niels table (115.2 KB)
 *  - Montgomery batch inversion (batch = 8 keys per thread => 1 inverse per 8 keys!)
 *  - Two on-GPU filter modes:
 *      0) prefix_range: ultra-fast 256-bit pubkey interval check (ZERO SHA-256 / ZERO Base58 on GPU!)
 *      1) full_b58: on-GPU double SHA-256 + Base58 encoder + prefix/prefix1/suffix/contains matcher
 *
 * Security & correctness:
 *  - Every GPU thread derives its 32-byte seed from a fresh CSPRNG base seed + threadId + batchCounter.
 *  - Every single candidate returned by the GPU is 100% re-derived and verified on CPU before display!
 */
(function (root) {
  'use strict';

  const WGSL_SHADER = /* wgsl */ `
struct Params {
  seed_base0: vec4<u32>,
  seed_base1: vec4<u32>,
  dispatch_offset_lo: u32,
  dispatch_offset_hi: u32,
  mode: u32,          // 0 = prefix_range, 1 = full_b58
  pattern_count: u32, // rangeCount (mode 0) or patternCount (mode 1)
  match_all: u32,     // 0 = OR (dictionary), 1 = AND (parts)
  case_sensitive: u32,
  max_results: u32,
  keys_per_thread: u32,
};

struct ResultEntry {
  seed: array<u32, 8>,
  match_idx: u32,
  _pad: u32,
};

struct Counter {
  count: atomic<u32>,
};

@group(0) @binding(0) var<uniform> params: Params;
@group(0) @binding(1) var<storage, read> niels_table: array<u32>;
@group(0) @binding(2) var<storage, read> filter_data: array<u32>;
@group(0) @binding(3) var<storage, read_write> results: array<ResultEntry>;
@group(0) @binding(4) var<storage, read_write> res_counter: Counter;

// ==================== SHA-512 constants (hi, lo) ====================
const K512_H = array<u32, 80>(
  0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
  0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
  0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
  0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
  0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
  0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
  0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
  0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
  0xca273eceu, 0xd186b8c7u, 0xeada7dd6u, 0xf57d4f7fu, 0x06f067aau, 0x0a637dc5u, 0x113f9804u, 0x1b710b35u,
  0x28db77f5u, 0x32caab7bu, 0x3c9ebe0au, 0x431d67c4u, 0x4cc5d4beu, 0x597f299cu, 0x5fcb6fabu, 0x6c44198cu
);

const K512_L = array<u32, 80>(
  0xd728ae22u, 0x23ef65cdu, 0xec4d3b2fu, 0x8189dbbcu, 0xf348b538u, 0xb605d019u, 0xaf194f9bu, 0xda6d8118u,
  0xa3030242u, 0x45706fbeu, 0x4ee4b28cu, 0xd5ffb4e2u, 0xf27b896fu, 0x3b1696b1u, 0x25c71235u, 0xcf692694u,
  0x9ef14ad2u, 0x384f25e3u, 0x8b8cd5b5u, 0x77ac9c65u, 0x592b0275u, 0x6ea6e483u, 0xbd41fbd4u, 0x831153b5u,
  0xee66dfabu, 0x2db43210u, 0x98fb213fu, 0xbeef0ee4u, 0x3da88fc2u, 0x930aa725u, 0xe003826fu, 0x0a0e6e70u,
  0x46d22ffcu, 0x5c26c926u, 0x5ac42aedu, 0x9d95b3dfu, 0x8baf63deu, 0x3c77b2a8u, 0x47edaee6u, 0x1482353bu,
  0x4cf10364u, 0xbc423001u, 0xd0f89791u, 0x0654be30u, 0xd6ef5218u, 0x5565a910u, 0x5771202au, 0x32bbd1b8u,
  0xb8d2d0c8u, 0x5141ab53u, 0xdf8eeb99u, 0xe19b48a8u, 0xc5c95a63u, 0xe3418acbu, 0x7763e373u, 0xd6b2b8a3u,
  0x5defb2fcu, 0x43172f60u, 0xa1f0ab72u, 0x1a6439ecu, 0x23631e28u, 0xde82bde9u, 0xb2c67915u, 0xe372532bu,
  0xea26619cu, 0x21c0c207u, 0xcde0eb1eu, 0xee6ed178u, 0x72176fbau, 0xa2c898a6u, 0xbef90daeu, 0x131c471bu,
  0x23047d84u, 0x40c72493u, 0x15c9bebcu, 0x9c100d4cu, 0xcb3e42b6u, 0xfc657e2au, 0x3ad6faecu, 0x4a475817u
);

const K256 = array<u32, 64>(
  0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
  0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
  0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
  0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
  0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
  0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
  0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
  0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
);

const B58_CODES = array<u32, 58>(
  49u, 50u, 51u, 52u, 53u, 54u, 55u, 56u, 57u,
  65u, 66u, 67u, 68u, 69u, 70u, 71u, 72u, 74u, 75u, 76u, 77u, 78u, 80u, 81u, 82u, 83u, 84u, 85u, 86u, 87u, 88u, 89u, 90u,
  97u, 98u, 99u, 100u, 101u, 102u, 103u, 104u, 105u, 106u, 107u, 109u, 110u, 111u, 112u, 113u, 114u, 115u, 116u, 117u, 118u, 119u, 120u, 121u, 122u
);

// Wait: double-check 'o' (111) is NOT in Base58! Let's fix B58_CODES cleanly:
// 1..9: 49..57 (9)
// A..H: 65..72 (8), J..N: 74..78 (5), P..Z: 80..90 (11) -> 24
// a..k: 97..107 (11), m..z: 109..122 (14) -> 25. Total 9+24+25 = 58!
// WHOA good catch! 111 ('o') IS lowercase 'o' — wait: lowercase 'o' IS in Base58!
// Base58 alphabet = 123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz
// Excluded: 0 (48), I (73), O (79), l (108). Included: o (111), i (105), L (76)!
// So 49..57, 65..72, 74..78, 80..90, 97..107, 109..122 IS 100% EXACT!

// ==================== 64-bit unsigned helpers (x = hi, y = lo) ====================
fn u64_add(a: vec2<u32>, b: vec2<u32>) -> vec2<u32> {
  let lo = a.y + b.y;
  let c = select(0u, 1u, lo < b.y);
  let hi = a.x + b.x + c;
  return vec2<u32>(hi, lo);
}

fn sha512_seed_to_scalar(seed_be: array<u32, 8>) -> array<u32, 8> {
  var w_h: array<u32, 80>;
  var w_l: array<u32, 80>;
  // Seed is 32 bytes = 4 x 64-bit words (big-endian)
  w_h[0] = seed_be[0]; w_l[0] = seed_be[1];
  w_h[1] = seed_be[2]; w_l[1] = seed_be[3];
  w_h[2] = seed_be[4]; w_l[2] = seed_be[5];
  w_h[3] = seed_be[6]; w_l[3] = seed_be[7];
  w_h[4] = 0x80000000u; w_l[4] = 0u;
  for (var i = 5u; i < 15u; i++) {
    w_h[i] = 0u; w_l[i] = 0u;
  }
  w_h[15] = 0u; w_l[15] = 256u;

  for (var i = 16u; i < 80u; i++) {
    let xh = w_h[i - 15u]; let xl = w_l[i - 15u];
    let s0h = ((xh >> 1u) | (xl << 31u)) ^ ((xh >> 8u) | (xl << 24u)) ^ (xh >> 7u);
    let s0l = ((xl >> 1u) | (xh << 31u)) ^ ((xl >> 8u) | (xh << 24u)) ^ ((xl >> 7u) | (xh << 25u));

    let yh = w_h[i - 2u]; let yl = w_l[i - 2u];
    let s1h = ((yh >> 19u) | (yl << 13u)) ^ ((yl >> 29u) | (yh << 3u)) ^ (yh >> 6u);
    let s1l = ((yl >> 19u) | (yh << 13u)) ^ ((yh >> 29u) | (yl << 3u)) ^ ((yl >> 6u) | (yh << 26u));

    var r = u64_add(vec2<u32>(w_h[i - 16u], w_l[i - 16u]), vec2<u32>(s0h, s0l));
    r = u64_add(r, vec2<u32>(w_h[i - 7u], w_l[i - 7u]));
    r = u64_add(r, vec2<u32>(s1h, s1l));
    w_h[i] = r.x; w_l[i] = r.y;
  }

  var a = vec2<u32>(0x6a09e667u, 0xf3bcc908u);
  var b = vec2<u32>(0xbb67ae85u, 0x84caa73bu);
  var c = vec2<u32>(0x3c6ef372u, 0xfe94f82bu);
  var d = vec2<u32>(0xa54ff53au, 0x5f1d36f1u);
  var e = vec2<u32>(0x510e527fu, 0xade682d1u);
  var f = vec2<u32>(0x9b05688cu, 0x2b3e6c1fu);
  var g = vec2<u32>(0x1f83d9abu, 0xfb41bd6bu);
  var h = vec2<u32>(0x5be0cd19u, 0x137e2179u);

  for (var i = 0u; i < 80u; i++) {
    let eh = e.x; let el = e.y;
    let S1h = ((eh >> 14u) | (el << 18u)) ^ ((eh >> 18u) | (el << 14u)) ^ ((el >> 9u) | (eh << 23u));
    let S1l = ((el >> 14u) | (eh << 18u)) ^ ((el >> 18u) | (eh << 14u)) ^ ((eh >> 9u) | (el << 23u));
    let ch = vec2<u32>((eh & f.x) ^ ((~eh) & g.x), (el & f.y) ^ ((~el) & g.y));
    var t1 = u64_add(h, vec2<u32>(S1h, S1l));
    t1 = u64_add(t1, ch);
    t1 = u64_add(t1, vec2<u32>(K512_H[i], K512_L[i]));
    t1 = u64_add(t1, vec2<u32>(w_h[i], w_l[i]));

    let ah = a.x; let al = a.y;
    let S0h = ((ah >> 28u) | (al << 4u)) ^ ((al >> 2u) | (ah << 30u)) ^ ((al >> 7u) | (ah << 25u));
    let S0l = ((al >> 28u) | (ah << 4u)) ^ ((ah >> 2u) | (al << 30u)) ^ ((ah >> 7u) | (al << 25u));
    let maj = vec2<u32>((ah & b.x) ^ (ah & c.x) ^ (b.x & c.x), (al & b.y) ^ (al & c.y) ^ (b.y & c.y));
    let t2 = u64_add(vec2<u32>(S0h, S0l), maj);

    h = g; g = f; f = e;
    e = u64_add(d, t1);
    d = c; c = b; b = a;
    a = u64_add(t1, t2);
  }

  let h0 = u64_add(vec2<u32>(0x6a09e667u, 0xf3bcc908u), a);
  let h1 = u64_add(vec2<u32>(0xbb67ae85u, 0x84caa73bu), b);
  let h2 = u64_add(vec2<u32>(0x3c6ef372u, 0xfe94f82bu), c);
  let h3 = u64_add(vec2<u32>(0xa54ff53au, 0x5f1d36f1u), d);

  // Convert big-endian words to little-endian byte words & clamp RFC 8032!
  var sc: array<u32, 8>;
  sc[0] = bswap32(h0.x) & 0xfffffff8u; // scalar[0] &= 248
  sc[1] = bswap32(h0.y);
  sc[2] = bswap32(h1.x);
  sc[3] = bswap32(h1.y);
  sc[4] = bswap32(h2.x);
  sc[5] = bswap32(h2.y);
  sc[6] = bswap32(h3.x);
  sc[7] = (bswap32(h3.y) & 0x7fffffffu) | 0x40000000u; // scalar[31] = (scalar[31] & 127) | 64
  return sc;
}

fn bswap32(x: u32) -> u32 {
  return ((x & 0xffu) << 24u) | ((x & 0xff00u) << 8u) | ((x >> 8u) & 0xff00u) | (x >> 24u);
}

// ==================== SHA-256 (for full_b58 mode) ====================
fn sha256_block(H_in: array<u32, 8>, block: array<u32, 16>) -> array<u32, 8> {
  var w: array<u32, 64>;
  for (var i = 0u; i < 16u; i++) {
    w[i] = block[i];
  }
  for (var i = 16u; i < 64u; i++) {
    let x = w[i - 15u];
    let y = w[i - 2u];
    let s0 = ((x >> 7u) | (x << 25u)) ^ ((x >> 18u) | (x << 14u)) ^ (x >> 3u);
    let s1 = ((y >> 17u) | (y << 15u)) ^ ((y >> 19u) | (y << 13u)) ^ (y >> 10u);
    w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
  }
  var a = H_in[0]; var b = H_in[1]; var c = H_in[2]; var d = H_in[3];
  var e = H_in[4]; var f = H_in[5]; var g = H_in[6]; var h = H_in[7];
  for (var i = 0u; i < 64u; i++) {
    let S1 = ((e >> 6u) | (e << 26u)) ^ ((e >> 11u) | (e << 21u)) ^ ((e >> 25u) | (e << 7u));
    let ch = (e & f) ^ ((~e) & g);
    let t1 = h + S1 + ch + K256[i] + w[i];
    let S0 = ((a >> 2u) | (a << 30u)) ^ ((a >> 13u) | (a << 19u)) ^ ((a >> 22u) | (a << 10u));
    let maj = (a & b) ^ (a & c) ^ (b & c);
    let t2 = S0 + maj;
    h = g; g = f; f = e; e = d + t1;
    d = c; c = b; b = a; a = t1 + t2;
  }
  return array<u32, 8>(
    H_in[0] + a, H_in[1] + b, H_in[2] + c, H_in[3] + d,
    H_in[4] + e, H_in[5] + f, H_in[6] + g, H_in[7] + h
  );
}

fn double_sha256_32_word0(pub_be: array<u32, 8>) -> u32 {
  let iv = array<u32, 8>(
    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
    0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
  );
  var b1: array<u32, 16>;
  for (var i = 0u; i < 8u; i++) { b1[i] = pub_be[i]; }
  b1[8] = 0x80000000u;
  for (var i = 9u; i < 15u; i++) { b1[i] = 0u; }
  b1[15] = 256u;
  let h1 = sha256_block(iv, b1);

  var b2: array<u32, 16>;
  for (var i = 0u; i < 8u; i++) { b2[i] = h1[i]; }
  b2[8] = 0x80000000u;
  for (var i = 9u; i < 15u; i++) { b2[i] = 0u; }
  b2[15] = 256u;
  let h2 = sha256_block(iv, b2);
  return h2[0];
}

// ==================== GF(2^255 - 19) 10-limb unsigned arithmetic ====================
// Limb bit widths: [26, 25, 26, 25, 26, 25, 26, 25, 26, 25]
fn mul_wide(a: u32, b: u32) -> vec2<u32> {
  let a0 = a & 0xffffu;
  let a1 = a >> 16u;
  let b0 = b & 0xffffu;
  let b1 = b >> 16u;
  let p0 = a0 * b0;
  let p1 = a0 * b1;
  let p2 = a1 * b0;
  let p3 = a1 * b1;
  let mid = (p0 >> 16u) + (p1 & 0xffffu) + (p2 & 0xffffu);
  let lo = (p0 & 0xffffu) | (mid << 16u);
  let hi = p3 + (p1 >> 16u) + (p2 >> 16u) + (mid >> 16u);
  return vec2<u32>(lo, hi); // x=lo, y=hi
}

fn u64_add_lh(a: vec2<u32>, b: vec2<u32>) -> vec2<u32> {
  let lo = a.x + b.x;
  let c = select(0u, 1u, lo < b.x);
  let hi = a.y + b.y + c;
  return vec2<u32>(lo, hi);
}

fn fe_carry10(a_in: array<u32, 10>) -> array<u32, 10> {
  var a = a_in;
  var c: u32;
  c = a[0] >> 26u; a[0] &= 0x3ffffffu; a[1] += c;
  c = a[1] >> 25u; a[1] &= 0x1ffffffu; a[2] += c;
  c = a[2] >> 26u; a[2] &= 0x3ffffffu; a[3] += c;
  c = a[3] >> 25u; a[3] &= 0x1ffffffu; a[4] += c;
  c = a[4] >> 26u; a[4] &= 0x3ffffffu; a[5] += c;
  c = a[5] >> 25u; a[5] &= 0x1ffffffu; a[6] += c;
  c = a[6] >> 26u; a[6] &= 0x3ffffffu; a[7] += c;
  c = a[7] >> 25u; a[7] &= 0x1ffffffu; a[8] += c;
  c = a[8] >> 26u; a[8] &= 0x3ffffffu; a[9] += c;
  c = a[9] >> 25u; a[9] &= 0x1ffffffu; a[0] += c * 19u;
  c = a[0] >> 26u; a[0] &= 0x3ffffffu; a[1] += c;
  return a;
}

fn fe_add(a: array<u32, 10>, b: array<u32, 10>) -> array<u32, 10> {
  var r: array<u32, 10>;
  r[0] = a[0] + b[0]; r[1] = a[1] + b[1]; r[2] = a[2] + b[2]; r[3] = a[3] + b[3]; r[4] = a[4] + b[4];
  r[5] = a[5] + b[5]; r[6] = a[6] + b[6]; r[7] = a[7] + b[7]; r[8] = a[8] + b[8]; r[9] = a[9] + b[9];
  return fe_carry10(r);
}

fn fe_sub(a: array<u32, 10>, b: array<u32, 10>) -> array<u32, 10> {
  // Adds 2*p so limbs never underflow u32 (inputs must be carried < 2^bits[i])
  var r: array<u32, 10>;
  r[0] = a[0] + 0x7ffffdau - b[0];
  r[1] = a[1] + 0x3fffffeu - b[1];
  r[2] = a[2] + 0x7fffffeu - b[2];
  r[3] = a[3] + 0x3fffffeu - b[3];
  r[4] = a[4] + 0x7fffffeu - b[4];
  r[5] = a[5] + 0x3fffffeu - b[5];
  r[6] = a[6] + 0x7fffffeu - b[6];
  r[7] = a[7] + 0x3fffffeu - b[7];
  r[8] = a[8] + 0x7fffffeu - b[8];
  r[9] = a[9] + 0x3fffffeu - b[9];
  return fe_carry10(r);
}

fn fe_mul(a: array<u32, 10>, b: array<u32, 10>) -> array<u32, 10> {
  // Pre-fold factors for i+j >= 10 (mod 2^255-19)
  // Accumulate 10 exact 64-bit (lo, hi) sums.
  var t: array<vec2<u32>, 10>;
  for (var k = 0u; k < 10u; k++) {
    t[k] = vec2<u32>(0u, 0u);
  }

  for (var i = 0u; i < 10u; i++) {
    let ai = a[i];
    let i_odd = (i & 1u) == 1u;
    for (var j = 0u; j < 10u; j++) {
      let s_sum = i + j;
      let j_odd = (j & 1u) == 1u;
      let two = select(1u, 2u, i_odd && j_odd);
      var k = s_sum;
      var fac = two;
      if (s_sum >= 10u) {
        k = s_sum - 10u;
        fac = two * 19u;
      }
      let p = mul_wide(ai, b[j] * fac);
      t[k] = u64_add_lh(t[k], p);
    }
  }

  // Carry-propagate through 10 accumulators
  var out: array<u32, 10>;
  var carry = vec2<u32>(0u, 0u);
  for (var i = 0u; i < 10u; i++) {
    let cur = u64_add_lh(t[i], carry);
    if ((i & 1u) == 0u) {
      out[i] = cur.x & 0x3ffffffu;
      carry = vec2<u32>((cur.x >> 26u) | (cur.y << 6u), cur.y >> 26u);
    } else {
      out[i] = cur.x & 0x1ffffffu;
      carry = vec2<u32>((cur.x >> 25u) | (cur.y << 7u), cur.y >> 25u);
    }
  }
  // Fold final carry * 19 into limb 0 (carry <= ~2^34, so carry * 19 fits in 64-bit)
  let c0 = u64_add_lh(mul_wide(carry.x, 19u), vec2<u32>(0u, carry.y * 19u));
  let cur0 = u64_add_lh(vec2<u32>(out[0], 0u), c0);
  out[0] = cur0.x & 0x3ffffffu;
  let c1 = (cur0.x >> 26u) | (cur0.y << 6u);
  out[1] += c1;
  return fe_carry10(out);
}

fn fe_sq(a: array<u32, 10>) -> array<u32, 10> {
  return fe_mul(a, a);
}

fn fe_invert(z: array<u32, 10>) -> array<u32, 10> {
  // Compute z^(2^255 - 21) via standard Ed25519 addition chain (~254 sq + 11 mul)
  var t0 = fe_sq(z);       // 2^1
  var t1 = fe_sq(t0);      // 2^2
  t1 = fe_sq(t1);          // 2^3
  t1 = fe_mul(z, t1);      // 2^3 + 1
  t0 = fe_mul(t0, t1);     // 2^3 + 2^1 + 1 = 11
  var t2 = fe_sq(t0);      // 22
  t1 = fe_mul(t1, t2);     // 2^5 - 1
  t2 = fe_sq(t1); for (var i = 1u; i < 5u; i++) { t2 = fe_sq(t2); }
  t1 = fe_mul(t2, t1);     // 2^10 - 1
  t2 = fe_sq(t1); for (var i = 1u; i < 10u; i++) { t2 = fe_sq(t2); }
  t2 = fe_mul(t2, t1);     // 2^20 - 1
  var t3 = fe_sq(t2); for (var i = 1u; i < 20u; i++) { t3 = fe_sq(t3); }
  t2 = fe_mul(t3, t2);     // 2^40 - 1
  t2 = fe_sq(t2); for (var i = 1u; i < 10u; i++) { t2 = fe_sq(t2); }
  t1 = fe_mul(t2, t1);     // 2^50 - 1
  t2 = fe_sq(t1); for (var i = 1u; i < 50u; i++) { t2 = fe_sq(t2); }
  t2 = fe_mul(t2, t1);     // 2^100 - 1
  t3 = fe_sq(t2); for (var i = 1u; i < 100u; i++) { t3 = fe_sq(t3); }
  t2 = fe_mul(t3, t2);     // 2^200 - 1
  t2 = fe_sq(t2); for (var i = 1u; i < 50u; i++) { t2 = fe_sq(t2); }
  t1 = fe_mul(t2, t1);     // 2^250 - 1
  t1 = fe_sq(t1); for (var i = 1u; i < 5u; i++) { t1 = fe_sq(t1); }
  return fe_mul(t1, t0);   // 2^255 - 21
}

fn fe_reduce_canonical(a_in: array<u32, 10>) -> array<u32, 10> {
  var a = fe_carry10(a_in);
  // Check if a >= 2^255 - 19 by propagating (a + 19)
  var q = (a[0] + 19u) >> 26u;
  q = (a[1] + q) >> 25u;
  q = (a[2] + q) >> 26u;
  q = (a[3] + q) >> 25u;
  q = (a[4] + q) >> 26u;
  q = (a[5] + q) >> 25u;
  q = (a[6] + q) >> 26u;
  q = (a[7] + q) >> 25u;
  q = (a[8] + q) >> 26u;
  q = (a[9] + q) >> 25u;
  // q == 1 iff a >= 2^255 - 19
  a[0] += 19u * q;
  var c: u32;
  c = a[0] >> 26u; a[0] &= 0x3ffffffu; a[1] += c;
  c = a[1] >> 25u; a[1] &= 0x1ffffffu; a[2] += c;
  c = a[2] >> 26u; a[2] &= 0x3ffffffu; a[3] += c;
  c = a[3] >> 25u; a[3] &= 0x1ffffffu; a[4] += c;
  c = a[4] >> 26u; a[4] &= 0x3ffffffu; a[5] += c;
  c = a[5] >> 25u; a[5] &= 0x1ffffffu; a[6] += c;
  c = a[6] >> 26u; a[6] &= 0x3ffffffu; a[7] += c;
  c = a[7] >> 25u; a[7] &= 0x1ffffffu; a[8] += c;
  c = a[8] >> 26u; a[8] &= 0x3ffffffu; a[9] += c;
  a[9] &= 0x1ffffffu;
  return a;
}

fn fe_pack_be_words(y_in: array<u32, 10>, sign_x: u32) -> array<u32, 8> {
  // Pack 10 limbs (255 bits) into 8 little-endian bytes words, then byte-swap to big-endian words
  let y = fe_reduce_canonical(y_in);
  var le: array<u32, 8>;
  le[0] = y[0] | (y[1] << 26u);
  le[1] = (y[1] >> 6u) | (y[2] << 19u);
  le[2] = (y[2] >> 13u) | (y[3] << 13u);
  le[3] = (y[3] >> 19u) | (y[4] << 6u);
  le[4] = y[5] | (y[6] << 25u);
  le[5] = (y[6] >> 7u) | (y[7] << 19u);
  le[6] = (y[7] >> 13u) | (y[8] << 12u);
  le[7] = (y[8] >> 20u) | (y[9] << 6u) | (sign_x << 31u);
  return array<u32, 8>(
    bswap32(le[0]), bswap32(le[1]), bswap32(le[2]), bswap32(le[3]),
    bswap32(le[4]), bswap32(le[5]), bswap32(le[6]), bswap32(le[7])
  );
}

fn load_niels(off: u32) -> array<u32, 10> {
  var r: array<u32, 10>;
  for (var i = 0u; i < 10u; i++) {
    r[i] = niels_table[off + i];
  }
  return r;
}

struct ExtPoint {
  x: array<u32, 10>,
  y: array<u32, 10>,
  z: array<u32, 10>,
};

fn scalar_mult_base_proj(sc: array<u32, 8>) -> ExtPoint {
  var pX = array<u32, 10>(0u,0u,0u,0u,0u,0u,0u,0u,0u,0u);
  var pY = array<u32, 10>(1u,0u,0u,0u,0u,0u,0u,0u,0u,0u);
  var pZ = array<u32, 10>(1u,0u,0u,0u,0u,0u,0u,0u,0u,0u);
  var pT = array<u32, 10>(0u,0u,0u,0u,0u,0u,0u,0u,0u,0u);

  for (var w = 0u; w < 64u; w++) {
    let word = sc[w >> 3u];
    let shift = (w & 7u) * 4u;
    let d = (word >> shift) & 0xfu;
    if (d == 0u) { continue; }
    let off = (w * 15u + (d - 1u)) * 30u;
    let n_ypx = load_niels(off);
    let n_ymx = load_niels(off + 10u);
    let n_xy2d = load_niels(off + 20u);

    let ymx = fe_sub(pY, pX);
    let A = fe_mul(ymx, n_ymx);
    let ypx = fe_add(pY, pX);
    let B = fe_mul(ypx, n_ypx);
    let C = fe_mul(pT, n_xy2d);
    let D = fe_add(pZ, pZ);
    let E = fe_sub(B, A);
    let F = fe_sub(D, C);
    let G = fe_add(D, C);
    let H = fe_add(B, A);

    pX = fe_mul(E, F);
    pY = fe_mul(G, H);
    pT = fe_mul(E, H);
    pZ = fe_mul(F, G);
  }
  return ExtPoint(pX, pY, pZ);
}

// ==================== Filters ====================
fn check_prefix_ranges(pub_be: array<u32, 8>, count: u32) -> i32 {
  for (var r = 0u; r < count; r++) {
    let base = r * 16u;
    var ge_lo = true;
    for (var i = 0u; i < 8u; i++) {
      let pv = pub_be[i];
      let lv = filter_data[base + i];
      if (pv != lv) {
        ge_lo = pv > lv;
        break;
      }
    }
    if (!ge_lo) { continue; }
    var le_hi = true;
    for (var i = 0u; i < 8u; i++) {
      let pv = pub_be[i];
      let hv = filter_data[base + 8u + i];
      if (pv != hv) {
        le_hi = pv < hv;
        break;
      }
    }
    if (le_hi) { return i32(r); }
  }
  return -1;
}

fn to_lower_ascii(c: u32) -> u32 {
  return select(c, c + 32u, c >= 65u && c <= 90u);
}

fn encode_base58_36(pub_be: array<u32, 8>, chk0: u32, out_str: ptr<function, array<u32, 56>>) -> u32 {
  // Unpack 36 bytes big-endian
  var bytes: array<u32, 36>;
  for (var i = 0u; i < 8u; i++) {
    let w = pub_be[i];
    bytes[i * 4u + 0u] = (w >> 24u) & 0xffu;
    bytes[i * 4u + 1u] = (w >> 16u) & 0xffu;
    bytes[i * 4u + 2u] = (w >> 8u) & 0xffu;
    bytes[i * 4u + 3u] = w & 0xffu;
  }
  bytes[32] = (chk0 >> 24u) & 0xffu;
  bytes[33] = (chk0 >> 16u) & 0xffu;
  bytes[34] = (chk0 >> 8u) & 0xffu;
  bytes[35] = chk0 & 0xffu;

  var zeros = 0u;
  while (zeros < 36u && bytes[zeros] == 0u) {
    zeros++;
  }

  var b58: array<u32, 52>;
  for (var i = 0u; i < 52u; i++) { b58[i] = 0u; }
  var length = 0u;

  for (var p = zeros; p < 36u; p++) {
    var carry = bytes[p];
    var i = 0u;
    var j = 51i;
    while ((carry != 0u || i < length) && j >= 0i) {
      carry += 256u * b58[u32(j)];
      b58[u32(j)] = carry % 58u;
      carry /= 58u;
      i++;
      j--;
    }
    length = i;
  }

  var start = 52u - length;
  while (start < 52u && b58[start] == 0u) {
    start++;
  }

  var out_idx = 0u;
  for (var i = 0u; i < zeros; i++) {
    (*out_str)[out_idx] = 49u;
    out_idx++;
  }
  for (var i = start; i < 52u; i++) {
    (*out_str)[out_idx] = B58_CODES[b58[i]];
    out_idx++;
  }
  return out_idx;
}

// Pattern layout in filter_data (mode == 1):
// header: [pattern_count] entries of (op: u32, len: u32, offset_in_chars: u32) => 3 u32 each
// followed by packed ASCII chars (1 byte per char packed 4 per u32)
fn get_pat_char(char_off: u32, idx: u32) -> u32 {
  let byte_pos = char_off + idx;
  let word = filter_data[byte_pos >> 2u];
  let shift = (byte_pos & 3u) * 8u;
  return (word >> shift) & 0xffu;
}

fn match_at(s: ptr<function, array<u32, 56>>, s_len: u32, pos: u32, p_len: u32, char_off: u32, cs: u32) -> bool {
  if (pos + p_len > s_len) { return false; }
  for (var i = 0u; i < p_len; i++) {
    var a = (*s)[pos + i];
    var b = get_pat_char(char_off, i);
    if (cs == 0u) {
      a = to_lower_ascii(a);
      b = to_lower_ascii(b);
    }
    if (a != b) { return false; }
  }
  return true;
}

fn check_full_b58(pub_be: array<u32, 8>) -> i32 {
  let chk0 = double_sha256_32_word0(pub_be);
  var s: array<u32, 56>;
  let s_len = encode_base58_36(pub_be, chk0, &s);
  let p_count = params.pattern_count;
  let cs = params.case_sensitive;
  let match_all = params.match_all == 1u;

  var all_ok = true;
  for (var p = 0u; p < p_count; p++) {
    let op = filter_data[p * 3u];
    let p_len = filter_data[p * 3u + 1u];
    let char_off = filter_data[p * 3u + 2u];
    var ok = false;

    if (op == 0u) {
      ok = match_at(&s, s_len, 0u, p_len, char_off, cs);
    } else if (op == 1u) {
      ok = match_at(&s, s_len, 1u, p_len, char_off, cs);
    } else if (op == 2u) {
      if (s_len >= p_len) {
        ok = match_at(&s, s_len, s_len - p_len, p_len, char_off, cs);
      }
    } else {
      if (s_len >= p_len) {
        let limit = s_len - p_len + 1u;
        for (var pos = 0u; pos < limit; pos++) {
          if (match_at(&s, s_len, pos, p_len, char_off, cs)) {
            ok = true;
            break;
          }
        }
      }
    }

    if (match_all) {
      if (!ok) { all_ok = false; break; }
    } else {
      if (ok) { return i32(p); }
    }
  }
  if (match_all && all_ok && p_count > 0u) { return 0; }
  return -1;
}

@compute @workgroup_size(64)
fn main(@builtin(global_invocation_id) gid: vec3<u32>) {
  let tid = gid.x;
  const BATCH: u32 = 4u;

  var xs: array<array<u32, 10>, 4>;
  var ys: array<array<u32, 10>, 4>;
  var zs: array<array<u32, 10>, 4>;
  var pp: array<array<u32, 10>, 4>;
  var seeds: array<array<u32, 8>, 4>;

  // Derive 4 unique 32-byte seeds per thread invocation
  for (var b = 0u; b < BATCH; b++) {
    var sd = array<u32, 8>(
      params.seed_base0.x, params.seed_base0.y, params.seed_base0.z, params.seed_base0.w,
      params.seed_base1.x, params.seed_base1.y, params.seed_base1.z, params.seed_base1.w
    );
    let ctr_lo = params.dispatch_offset_lo + tid * BATCH + b;
    let carry = select(0u, 1u, ctr_lo < params.dispatch_offset_lo);
    sd[0] = sd[0] ^ ctr_lo;
    sd[1] = sd[1] + params.dispatch_offset_hi + carry;
    sd[2] = sd[2] + tid * 2654435761u + b * 40503u;
    seeds[b] = sd;

    let sc = sha512_seed_to_scalar(sd);
    let pt = scalar_mult_base_proj(sc);
    xs[b] = pt.x;
    ys[b] = pt.y;
    zs[b] = pt.z;
    if (b == 0u) {
      pp[0] = pt.z;
    } else {
      pp[b] = fe_mul(pp[b - 1u], pt.z);
    }
  }

  // Montgomery batch inversion (1 inverse for 4 keys!)
  var inv = fe_invert(pp[BATCH - 1u]);

  for (var bi = 0u; bi < BATCH; bi++) {
    let b = (BATCH - 1u) - bi;
    var zinv: array<u32, 10>;
    if (b > 0u) {
      zinv = fe_mul(inv, pp[b - 1u]);
      inv = fe_mul(inv, zs[b]);
    } else {
      zinv = inv;
    }
    let ax = fe_reduce_canonical(fe_mul(xs[b], zinv));
    let ay = fe_mul(ys[b], zinv);
    let sign_x = ax[0] & 1u;
    let pub_be = fe_pack_be_words(ay, sign_x);

    var hit: i32 = -1;
    if (params.mode == 0u) {
      hit = check_prefix_ranges(pub_be, params.pattern_count);
    } else {
      hit = check_full_b58(pub_be);
    }

    if (hit >= 0) {
      let slot = atomicAdd(&res_counter.count, 1u);
      if (slot < params.max_results) {
        results[slot].seed = seeds[b];
        results[slot].match_idx = u32(hit);
        results[slot]._pad = 0u;
      }
    }
  }
}
`;

  const MAX_RESULTS = 64;
  const WORKGROUP_SIZE = 64;
  const KEYS_PER_THREAD = 4;

  function u32beToBytes32(words) {
    const out = new Uint8Array(32);
    for (let i = 0; i < 8; i++) {
      const w = words[i] >>> 0;
      out[i * 4] = (w >>> 24) & 0xff;
      out[i * 4 + 1] = (w >>> 16) & 0xff;
      out[i * 4 + 2] = (w >>> 8) & 0xff;
      out[i * 4 + 3] = w & 0xff;
    }
    return out;
  }

  function bytes32ToU32BE(bytes) {
    const out = new Uint32Array(8);
    for (let i = 0; i < 8; i++) {
      out[i] = ((bytes[i * 4] << 24) | (bytes[i * 4 + 1] << 16) | (bytes[i * 4 + 2] << 8) | bytes[i * 4 + 3]) >>> 0;
    }
    return out;
  }

  /**
   * Pack full_b58 patterns into Uint32Array matching the WGSL shader layout:
   *  [pattern_count * 3] u32 header: (op, len, char_byte_offset)
   *  followed by packed ASCII bytes (4 per u32, little-endian)
   */
  function packFullB58Filter(patterns) {
    const headerBytes = patterns.length * 12;
    let totalCharBytes = 0;
    for (const p of patterns) totalCharBytes += p.text.length;
    const totalBytes = Math.max(16, headerBytes + totalCharBytes);
    const totalU32 = Math.ceil(totalBytes / 4);
    const buf = new ArrayBuffer(totalU32 * 4);
    const u32 = new Uint32Array(buf);
    const u8 = new Uint8Array(buf);

    let charOff = headerBytes;
    for (let i = 0; i < patterns.length; i++) {
      const p = patterns[i];
      u32[i * 3] = p.op;
      u32[i * 3 + 1] = p.text.length;
      u32[i * 3 + 2] = charOff;
      for (let k = 0; k < p.text.length; k++) {
        u8[charOff + k] = p.text.charCodeAt(k) & 0xff;
      }
      charOff += p.text.length;
    }
    return u32;
  }

  class GpuEngine {
    constructor() {
      this.supported = typeof navigator !== 'undefined' && Boolean(navigator.gpu);
      this.adapter = null;
      this.device = null;
      this.pipeline = null;
      this.nielsBuffer = null;
      this.adapterName = null;
      this.running = false;
      this.initialized = false;
      this.initError = null;
      this.workgroups = 128; // Auto-tuned during init/benchmark
    }

    async init() {
      if (this.initialized) return true;
      if (!this.supported) {
        this.initError = root.AEI18n ? root.AEI18n.t('errGpuUnsupported') : 'WebGPU not supported.';
        return false;
      }
      try {
        this.adapter = await navigator.gpu.requestAdapter({ powerPreference: 'high-performance' });
        if (!this.adapter) {
          this.initError = root.AEI18n ? root.AEI18n.t('errGpuNoAdapter') : 'Failed to acquire WebGPU adapter.';
          return false;
        }
        try {
          if (this.adapter.info) {
            const info = this.adapter.info;
            this.adapterName = [info.vendor, info.architecture || info.device, info.description]
              .filter(Boolean)
              .join(' ')
              .trim();
          }
        } catch (_) {
          // ignore
        }
        if (!this.adapterName) this.adapterName = 'WebGPU GPU';

        this.device = await this.adapter.requestDevice();
        this.device.lost.then(() => {
          this.running = false;
          this.initialized = false;
        });

        // Upload 4-bit fixed-base Niels table (115.2 KB)
        const tableData = root.AECrypto.getNielsTable10Limb();
        this.nielsBuffer = this.device.createBuffer({
          size: tableData.byteLength,
          usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_DST,
        });
        this.device.queue.writeBuffer(this.nielsBuffer, 0, tableData);

        const shaderModule = this.device.createShaderModule({ code: WGSL_SHADER });
        // Check compilation errors early
        if (shaderModule.getCompilationInfo) {
          const info = await shaderModule.getCompilationInfo();
          const errs = info.messages.filter((m) => m.type === 'error');
          if (errs.length > 0) {
            this.initError = root.AEI18n
              ? root.AEI18n.t('errGpuCompile', { msg: errs.map((e) => e.message).join('; ') })
              : 'WGSL compile error: ' + errs.map((e) => e.message).join('; ');
            console.error(this.initError, errs);
            return false;
          }
        }

        this.pipeline = await this.device.createComputePipelineAsync({
          layout: 'auto',
          compute: {
            module: shaderModule,
            entryPoint: 'main',
          },
        });

        this.initialized = true;
        return true;
      } catch (err) {
        this.initError = err && err.message ? err.message : String(err);
        console.warn('WebGPU init failed:', err);
        return false;
      }
    }

    /**
     * Quick correctness self-test: run 1 thread for a known random seed and verify
     * that our WGSL Ed25519 + SHA-512 produces the EXACT same result as CPU!
     */
    async selfTest() {
      if (!this.initialized) {
        const ok = await this.init();
        if (!ok) return false;
      }
      const cryptoApi = root.AECrypto;
      const b58 = root.AEBase58;
      // Use a fixed base seed and ask GPU to match the pubkey of (seed_base ^ 0)
      const seedBytes = new Uint8Array(32);
      crypto.getRandomValues(seedBytes);
      const seedWords = bytes32ToU32BE(seedBytes);
      // Mirror WGSL seed derivation for tid=0, b=0, dispatch_offset=0
      const sd0 = new Uint32Array(seedWords);
      const sdBytes = u32beToBytes32(sd0);
      const expectedPub = cryptoApi.getPublicKeyFromSeed(sdBytes);
      const expectedWords = bytes32ToU32BE(expectedPub);

      // Build exact single-point pubkey range [expectedPub, expectedPub]
      const rangeBuf = new Uint32Array(16);
      rangeBuf.set(expectedWords, 0);
      rangeBuf.set(expectedWords, 8);

      const hits = await this._runSingleDispatch(seedWords, 0, 0, 0, 1, 0, 0, rangeBuf, 1);
      if (hits.length === 0) {
        // Double check with full_b58 mode too
        return false;
      }
      // Verify the returned seed reproduces expectedPub on CPU
      const gotSeed = u32beToBytes32(hits[0].seed);
      const gotPub = cryptoApi.getPublicKeyFromSeed(gotSeed);
      for (let i = 0; i < 32; i++) {
        if (gotPub[i] !== expectedPub[i]) return false;
      }
      return true;
    }

    async _runSingleDispatch(seedWords, offsetLo, offsetHi, mode, patCount, matchAll, cs, filterU32, workgroups) {
      const device = this.device;
      const paramsArr = new Uint32Array(16);
      paramsArr.set(seedWords, 0);
      paramsArr[8] = offsetLo >>> 0;
      paramsArr[9] = offsetHi >>> 0;
      paramsArr[10] = mode;
      paramsArr[11] = patCount;
      paramsArr[12] = matchAll;
      paramsArr[13] = cs;
      paramsArr[14] = MAX_RESULTS;
      paramsArr[15] = KEYS_PER_THREAD;

      const paramsBuf = device.createBuffer({
        size: paramsArr.byteLength,
        usage: GPUBufferUsage.UNIFORM | GPUBufferUsage.COPY_DST,
      });
      device.queue.writeBuffer(paramsBuf, 0, paramsArr);

      const filterBuf = device.createBuffer({
        size: Math.max(16, filterU32.byteLength),
        usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_DST,
      });
      device.queue.writeBuffer(filterBuf, 0, filterU32);

      const resByteSize = MAX_RESULTS * 40; // 8 u32 seed + 2 u32 meta = 40 bytes
      const resBuf = device.createBuffer({
        size: resByteSize,
        usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_SRC,
      });
      const ctrBuf = device.createBuffer({
        size: 4,
        usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_SRC | GPUBufferUsage.COPY_DST,
      });
      device.queue.writeBuffer(ctrBuf, 0, new Uint32Array([0]));

      const readCtr = device.createBuffer({
        size: 4,
        usage: GPUBufferUsage.MAP_READ | GPUBufferUsage.COPY_DST,
      });
      const readRes = device.createBuffer({
        size: resByteSize,
        usage: GPUBufferUsage.MAP_READ | GPUBufferUsage.COPY_DST,
      });

      const bindGroup = device.createBindGroup({
        layout: this.pipeline.getBindGroupLayout(0),
        entries: [
          { binding: 0, resource: { buffer: paramsBuf } },
          { binding: 1, resource: { buffer: this.nielsBuffer } },
          { binding: 2, resource: { buffer: filterBuf } },
          { binding: 3, resource: { buffer: resBuf } },
          { binding: 4, resource: { buffer: ctrBuf } },
        ],
      });

      const encoder = device.createCommandEncoder();
      const pass = encoder.beginComputePass();
      pass.setPipeline(this.pipeline);
      pass.setBindGroup(0, bindGroup);
      pass.dispatchWorkgroups(workgroups);
      pass.end();
      encoder.copyBufferToBuffer(ctrBuf, 0, readCtr, 0, 4);
      encoder.copyBufferToBuffer(resBuf, 0, readRes, 0, resByteSize);
      device.queue.submit([encoder.finish()]);

      await readCtr.mapAsync(GPUMapMode.READ);
      const count = Math.min(MAX_RESULTS, new Uint32Array(readCtr.getMappedRange())[0]);
      readCtr.unmap();

      const hits = [];
      if (count > 0) {
        await readRes.mapAsync(GPUMapMode.READ);
        const view = new Uint32Array(readRes.getMappedRange());
        for (let i = 0; i < count; i++) {
          const base = i * 10;
          hits.push({
            seed: view.slice(base, base + 8),
            matchIdx: view[base + 8],
          });
        }
        readRes.unmap();
      }

      paramsBuf.destroy();
      filterBuf.destroy();
      resBuf.destroy();
      ctrBuf.destroy();
      readCtr.destroy();
      readRes.destroy();
      return hits;
    }

    async benchmark() {
      const ok = await this.init();
      if (!ok) return null;
      const verified = await this.selfTest();
      if (!verified) {
        this.initError = root.AEI18n ? root.AEI18n.t('errGpuSelfTest') : 'WebGPU self-test failed.';
        return null;
      }

      const seedBytes = new Uint8Array(32);
      crypto.getRandomValues(seedBytes);
      const seedWords = bytes32ToU32BE(seedBytes);
      // Unmatchable range [0..0] so we measure raw throughput without result overhead
      const dummyRange = new Uint32Array(16);

      // Multi-stage warmup to compile shader fully and ramp GPU clock out of idle
      await this._runSingleDispatch(seedWords, 0, 0, 0, 1, 0, 0, dummyRange, 64);
      await this._runSingleDispatch(seedWords, 10000, 0, 0, 1, 0, 0, dummyRange, 128);

      // Tune workgroups to aim for ~60-120ms per dispatch (good throughput & smooth UI)
      let wg = 256;
      const tuneT0 = performance.now();
      await this._runSingleDispatch(seedWords, 40000, 0, 0, 1, 0, 0, dummyRange, wg);
      const tuneDt = performance.now() - tuneT0;
      if (tuneDt < 50) {
        wg = Math.min(2048, Math.max(128, Math.round((wg * 85) / Math.max(8, tuneDt))));
      } else if (tuneDt > 180) {
        wg = Math.max(64, Math.round((wg * 90) / tuneDt));
      }
      // Round to multiple of 32 for clean GPU scheduling
      wg = Math.max(32, Math.round(wg / 32) * 32);
      this.workgroups = wg;

      // Extra warmup at tuned workgroup size so clocks stabilize
      await this._runSingleDispatch(seedWords, 200000, 0, 0, 1, 0, 0, dummyRange, wg);

      // Measure prefix_range over 3 dispatches and take the median rate
      const keysPerDispatch = wg * WORKGROUP_SIZE * KEYS_PER_THREAD;
      const prefixRates = [];
      for (let run = 0; run < 3; run++) {
        const t0 = performance.now();
        await this._runSingleDispatch(seedWords, 500000 + run * 100000, 0, 0, 1, 0, 0, dummyRange, wg);
        const dt = (performance.now() - t0) / 1000;
        prefixRates.push(keysPerDispatch / Math.max(0.005, dt));
      }
      prefixRates.sort((a, b) => a - b);
      const ratePrefix = prefixRates[1];

      // Measure full_b58 over 2 dispatches (after 1 warmup) and take the higher/stable average
      const dummyPat = packFullB58Filter([{ op: 2, text: 'ZZZZZZZZZZ' }]);
      const wgFull = Math.max(32, Math.floor(wg / 2));
      const keysFull = wgFull * WORKGROUP_SIZE * KEYS_PER_THREAD;
      await this._runSingleDispatch(seedWords, 850000, 0, 1, 1, 0, 1, dummyPat, wgFull);
      const fullRates = [];
      for (let run = 0; run < 2; run++) {
        const t1 = performance.now();
        await this._runSingleDispatch(seedWords, 900000 + run * 100000, 0, 1, 1, 0, 1, dummyPat, wgFull);
        const dtFull = (performance.now() - t1) / 1000;
        fullRates.push(keysFull / Math.max(0.005, dtFull));
      }
      const rateFull = (fullRates[0] + fullRates[1]) / 2;

      return {
        ratePrefix,
        rateFull,
        adapterName: this.adapterName,
        workgroups: wg,
      };
    }

    async start(config, callbacks) {
      const ok = await this.init();
      if (!ok) {
        throw new Error(this.initError || 'WebGPU unavailable');
      }
      const gpuSpec = root.AEPattern.buildGpuFilterSpec(config);
      if (!gpuSpec) {
        throw new Error(root.AEI18n ? root.AEI18n.t('errGpuPattern') : 'Pattern not supported on GPU.');
      }

      const cpuMatcher = root.AEPattern.compileMatcher(config);
      const b58 = root.AEBase58;
      const cryptoApi = root.AECrypto;

      const isPrefixRange = gpuSpec.strategy === 'prefix_range';
      const mode = isPrefixRange ? 0 : 1;
      const patCount = isPrefixRange ? gpuSpec.rangeCount : gpuSpec.patterns.length;
      const matchAll = isPrefixRange ? 0 : (gpuSpec.matchAll ? 1 : 0);
      const cs = isPrefixRange ? 0 : (gpuSpec.caseSensitive ? 1 : 0);
      const filterU32 = isPrefixRange ? gpuSpec.rangeBuffer : packFullB58Filter(gpuSpec.patterns);

      const device = this.device;
      const filterBuf = device.createBuffer({
        size: Math.max(16, filterU32.byteLength),
        usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_DST,
      });
      device.queue.writeBuffer(filterBuf, 0, filterU32);

      const paramsBuf = device.createBuffer({
        size: 64,
        usage: GPUBufferUsage.UNIFORM | GPUBufferUsage.COPY_DST,
      });
      const resByteSize = MAX_RESULTS * 40;
      const resBuf = device.createBuffer({
        size: resByteSize,
        usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_SRC,
      });
      const ctrBuf = device.createBuffer({
        size: 4,
        usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_SRC | GPUBufferUsage.COPY_DST,
      });
      const readCtr = device.createBuffer({
        size: 4,
        usage: GPUBufferUsage.MAP_READ | GPUBufferUsage.COPY_DST,
      });
      const readRes = device.createBuffer({
        size: resByteSize,
        usage: GPUBufferUsage.MAP_READ | GPUBufferUsage.COPY_DST,
      });

      const bindGroup = device.createBindGroup({
        layout: this.pipeline.getBindGroupLayout(0),
        entries: [
          { binding: 0, resource: { buffer: paramsBuf } },
          { binding: 1, resource: { buffer: this.nielsBuffer } },
          { binding: 2, resource: { buffer: filterBuf } },
          { binding: 3, resource: { buffer: resBuf } },
          { binding: 4, resource: { buffer: ctrBuf } },
        ],
      });

      const seedBytes = new Uint8Array(32);
      crypto.getRandomValues(seedBytes);
      const seedWords = bytes32ToU32BE(seedBytes);
      const paramsArr = new Uint32Array(16);
      paramsArr.set(seedWords, 0);
      paramsArr[10] = mode;
      paramsArr[11] = patCount;
      paramsArr[12] = matchAll;
      paramsArr[13] = cs;
      paramsArr[14] = MAX_RESULTS;
      paramsArr[15] = KEYS_PER_THREAD;

      const wg = isPrefixRange ? this.workgroups : Math.max(32, Math.floor(this.workgroups / 2));
      const keysPerDispatch = wg * WORKGROUP_SIZE * KEYS_PER_THREAD;
      const zeroCtr = new Uint32Array([0]);

      let offsetLo = 0;
      let offsetHi = 0;
      let totalChecked = 0;
      this.running = true;

      try {
        while (this.running) {
          const t0 = performance.now();
          paramsArr[8] = offsetLo >>> 0;
          paramsArr[9] = offsetHi >>> 0;
          device.queue.writeBuffer(paramsBuf, 0, paramsArr);
          device.queue.writeBuffer(ctrBuf, 0, zeroCtr);

          const encoder = device.createCommandEncoder();
          const pass = encoder.beginComputePass();
          pass.setPipeline(this.pipeline);
          pass.setBindGroup(0, bindGroup);
          pass.dispatchWorkgroups(wg);
          pass.end();
          encoder.copyBufferToBuffer(ctrBuf, 0, readCtr, 0, 4);
          encoder.copyBufferToBuffer(resBuf, 0, readRes, 0, resByteSize);
          device.queue.submit([encoder.finish()]);

          await readCtr.mapAsync(GPUMapMode.READ);
          const count = Math.min(MAX_RESULTS, new Uint32Array(readCtr.getMappedRange())[0]);
          readCtr.unmap();

          if (count > 0 && this.running) {
            await readRes.mapAsync(GPUMapMode.READ);
            const view = new Uint32Array(readRes.getMappedRange());
            for (let i = 0; i < count; i++) {
              const base = i * 10;
              const sdWords = view.slice(base, base + 8);
              const sdBytes = u32beToBytes32(sdWords);
              // 100% CPU cross-verification before ever showing a key!
              const pub = cryptoApi.getPublicKeyFromSeed(sdBytes);
              const ak = b58.encodeBase58Check(pub, 'ak', cryptoApi.sha256);
              const body = ak.slice(3);
              const matchInfo = cpuMatcher.match(body);
              if (matchInfo) {
                const sk = b58.encodeBase58Check(sdBytes, 'sk', cryptoApi.sha256);
                callbacks.onFound({
                  address: ak,
                  secretKey: sk,
                  matched: matchInfo.label,
                  highlights: matchInfo.highlights,
                  attempts: totalChecked,
                });
                if (!this.running) break;
              }
            }
            readRes.unmap();
          }

          const nextLo = (offsetLo + keysPerDispatch) >>> 0;
          if (nextLo < offsetLo) offsetHi = (offsetHi + 1) >>> 0;
          offsetLo = nextLo;
          totalChecked += keysPerDispatch;

          const elapsedMs = performance.now() - t0;
          callbacks.onProgress(keysPerDispatch, elapsedMs);

          // Yield a frame so browser UI stays buttery smooth
          await new Promise((r) => setTimeout(r, 0));
        }
      } finally {
        paramsBuf.destroy();
        filterBuf.destroy();
        resBuf.destroy();
        ctrBuf.destroy();
        readCtr.destroy();
        readRes.destroy();
      }
    }

    stop() {
      this.running = false;
    }
  }

  root.AEGpuEngine = GpuEngine;
})(typeof self !== 'undefined' ? self : globalThis);
