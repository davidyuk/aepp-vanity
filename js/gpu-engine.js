/**
 * Supercharged WebGPU Compute Shader Engine for æternity vanity address generation.
 *
 * Optimizations implemented directly in WGSL (zero external deps, zero build step):
 *  - Scalar-struct `Fe { v0..v9: u32 }` 10-limb GF(2^255 - 19) representation (SROA'd into
 *    hardware SSA registers with zero thread-local stack array spills!)
 *  - Completely unrolled branchless `fe_mul` (100 muls) and symmetric `fe_sq` (55 muls vs 100!)
 *  - 8-bit fixed-base windowed affine Niels table (32 windows x 255 points = 979.2 KB):
 *    cuts `a * B` from 64 point additions down to 32!
 *  - Unrolled 4-key Montgomery batch inversion per thread (1 modular inverse per 4 keys,
 *    zero dynamic array indexing!)
 *  - O(log N) binary search over 256-bit pubkey intervals in `prefix_range` mode
 *  - 18-step overflow-free `mod 3364 (58^2)` suffix bitmask pre-filter (skips Base58 encoding
 *    on 95%–99.97% of non-matching keys!)
 *  - 4x faster radix-3364 (`58^2` on `u16`) on-GPU Base58 encoder
 *  - O(1) 2-character Base58 bucket index + 3,364-bit pair bitmap for instant 1,100+ word
 *    dictionary matching on GPU (eliminates 1,100-iteration linear pattern scan!)
 *  - Double-buffered (`ping-pong`) asynchronous GPU dispatch pipeline so the GPU never stalls
 *    waiting for CPU `mapAsync` readback!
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

// Map ASCII [0..127] -> exact Base58 index [0..57] (case-sensitive)
const FOLD_CS1 = array<u32, 128>(
  255u,255u,255u,255u,255u,255u,255u,255u,255u,255u,255u,255u,255u,255u,255u,255u,
  255u,255u,255u,255u,255u,255u,255u,255u,255u,255u,255u,255u,255u,255u,255u,255u,
  255u,255u,255u,255u,255u,255u,255u,255u,255u,255u,255u,255u,255u,255u,255u,255u,
  255u,  0u,  1u,  2u,  3u,  4u,  5u,  6u,  7u,  8u,255u,255u,255u,255u,255u,255u,
  255u,  9u, 10u, 11u, 12u, 13u, 14u, 15u, 16u,255u, 17u, 18u, 19u, 20u, 21u,255u,
   22u, 23u, 24u, 25u, 26u, 27u, 28u, 29u, 30u, 31u, 32u,255u,255u,255u,255u,255u,
  255u, 33u, 34u, 35u, 36u, 37u, 38u, 39u, 40u, 41u, 42u, 43u,255u, 44u, 45u, 46u,
   47u, 48u, 49u, 50u, 51u, 52u, 53u, 54u, 55u, 56u, 57u,255u,255u,255u,255u,255u
);

// Map ASCII [0..127] -> case-folded Base58 index [0..57] (matches AEBase58.FOLD_CS0 100%!)
const FOLD_CS0 = array<u32, 128>(
  255u,255u,255u,255u,255u,255u,255u,255u,255u,255u,255u,255u,255u,255u,255u,255u,
  255u,255u,255u,255u,255u,255u,255u,255u,255u,255u,255u,255u,255u,255u,255u,255u,
  255u,255u,255u,255u,255u,255u,255u,255u,255u,255u,255u,255u,255u,255u,255u,255u,
  255u,  0u,  1u,  2u,  3u,  4u,  5u,  6u,  7u,  8u,255u,255u,255u,255u,255u,255u,
  255u, 33u, 34u, 35u, 36u, 37u, 38u, 39u, 40u, 41u, 42u, 43u, 19u, 44u, 45u, 46u,
   47u, 48u, 49u, 50u, 51u, 52u, 53u, 54u, 55u, 56u, 57u,255u,255u,255u,255u,255u,
  255u, 33u, 34u, 35u, 36u, 37u, 38u, 39u, 40u, 41u, 42u, 43u, 19u, 44u, 45u, 46u,
   47u, 48u, 49u, 50u, 51u, 52u, 53u, 54u, 55u, 56u, 57u,255u,255u,255u,255u,255u
);

// ==================== 64-bit unsigned helpers ====================
fn u64_add(a: vec2<u32>, b: vec2<u32>) -> vec2<u32> {
  let lo = a.y + b.y;
  let c = select(0u, 1u, lo < b.y);
  return vec2<u32>(a.x + b.x + c, lo);
}

fn bswap32(x: u32) -> u32 {
  return ((x & 0xffu) << 24u) | ((x & 0xff00u) << 8u) | ((x >> 8u) & 0xff00u) | (x >> 24u);
}

fn sha512_seed_to_scalar(seed_be: array<u32, 8>) -> array<u32, 8> {
  var w_h: array<u32, 80>;
  var w_l: array<u32, 80>;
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

  return array<u32, 8>(
    bswap32(h0.x) & 0xfffffff8u,
    bswap32(h0.y),
    bswap32(h1.x),
    bswap32(h1.y),
    bswap32(h2.x),
    bswap32(h2.y),
    bswap32(h3.x),
    (bswap32(h3.y) & 0x7fffffffu) | 0x40000000u
  );
}

// ==================== SHA-256 (for full_b58 mode) ====================
fn sha256_block(H_in: array<u32, 8>, block: array<u32, 16>) -> array<u32, 8> {
  var w: array<u32, 64>;
  for (var i = 0u; i < 16u; i++) { w[i] = block[i]; }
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
  let b1 = array<u32, 16>(
    pub_be[0], pub_be[1], pub_be[2], pub_be[3], pub_be[4], pub_be[5], pub_be[6], pub_be[7],
    0x80000000u, 0u, 0u, 0u, 0u, 0u, 0u, 256u
  );
  let h1 = sha256_block(iv, b1);
  let b2 = array<u32, 16>(
    h1[0], h1[1], h1[2], h1[3], h1[4], h1[5], h1[6], h1[7],
    0x80000000u, 0u, 0u, 0u, 0u, 0u, 0u, 256u
  );
  let h2 = sha256_block(iv, b2);
  return h2[0];
}

// ==================== Scalar-Register GF(2^255 - 19) Arithmetic ====================
// Plain scalar struct -> SROA'd directly into 10 GPU registers with zero local array spills!
struct Fe {
  v0: u32, v1: u32, v2: u32, v3: u32, v4: u32,
  v5: u32, v6: u32, v7: u32, v8: u32, v9: u32,
};

fn fe_zero() -> Fe { return Fe(0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u); }
fn fe_one() -> Fe  { return Fe(1u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u); }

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
  return vec2<u32>((p0 & 0xffffu) | (mid << 16u), p3 + (p1 >> 16u) + (p2 >> 16u) + (mid >> 16u));
}

fn add64(a: vec2<u32>, b: vec2<u32>) -> vec2<u32> {
  let lo = a.x + b.x;
  return vec2<u32>(lo, a.y + b.y + select(0u, 1u, lo < b.x));
}

fn fe_carry(a: Fe) -> Fe {
  var v0 = a.v0; var v1 = a.v1; var v2 = a.v2; var v3 = a.v3; var v4 = a.v4;
  var v5 = a.v5; var v6 = a.v6; var v7 = a.v7; var v8 = a.v8; var v9 = a.v9;
  var c: u32;
  c = v0 >> 26u; v0 &= 0x3ffffffu; v1 += c;
  c = v1 >> 25u; v1 &= 0x1ffffffu; v2 += c;
  c = v2 >> 26u; v2 &= 0x3ffffffu; v3 += c;
  c = v3 >> 25u; v3 &= 0x1ffffffu; v4 += c;
  c = v4 >> 26u; v4 &= 0x3ffffffu; v5 += c;
  c = v5 >> 25u; v5 &= 0x1ffffffu; v6 += c;
  c = v6 >> 26u; v6 &= 0x3ffffffu; v7 += c;
  c = v7 >> 25u; v7 &= 0x1ffffffu; v8 += c;
  c = v8 >> 26u; v8 &= 0x3ffffffu; v9 += c;
  c = v9 >> 25u; v9 &= 0x1ffffffu; v0 += c * 19u;
  c = v0 >> 26u; v0 &= 0x3ffffffu; v1 += c;
  return Fe(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9);
}

fn fe_add(a: Fe, b: Fe) -> Fe {
  return fe_carry(Fe(
    a.v0 + b.v0, a.v1 + b.v1, a.v2 + b.v2, a.v3 + b.v3, a.v4 + b.v4,
    a.v5 + b.v5, a.v6 + b.v6, a.v7 + b.v7, a.v8 + b.v8, a.v9 + b.v9
  ));
}

fn fe_sub(a: Fe, b: Fe) -> Fe {
  return fe_carry(Fe(
    a.v0 + 0x7ffffdau - b.v0, a.v1 + 0x3fffffeu - b.v1,
    a.v2 + 0x7fffffeu - b.v2, a.v3 + 0x3fffffeu - b.v3,
    a.v4 + 0x7fffffeu - b.v4, a.v5 + 0x3fffffeu - b.v5,
    a.v6 + 0x7fffffeu - b.v6, a.v7 + 0x3fffffeu - b.v7,
    a.v8 + 0x7fffffeu - b.v8, a.v9 + 0x3fffffeu - b.v9
  ));
}

fn fe_reduce_acc(
  t0_in: vec2<u32>, t1_in: vec2<u32>, t2_in: vec2<u32>, t3_in: vec2<u32>, t4_in: vec2<u32>,
  t5_in: vec2<u32>, t6_in: vec2<u32>, t7_in: vec2<u32>, t8_in: vec2<u32>, t9_in: vec2<u32>
) -> Fe {
  var cur = t0_in;
  var o0 = cur.x & 0x3ffffffu;
  var carry = vec2<u32>((cur.x >> 26u) | (cur.y << 6u), cur.y >> 26u);

  cur = add64(t1_in, carry);
  var o1 = cur.x & 0x1ffffffu;
  carry = vec2<u32>((cur.x >> 25u) | (cur.y << 7u), cur.y >> 25u);

  cur = add64(t2_in, carry);
  let o2 = cur.x & 0x3ffffffu;
  carry = vec2<u32>((cur.x >> 26u) | (cur.y << 6u), cur.y >> 26u);

  cur = add64(t3_in, carry);
  let o3 = cur.x & 0x1ffffffu;
  carry = vec2<u32>((cur.x >> 25u) | (cur.y << 7u), cur.y >> 25u);

  cur = add64(t4_in, carry);
  let o4 = cur.x & 0x3ffffffu;
  carry = vec2<u32>((cur.x >> 26u) | (cur.y << 6u), cur.y >> 26u);

  cur = add64(t5_in, carry);
  let o5 = cur.x & 0x1ffffffu;
  carry = vec2<u32>((cur.x >> 25u) | (cur.y << 7u), cur.y >> 25u);

  cur = add64(t6_in, carry);
  let o6 = cur.x & 0x3ffffffu;
  carry = vec2<u32>((cur.x >> 26u) | (cur.y << 6u), cur.y >> 26u);

  cur = add64(t7_in, carry);
  let o7 = cur.x & 0x1ffffffu;
  carry = vec2<u32>((cur.x >> 25u) | (cur.y << 7u), cur.y >> 25u);

  cur = add64(t8_in, carry);
  let o8 = cur.x & 0x3ffffffu;
  carry = vec2<u32>((cur.x >> 26u) | (cur.y << 6u), cur.y >> 26u);

  cur = add64(t9_in, carry);
  let o9 = cur.x & 0x1ffffffu;
  carry = vec2<u32>((cur.x >> 25u) | (cur.y << 7u), cur.y >> 25u);

  let c0 = add64(mul_wide(carry.x, 19u), vec2<u32>(0u, carry.y * 19u));
  let cur0 = add64(vec2<u32>(o0, 0u), c0);
  o0 = cur0.x & 0x3ffffffu;
  o1 += (cur0.x >> 26u) | (cur0.y << 6u);
  return fe_carry(Fe(o0, o1, o2, o3, o4, o5, o6, o7, o8, o9));
}

// Completely unrolled branchless 10-limb multiplication (zero dynamic array indexing!)
fn fe_mul(a: Fe, b: Fe) -> Fe {
  let a0 = a.v0; let a1 = a.v1; let a2 = a.v2; let a3 = a.v3; let a4 = a.v4;
  let a5 = a.v5; let a6 = a.v6; let a7 = a.v7; let a8 = a.v8; let a9 = a.v9;
  let b0 = b.v0; let b1 = b.v1; let b2 = b.v2; let b3 = b.v3; let b4 = b.v4;
  let b5 = b.v5; let b6 = b.v6; let b7 = b.v7; let b8 = b.v8; let b9 = b.v9;

  let a1_2 = a1 << 1u; let a3_2 = a3 << 1u; let a5_2 = a5 << 1u; let a7_2 = a7 << 1u;
  let b1_19 = b1 * 19u; let b2_19 = b2 * 19u; let b3_19 = b3 * 19u; let b4_19 = b4 * 19u;
  let b5_19 = b5 * 19u; let b6_19 = b6 * 19u; let b7_19 = b7 * 19u; let b8_19 = b8 * 19u; let b9_19 = b9 * 19u;
  let b1_38 = b1 * 38u; let b3_38 = b3 * 38u; let b5_38 = b5 * 38u; let b7_38 = b7 * 38u; let b9_38 = b9 * 38u;

  var t0 = mul_wide(a0, b0);
  t0 = add64(t0, mul_wide(a1, b9_38)); t0 = add64(t0, mul_wide(a2, b8_19)); t0 = add64(t0, mul_wide(a3, b7_38));
  t0 = add64(t0, mul_wide(a4, b6_19)); t0 = add64(t0, mul_wide(a5, b5_38)); t0 = add64(t0, mul_wide(a6, b4_19));
  t0 = add64(t0, mul_wide(a7, b3_38)); t0 = add64(t0, mul_wide(a8, b2_19)); t0 = add64(t0, mul_wide(a9, b1_38));

  var t1 = mul_wide(a0, b1);
  t1 = add64(t1, mul_wide(a1, b0));    t1 = add64(t1, mul_wide(a2, b9_19)); t1 = add64(t1, mul_wide(a3, b8_19));
  t1 = add64(t1, mul_wide(a4, b7_19)); t1 = add64(t1, mul_wide(a5, b6_19)); t1 = add64(t1, mul_wide(a6, b5_19));
  t1 = add64(t1, mul_wide(a7, b4_19)); t1 = add64(t1, mul_wide(a8, b3_19)); t1 = add64(t1, mul_wide(a9, b2_19));

  var t2 = mul_wide(a0, b2);
  t2 = add64(t2, mul_wide(a1_2, b1));  t2 = add64(t2, mul_wide(a2, b0));    t2 = add64(t2, mul_wide(a3, b9_38));
  t2 = add64(t2, mul_wide(a4, b8_19)); t2 = add64(t2, mul_wide(a5, b7_38)); t2 = add64(t2, mul_wide(a6, b6_19));
  t2 = add64(t2, mul_wide(a7, b5_38)); t2 = add64(t2, mul_wide(a8, b4_19)); t2 = add64(t2, mul_wide(a9, b3_38));

  var t3 = mul_wide(a0, b3);
  t3 = add64(t3, mul_wide(a1, b2));    t3 = add64(t3, mul_wide(a2, b1));    t3 = add64(t3, mul_wide(a3, b0));
  t3 = add64(t3, mul_wide(a4, b9_19)); t3 = add64(t3, mul_wide(a5, b8_19)); t3 = add64(t3, mul_wide(a6, b7_19));
  t3 = add64(t3, mul_wide(a7, b6_19)); t3 = add64(t3, mul_wide(a8, b5_19)); t3 = add64(t3, mul_wide(a9, b4_19));

  var t4 = mul_wide(a0, b4);
  t4 = add64(t4, mul_wide(a1_2, b3));  t4 = add64(t4, mul_wide(a2, b2));    t4 = add64(t4, mul_wide(a3_2, b1));
  t4 = add64(t4, mul_wide(a4, b0));    t4 = add64(t4, mul_wide(a5, b9_38)); t4 = add64(t4, mul_wide(a6, b8_19));
  t4 = add64(t4, mul_wide(a7, b7_38)); t4 = add64(t4, mul_wide(a8, b6_19)); t4 = add64(t4, mul_wide(a9, b5_38));

  var t5 = mul_wide(a0, b5);
  t5 = add64(t5, mul_wide(a1, b4));    t5 = add64(t5, mul_wide(a2, b3));    t5 = add64(t5, mul_wide(a3, b2));
  t5 = add64(t5, mul_wide(a4, b1));    t5 = add64(t5, mul_wide(a5, b0));    t5 = add64(t5, mul_wide(a6, b9_19));
  t5 = add64(t5, mul_wide(a7, b8_19)); t5 = add64(t5, mul_wide(a8, b7_19)); t5 = add64(t5, mul_wide(a9, b6_19));

  var t6 = mul_wide(a0, b6);
  t6 = add64(t6, mul_wide(a1_2, b5));  t6 = add64(t6, mul_wide(a2, b4));    t6 = add64(t6, mul_wide(a3_2, b3));
  t6 = add64(t6, mul_wide(a4, b2));    t6 = add64(t6, mul_wide(a5_2, b1));  t6 = add64(t6, mul_wide(a6, b0));
  t6 = add64(t6, mul_wide(a7, b9_38)); t6 = add64(t6, mul_wide(a8, b8_19)); t6 = add64(t6, mul_wide(a9, b7_38));

  var t7 = mul_wide(a0, b7);
  t7 = add64(t7, mul_wide(a1, b6));    t7 = add64(t7, mul_wide(a2, b5));    t7 = add64(t7, mul_wide(a3, b4));
  t7 = add64(t7, mul_wide(a4, b3));    t7 = add64(t7, mul_wide(a5, b2));    t7 = add64(t7, mul_wide(a6, b1));
  t7 = add64(t7, mul_wide(a7, b0));    t7 = add64(t7, mul_wide(a8, b9_19)); t7 = add64(t7, mul_wide(a9, b8_19));

  var t8 = mul_wide(a0, b8);
  t8 = add64(t8, mul_wide(a1_2, b7));  t8 = add64(t8, mul_wide(a2, b6));    t8 = add64(t8, mul_wide(a3_2, b5));
  t8 = add64(t8, mul_wide(a4, b4));    t8 = add64(t8, mul_wide(a5_2, b3));  t8 = add64(t8, mul_wide(a6, b2));
  t8 = add64(t8, mul_wide(a7_2, b1));  t8 = add64(t8, mul_wide(a8, b0));    t8 = add64(t8, mul_wide(a9, b9_38));

  var t9 = mul_wide(a0, b9);
  t9 = add64(t9, mul_wide(a1, b8));    t9 = add64(t9, mul_wide(a2, b7));    t9 = add64(t9, mul_wide(a3, b6));
  t9 = add64(t9, mul_wide(a4, b5));    t9 = add64(t9, mul_wide(a5, b4));    t9 = add64(t9, mul_wide(a6, b3));
  t9 = add64(t9, mul_wide(a7, b2));    t9 = add64(t9, mul_wide(a8, b1));    t9 = add64(t9, mul_wide(a9, b0));

  return fe_reduce_acc(t0, t1, t2, t3, t4, t5, t6, t7, t8, t9);
}

// Symmetric 10-limb squaring: only 55 mul_wide calls instead of 100!
fn fe_sq(a: Fe) -> Fe {
  let a0 = a.v0; let a1 = a.v1; let a2 = a.v2; let a3 = a.v3; let a4 = a.v4;
  let a5 = a.v5; let a6 = a.v6; let a7 = a.v7; let a8 = a.v8; let a9 = a.v9;

  let d0 = a0 << 1u; let d1 = a1 << 1u; let d2 = a2 << 1u; let d3 = a3 << 1u; let d4 = a4 << 1u;
  let q1 = a1 << 2u; let q3 = a3 << 2u;
  let a5_38 = a5 * 38u;
  let a6_19 = a6 * 19u; let a6_38 = a6 * 38u;
  let a7_38 = a7 * 38u; let a7_76 = a7 * 76u;
  let a8_19 = a8 * 19u; let a8_38 = a8 * 38u;
  let a9_38 = a9 * 38u; let a9_76 = a9 * 76u;

  var t0 = mul_wide(a0, a0);
  t0 = add64(t0, mul_wide(a1, a9_76)); t0 = add64(t0, mul_wide(a2, a8_38));
  t0 = add64(t0, mul_wide(a3, a7_76)); t0 = add64(t0, mul_wide(a4, a6_38));
  t0 = add64(t0, mul_wide(a5, a5_38));

  var t1 = mul_wide(d0, a1);
  t1 = add64(t1, mul_wide(a2, a9_38)); t1 = add64(t1, mul_wide(a3, a8_38));
  t1 = add64(t1, mul_wide(a4, a7_38)); t1 = add64(t1, mul_wide(a5, a6_38));

  var t2 = mul_wide(d0, a2);
  t2 = add64(t2, mul_wide(d1, a1));    t2 = add64(t2, mul_wide(a3, a9_76));
  t2 = add64(t2, mul_wide(a4, a8_38)); t2 = add64(t2, mul_wide(a5, a7_76));
  t2 = add64(t2, mul_wide(a6, a6_19));

  var t3 = mul_wide(d0, a3);
  t3 = add64(t3, mul_wide(d1, a2));    t3 = add64(t3, mul_wide(a4, a9_38));
  t3 = add64(t3, mul_wide(a5, a8_38)); t3 = add64(t3, mul_wide(a6, a7_38));

  var t4 = mul_wide(d0, a4);
  t4 = add64(t4, mul_wide(q1, a3));    t4 = add64(t4, mul_wide(a2, a2));
  t4 = add64(t4, mul_wide(a5, a9_76)); t4 = add64(t4, mul_wide(a6, a8_38));
  t4 = add64(t4, mul_wide(a7, a7_38));

  var t5 = mul_wide(d0, a5);
  t5 = add64(t5, mul_wide(d1, a4));    t5 = add64(t5, mul_wide(d2, a3));
  t5 = add64(t5, mul_wide(a6, a9_38)); t5 = add64(t5, mul_wide(a7, a8_38));

  var t6 = mul_wide(d0, a6);
  t6 = add64(t6, mul_wide(q1, a5));    t6 = add64(t6, mul_wide(d2, a4));
  t6 = add64(t6, mul_wide(d3, a3));    t6 = add64(t6, mul_wide(a7, a9_76));
  t6 = add64(t6, mul_wide(a8, a8_19));

  var t7 = mul_wide(d0, a7);
  t7 = add64(t7, mul_wide(d1, a6));    t7 = add64(t7, mul_wide(d2, a5));
  t7 = add64(t7, mul_wide(d3, a4));    t7 = add64(t7, mul_wide(a8, a9_38));

  var t8 = mul_wide(d0, a8);
  t8 = add64(t8, mul_wide(q1, a7));    t8 = add64(t8, mul_wide(d2, a6));
  t8 = add64(t8, mul_wide(q3, a5));    t8 = add64(t8, mul_wide(a4, a4));
  t8 = add64(t8, mul_wide(a9, a9_38));

  var t9 = mul_wide(d0, a9);
  t9 = add64(t9, mul_wide(d1, a8));    t9 = add64(t9, mul_wide(d2, a7));
  t9 = add64(t9, mul_wide(d3, a6));    t9 = add64(t9, mul_wide(d4, a5));

  return fe_reduce_acc(t0, t1, t2, t3, t4, t5, t6, t7, t8, t9);
}

fn fe_invert(z: Fe) -> Fe {
  var t0 = fe_sq(z);
  var t1 = fe_sq(t0);
  t1 = fe_sq(t1);
  t1 = fe_mul(z, t1);
  t0 = fe_mul(t0, t1);
  var t2 = fe_sq(t0);
  t1 = fe_mul(t1, t2);
  t2 = fe_sq(t1); for (var i = 1u; i < 5u; i++) { t2 = fe_sq(t2); }
  t1 = fe_mul(t2, t1);
  t2 = fe_sq(t1); for (var i = 1u; i < 10u; i++) { t2 = fe_sq(t2); }
  t2 = fe_mul(t2, t1);
  var t3 = fe_sq(t2); for (var i = 1u; i < 20u; i++) { t3 = fe_sq(t3); }
  t2 = fe_mul(t3, t2);
  t2 = fe_sq(t2); for (var i = 1u; i < 10u; i++) { t2 = fe_sq(t2); }
  t1 = fe_mul(t2, t1);
  t2 = fe_sq(t1); for (var i = 1u; i < 50u; i++) { t2 = fe_sq(t2); }
  t2 = fe_mul(t2, t1);
  t3 = fe_sq(t2); for (var i = 1u; i < 100u; i++) { t3 = fe_sq(t3); }
  t2 = fe_mul(t3, t2);
  t2 = fe_sq(t2); for (var i = 1u; i < 50u; i++) { t2 = fe_sq(t2); }
  t1 = fe_mul(t2, t1);
  t1 = fe_sq(t1); for (var i = 1u; i < 5u; i++) { t1 = fe_sq(t1); }
  return fe_mul(t1, t0);
}

fn fe_reduce_canonical(a_in: Fe) -> Fe {
  let a = fe_carry(a_in);
  var v0 = a.v0; var v1 = a.v1; var v2 = a.v2; var v3 = a.v3; var v4 = a.v4;
  var v5 = a.v5; var v6 = a.v6; var v7 = a.v7; var v8 = a.v8; var v9 = a.v9;
  var q = (v0 + 19u) >> 26u;
  q = (v1 + q) >> 25u; q = (v2 + q) >> 26u; q = (v3 + q) >> 25u; q = (v4 + q) >> 26u;
  q = (v5 + q) >> 25u; q = (v6 + q) >> 26u; q = (v7 + q) >> 25u; q = (v8 + q) >> 26u;
  q = (v9 + q) >> 25u;
  v0 += 19u * q;
  var c: u32;
  c = v0 >> 26u; v0 &= 0x3ffffffu; v1 += c;
  c = v1 >> 25u; v1 &= 0x1ffffffu; v2 += c;
  c = v2 >> 26u; v2 &= 0x3ffffffu; v3 += c;
  c = v3 >> 25u; v3 &= 0x1ffffffu; v4 += c;
  c = v4 >> 26u; v4 &= 0x3ffffffu; v5 += c;
  c = v5 >> 25u; v5 &= 0x1ffffffu; v6 += c;
  c = v6 >> 26u; v6 &= 0x3ffffffu; v7 += c;
  c = v7 >> 25u; v7 &= 0x1ffffffu; v8 += c;
  c = v8 >> 26u; v8 &= 0x3ffffffu; v9 = (v9 + c) & 0x1ffffffu;
  return Fe(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9);
}

fn fe_pack_be_words(y_in: Fe, sign_x: u32) -> array<u32, 8> {
  let y = fe_reduce_canonical(y_in);
  let le0 = y.v0 | (y.v1 << 26u);
  let le1 = (y.v1 >> 6u) | (y.v2 << 19u);
  let le2 = (y.v2 >> 13u) | (y.v3 << 13u);
  let le3 = (y.v3 >> 19u) | (y.v4 << 6u);
  let le4 = y.v5 | (y.v6 << 25u);
  let le5 = (y.v6 >> 7u) | (y.v7 << 19u);
  let le6 = (y.v7 >> 13u) | (y.v8 << 12u);
  let le7 = (y.v8 >> 20u) | (y.v9 << 6u) | (sign_x << 31u);
  return array<u32, 8>(
    bswap32(le0), bswap32(le1), bswap32(le2), bswap32(le3),
    bswap32(le4), bswap32(le5), bswap32(le6), bswap32(le7)
  );
}

fn load_niels(off: u32) -> Fe {
  return Fe(
    niels_table[off],      niels_table[off + 1u], niels_table[off + 2u], niels_table[off + 3u], niels_table[off + 4u],
    niels_table[off + 5u], niels_table[off + 6u], niels_table[off + 7u], niels_table[off + 8u], niels_table[off + 9u]
  );
}

struct ExtPoint {
  x: Fe,
  y: Fe,
  z: Fe,
};

// 8-bit windowed fixed-base scalar mult: ONLY 32 point additions per key (down from 64)!
fn scalar_mult_base_proj(sc: array<u32, 8>) -> ExtPoint {
  var pX = fe_zero();
  var pY = fe_one();
  var pZ = fe_one();
  var pT = fe_zero();

  for (var w = 0u; w < 32u; w++) {
    let word = sc[w >> 2u];
    let shift = (w & 3u) * 8u;
    let d = (word >> shift) & 0xffu;
    if (d == 0u) { continue; }
    let off = (w * 255u + (d - 1u)) * 30u;
    let n_ypx = load_niels(off);
    let n_ymx = load_niels(off + 10u);
    let n_xy2d = load_niels(off + 20u);

    let A = fe_mul(fe_sub(pY, pX), n_ymx);
    let B = fe_mul(fe_add(pY, pX), n_ypx);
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

// ==================== Fast Filters ====================
// Compare pub_be vs filter_data[off .. off+7]: -1 if pub < target, 0 if ==, 1 if >
fn cmp_pub_filter(pub_be: array<u32, 8>, off: u32) -> i32 {
  for (var i = 0u; i < 8u; i++) {
    let a = pub_be[i];
    let b = filter_data[off + i];
    if (a != b) {
      return select(1i, -1i, a < b);
    }
  }
  return 0i;
}

// O(log N) binary search over sorted disjoint 256-bit pubkey intervals!
fn check_prefix_ranges(pub_be: array<u32, 8>, count: u32) -> i32 {
  var left = 0i;
  var right = i32(count) - 1i;
  while (left <= right) {
    let mid = (left + right) >> 1u;
    let base = u32(mid) * 16u;
    if (cmp_pub_filter(pub_be, base) < 0i) {
      right = mid - 1i;
    } else if (cmp_pub_filter(pub_be, base + 8u) > 0i) {
      left = mid + 1i;
    } else {
      return mid;
    }
  }
  return -1i;
}

fn to_lower_ascii(c: u32) -> u32 {
  return select(c, c + 32u, c >= 65u && c <= 90u);
}

// 4x faster radix-3364 (58^2) Base58 encoder on 16-bit chunks (pure u32 math, ~230 divs vs ~930)!
fn encode_base58_36_fast(pub_be: array<u32, 8>, chk0: u32, out_str: ptr<function, array<u32, 56>>) -> u32 {
  var bytes: array<u32, 36>;
  for (var i = 0u; i < 8u; i++) {
    let w = pub_be[i];
    bytes[i * 4u] = (w >> 24u) & 0xffu;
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

  var b3364: array<u32, 26>;
  for (var i = 0u; i < 26u; i++) { b3364[i] = 0u; }
  var length = 0u;
  var p = zeros;

  if (((36u - p) & 1u) == 1u) {
    var carry = bytes[p];
    p++;
    var i = 0u;
    var j = 25i;
    while ((carry != 0u || i < length) && j >= 0i) {
      carry += 256u * b3364[u32(j)];
      b3364[u32(j)] = carry % 3364u;
      carry /= 3364u;
      i++;
      j--;
    }
    length = i;
  }

  while (p < 36u) {
    var carry = (bytes[p] << 8u) | bytes[p + 1u];
    p += 2u;
    var i = 0u;
    var j = 25i;
    while ((carry != 0u || i < length) && j >= 0i) {
      carry += 65536u * b3364[u32(j)];
      b3364[u32(j)] = carry % 3364u;
      carry /= 3364u;
      i++;
      j--;
    }
    length = i;
  }

  var start = 26u - length;
  while (start < 26u && b3364[start] == 0u) {
    start++;
  }

  var out_idx = 0u;
  for (var i = 0u; i < zeros; i++) {
    (*out_str)[out_idx] = 49u;
    out_idx++;
  }
  if (start < 26u) {
    let first = b3364[start];
    start++;
    let hi = first / 58u;
    let lo = first % 58u;
    if (hi != 0u) {
      (*out_str)[out_idx] = B58_CODES[hi];
      out_idx++;
    }
    (*out_str)[out_idx] = B58_CODES[lo];
    out_idx++;
    for (var i = start; i < 26u; i++) {
      let v = b3364[i];
      (*out_str)[out_idx] = B58_CODES[v / 58u];
      (*out_str)[out_idx + 1u] = B58_CODES[v % 58u];
      out_idx += 2u;
    }
  }
  return out_idx;
}

// Indexed filter_data layout (mode == 1):
//   [0]: has_suffix_mask (0/1)
//   [1]: use_bucket_index (0/1)
//   [2]: dict_op (0=prefix, 1=prefix1, 2=suffix, 3=contains)
//   [3]: pattern_count
//   [4 .. 109]: suffix_mod_mask (106 u32 = 3,364 bits)
//   [110 .. 215]: pair_bitmap (106 u32 = 3,364 bits)
//   [216 .. 3579]: bucket_table (3,364 u32: start_idx | (count << 16))
//   [3580 .. 3580 + pattern_count*3 - 1]: pattern headers (op, len, char_byte_offset)
//   followed by packed ASCII pattern bytes!
const PAT_HDR_BASE: u32 = 3580u;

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

fn fold_b58_idx(ascii_c: u32, cs: u32) -> u32 {
  if (cs == 1u) { return FOLD_CS1[ascii_c & 127u]; }
  return FOLD_CS0[ascii_c & 127u];
}

fn check_full_b58(pub_be: array<u32, 8>) -> i32 {
  let chk0 = double_sha256_32_word0(pub_be);

  // 18-step overflow-free mod-3364 suffix bitmask pre-filter BEFORE Base58 encoding!
  if (filter_data[0] == 1u) {
    var rem = 0u;
    for (var i = 0u; i < 8u; i++) {
      let w = pub_be[i];
      rem = ((rem << 16u) | (w >> 16u)) % 3364u;
      rem = ((rem << 16u) | (w & 0xffffu)) % 3364u;
    }
    rem = ((rem << 16u) | (chk0 >> 16u)) % 3364u;
    rem = ((rem << 16u) | (chk0 & 0xffffu)) % 3364u;
    if (((filter_data[4u + (rem >> 5u)] >> (rem & 31u)) & 1u) == 0u) {
      return -1i;
    }
  }

  var s: array<u32, 56>;
  let s_len = encode_base58_36_fast(pub_be, chk0, &s);
  let cs = params.case_sensitive;

  // Fast O(1) 2-character bucket index path for dictionary searches (up to 4,096 words!)
  if (filter_data[1] == 1u) {
    let op = filter_data[2];
    if (op == 0u || op == 1u) {
      let pos = op; // 0 or 1
      if (s_len < pos + 2u) { return -1i; }
      let key = fold_b58_idx(s[pos], cs) * 58u + fold_b58_idx(s[pos + 1u], cs);
      let entry = filter_data[216u + key];
      let cnt = entry >> 16u;
      if (cnt == 0u) { return -1i; }
      let start = entry & 0xffffu;
      for (var k = 0u; k < cnt; k++) {
        let p = start + k;
        let hdr = PAT_HDR_BASE + p * 3u;
        if (match_at(&s, s_len, pos, filter_data[hdr + 1u], filter_data[hdr + 2u], cs)) {
          return i32(p);
        }
      }
      return -1i;
    }
    if (op == 2u) {
      if (s_len < 2u) { return -1i; }
      let key = fold_b58_idx(s[s_len - 2u], cs) * 58u + fold_b58_idx(s[s_len - 1u], cs);
      let entry = filter_data[216u + key];
      let cnt = entry >> 16u;
      if (cnt == 0u) { return -1i; }
      let start = entry & 0xffffu;
      for (var k = 0u; k < cnt; k++) {
        let p = start + k;
        let hdr = PAT_HDR_BASE + p * 3u;
        let p_len = filter_data[hdr + 1u];
        if (s_len >= p_len && match_at(&s, s_len, s_len - p_len, p_len, filter_data[hdr + 2u], cs)) {
          return i32(p);
        }
      }
      return -1i;
    }
    // op == 3 (contains): fast 3,364-bit pair_bitmap scan + bucket lookup!
    if (s_len < 2u) { return -1i; }
    var prev_idx = fold_b58_idx(s[0], cs);
    for (var pos = 0u; pos < s_len - 1u; pos++) {
      let next_idx = fold_b58_idx(s[pos + 1u], cs);
      let key = prev_idx * 58u + next_idx;
      prev_idx = next_idx;
      if (((filter_data[110u + (key >> 5u)] >> (key & 31u)) & 1u) == 0u) {
        continue;
      }
      let entry = filter_data[216u + key];
      let cnt = entry >> 16u;
      let start = entry & 0xffffu;
      for (var k = 0u; k < cnt; k++) {
        let p = start + k;
        let hdr = PAT_HDR_BASE + p * 3u;
        if (match_at(&s, s_len, pos, filter_data[hdr + 1u], filter_data[hdr + 2u], cs)) {
          return i32(p);
        }
      }
    }
    return -1i;
  }

  // Fallback path for small multi-clause AND ('parts' mode: 1..3 patterns) or 1-char dictionary words
  let p_count = filter_data[3];
  let match_all = params.match_all == 1u;
  var all_ok = true;
  for (var p = 0u; p < p_count; p++) {
    let hdr = PAT_HDR_BASE + p * 3u;
    let op = filter_data[hdr];
    let p_len = filter_data[hdr + 1u];
    let char_off = filter_data[hdr + 2u];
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
  if (match_all && all_ok && p_count > 0u) { return 0i; }
  return -1i;
}

fn derive_seed(tid: u32, b: u32) -> array<u32, 8> {
  var sd = array<u32, 8>(
    params.seed_base0.x, params.seed_base0.y, params.seed_base0.z, params.seed_base0.w,
    params.seed_base1.x, params.seed_base1.y, params.seed_base1.z, params.seed_base1.w
  );
  let ctr_lo = params.dispatch_offset_lo + tid * 4u + b;
  let carry = select(0u, 1u, ctr_lo < params.dispatch_offset_lo);
  sd[0] = sd[0] ^ ctr_lo;
  sd[1] = sd[1] + params.dispatch_offset_hi + carry;
  sd[2] = sd[2] + tid * 2654435761u + b * 40503u;
  return sd;
}

fn process_candidate(pt_x: Fe, pt_y: Fe, zinv: Fe, sd: array<u32, 8>) {
  let ax = fe_reduce_canonical(fe_mul(pt_x, zinv));
  let ay = fe_mul(pt_y, zinv);
  let pub_be = fe_pack_be_words(ay, ax.v0 & 1u);

  var hit: i32 = -1i;
  if (params.mode == 0u) {
    hit = check_prefix_ranges(pub_be, params.pattern_count);
  } else {
    hit = check_full_b58(pub_be);
  }

  if (hit >= 0i) {
    let slot = atomicAdd(&res_counter.count, 1u);
    if (slot < params.max_results) {
      results[slot].seed = sd;
      results[slot].match_idx = u32(hit);
      results[slot]._pad = 0u;
    }
  }
}

@compute @workgroup_size(64)
fn main(@builtin(global_invocation_id) gid: vec3<u32>) {
  let tid = gid.x;

  // Unrolled 4-key batch per thread: zero dynamic array indexing, 1 modular inverse per 4 keys!
  let sd0 = derive_seed(tid, 0u);
  let pt0 = scalar_mult_base_proj(sha512_seed_to_scalar(sd0));

  let sd1 = derive_seed(tid, 1u);
  let pt1 = scalar_mult_base_proj(sha512_seed_to_scalar(sd1));
  let pp1 = fe_mul(pt0.z, pt1.z);

  let sd2 = derive_seed(tid, 2u);
  let pt2 = scalar_mult_base_proj(sha512_seed_to_scalar(sd2));
  let pp2 = fe_mul(pp1, pt2.z);

  let sd3 = derive_seed(tid, 3u);
  let pt3 = scalar_mult_base_proj(sha512_seed_to_scalar(sd3));
  let pp3 = fe_mul(pp2, pt3.z);

  var inv = fe_invert(pp3);

  let zinv3 = fe_mul(inv, pp2);
  inv = fe_mul(inv, pt3.z);
  process_candidate(pt3.x, pt3.y, zinv3, sd3);

  let zinv2 = fe_mul(inv, pp1);
  inv = fe_mul(inv, pt2.z);
  process_candidate(pt2.x, pt2.y, zinv2, sd2);

  let zinv1 = fe_mul(inv, pt0.z);
  let zinv0 = fe_mul(inv, pt1.z);
  process_candidate(pt1.x, pt1.y, zinv1, sd1);
  process_candidate(pt0.x, pt0.y, zinv0, sd0);
}
`;

  const MAX_RESULTS = 64;
  const WORKGROUP_SIZE = 64;
  const KEYS_PER_THREAD = 4;
  const PAT_HDR_BASE = 3580;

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
   * Pack full_b58 GPU filter including optional 3,364-bit suffix_mod_mask and
   * O(1) 2-character bucket index + pair_bitmap matching WGSL layout!
   */
  function packFullB58Filter(spec) {
    const B58 = root.AEBase58;
    const rawPatterns = spec.patterns || [];
    const cs = Boolean(spec.caseSensitive);
    const foldTable = cs ? B58.FOLD_CS1 : B58.FOLD_CS0;
    const useBucket = Boolean(spec.useBucketIndex && rawPatterns.length > 0);
    const dictOp = spec.dictOp || 0;

    let orderedPatterns = rawPatterns;
    const pairBitmap = new Uint32Array(106);
    const bucketTable = new Uint32Array(3364);

    if (useBucket) {
      // Group patterns by 2-char Base58 key [0..3363]
      const groups = new Array(3364);
      for (let i = 0; i < rawPatterns.length; i++) {
        const p = rawPatterns[i];
        const t = p.text;
        const c0 = dictOp === 2 ? t.charCodeAt(t.length - 2) : t.charCodeAt(0);
        const c1 = dictOp === 2 ? t.charCodeAt(t.length - 1) : t.charCodeAt(1);
        const key = foldTable[c0 & 127] * 58 + foldTable[c1 & 127];
        if (!groups[key]) groups[key] = [];
        groups[key].push(p);
      }
      orderedPatterns = [];
      for (let key = 0; key < 3364; key++) {
        const g = groups[key];
        if (!g || g.length === 0) continue;
        // Longest pattern first inside bucket
        g.sort((a, b) => b.text.length - a.text.length);
        const start = orderedPatterns.length;
        const cnt = Math.min(0xffff, g.length);
        bucketTable[key] = (start & 0xffff) | (cnt << 16);
        pairBitmap[key >>> 5] |= 1 << (key & 31);
        for (let k = 0; k < cnt; k++) orderedPatterns.push(g[k]);
      }
    }

    const headerU32 = PAT_HDR_BASE + orderedPatterns.length * 3;
    const headerBytes = headerU32 * 4;
    let totalCharBytes = 0;
    for (const p of orderedPatterns) totalCharBytes += p.text.length;
    const totalU32 = Math.max(headerU32 + 1, Math.ceil((headerBytes + totalCharBytes) / 4));
    const buf = new ArrayBuffer(totalU32 * 4);
    const u32 = new Uint32Array(buf);
    const u8 = new Uint8Array(buf);

    u32[0] = spec.suffixModMask ? 1 : 0;
    u32[1] = useBucket ? 1 : 0;
    u32[2] = dictOp;
    u32[3] = orderedPatterns.length;
    if (spec.suffixModMask) u32.set(spec.suffixModMask, 4);
    if (useBucket) {
      u32.set(pairBitmap, 110);
      u32.set(bucketTable, 216);
    }

    let charOff = headerBytes;
    for (let i = 0; i < orderedPatterns.length; i++) {
      const p = orderedPatterns[i];
      const hdr = PAT_HDR_BASE + i * 3;
      u32[hdr] = p.op;
      u32[hdr + 1] = p.text.length;
      u32[hdr + 2] = charOff;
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
      this.workgroups = 256;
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

        // Upload 8-bit fixed-base Niels table (32 x 255 points = 979.2 KB)
        const tableData = root.AECrypto.getNielsTable8Bit10Limb();
        this.nielsBuffer = this.device.createBuffer({
          size: tableData.byteLength,
          usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_DST,
        });
        this.device.queue.writeBuffer(this.nielsBuffer, 0, tableData);

        const shaderModule = this.device.createShaderModule({ code: WGSL_SHADER });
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
     * Self-test: verifies BOTH prefix_range (mode 0) and full_b58 + radix-3364 Base58 (mode 1)
     * against CPU Ed25519 + Base58Check on a fresh random key!
     */
    async selfTest() {
      if (!this.initialized) {
        const ok = await this.init();
        if (!ok) return false;
      }
      const cryptoApi = root.AECrypto;
      const b58 = root.AEBase58;
      const seedBytes = new Uint8Array(32);
      crypto.getRandomValues(seedBytes);
      const seedWords = bytes32ToU32BE(seedBytes);
      const expectedPub = cryptoApi.getPublicKeyFromSeed(seedBytes);
      const expectedWords = bytes32ToU32BE(expectedPub);
      const expectedAkBody = b58.encodeBase58Check(expectedPub, 'ak', cryptoApi.sha256).slice(3);

      // 1. Test mode 0 (binary search on exact single-point pubkey range)
      const rangeBuf = new Uint32Array(16);
      rangeBuf.set(expectedWords, 0);
      rangeBuf.set(expectedWords, 8);

      const hits0 = await this._runSingleDispatch(seedWords, 0, 0, 0, 1, 0, 0, rangeBuf, 1);
      if (hits0.length === 0) return false;
      const gotPub = cryptoApi.getPublicKeyFromSeed(u32beToBytes32(hits0[0].seed));
      for (let i = 0; i < 32; i++) {
        if (gotPub[i] !== expectedPub[i]) return false;
      }

      // 2. Test mode 1 (on-GPU double SHA-256 + mod3364 suffix mask + radix-3364 Base58 + bucket index!)
      const tail4 = expectedAkBody.slice(-4);
      const filter1 = packFullB58Filter({
        caseSensitive: true,
        useBucketIndex: true,
        dictOp: 2,
        suffixModMask: b58.buildSuffixMod3364Mask([tail4], true),
        patterns: [{ op: 2, text: tail4 }],
      });
      const hits1 = await this._runSingleDispatch(seedWords, 0, 0, 1, 1, 0, 1, filter1, 1);
      if (hits1.length === 0) return false;

      return true;
    }

    _createPipelineSlot(filterBuf) {
      const device = this.device;
      const resByteSize = MAX_RESULTS * 40;
      const paramsBuf = device.createBuffer({
        size: 64,
        usage: GPUBufferUsage.UNIFORM | GPUBufferUsage.COPY_DST,
      });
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
      return { paramsBuf, resBuf, ctrBuf, readCtr, readRes, bindGroup, resByteSize };
    }

    _destroyPipelineSlot(slot) {
      slot.paramsBuf.destroy();
      slot.resBuf.destroy();
      slot.ctrBuf.destroy();
      slot.readCtr.destroy();
      slot.readRes.destroy();
    }

    _submitSlot(slot, paramsArr, offsetLo, offsetHi, workgroups, zeroCtr) {
      const device = this.device;
      paramsArr[8] = offsetLo >>> 0;
      paramsArr[9] = offsetHi >>> 0;
      device.queue.writeBuffer(slot.paramsBuf, 0, paramsArr);
      device.queue.writeBuffer(slot.ctrBuf, 0, zeroCtr);

      const encoder = device.createCommandEncoder();
      const pass = encoder.beginComputePass();
      pass.setPipeline(this.pipeline);
      pass.setBindGroup(0, slot.bindGroup);
      pass.dispatchWorkgroups(workgroups);
      pass.end();
      encoder.copyBufferToBuffer(slot.ctrBuf, 0, slot.readCtr, 0, 4);
      encoder.copyBufferToBuffer(slot.resBuf, 0, slot.readRes, 0, slot.resByteSize);
      device.queue.submit([encoder.finish()]);
    }

    async _runSingleDispatch(seedWords, offsetLo, offsetHi, mode, patCount, matchAll, cs, filterU32, workgroups) {
      const device = this.device;
      const filterBuf = device.createBuffer({
        size: Math.max(16, filterU32.byteLength),
        usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_DST,
      });
      device.queue.writeBuffer(filterBuf, 0, filterU32);

      const slot = this._createPipelineSlot(filterBuf);
      const paramsArr = new Uint32Array(16);
      paramsArr.set(seedWords, 0);
      paramsArr[10] = mode;
      paramsArr[11] = patCount;
      paramsArr[12] = matchAll;
      paramsArr[13] = cs;
      paramsArr[14] = MAX_RESULTS;
      paramsArr[15] = KEYS_PER_THREAD;

      this._submitSlot(slot, paramsArr, offsetLo, offsetHi, workgroups, new Uint32Array([0]));

      await slot.readCtr.mapAsync(GPUMapMode.READ);
      const count = Math.min(MAX_RESULTS, new Uint32Array(slot.readCtr.getMappedRange())[0]);
      slot.readCtr.unmap();

      const hits = [];
      if (count > 0) {
        await slot.readRes.mapAsync(GPUMapMode.READ);
        const view = new Uint32Array(slot.readRes.getMappedRange());
        for (let i = 0; i < count; i++) {
          const base = i * 10;
          hits.push({
            seed: view.slice(base, base + 8),
            matchIdx: view[base + 8],
          });
        }
        slot.readRes.unmap();
      }

      this._destroyPipelineSlot(slot);
      filterBuf.destroy();
      return hits;
    }

    /**
     * Measure pipelined double-buffered throughput for `passes` dispatches.
     */
    async _measurePipelinedRate(seedWords, mode, patCount, cs, filterU32, workgroups, passes) {
      const device = this.device;
      const filterBuf = device.createBuffer({
        size: Math.max(16, filterU32.byteLength),
        usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_DST,
      });
      device.queue.writeBuffer(filterBuf, 0, filterU32);

      const slots = [this._createPipelineSlot(filterBuf), this._createPipelineSlot(filterBuf)];
      const paramsArr = new Uint32Array(16);
      paramsArr.set(seedWords, 0);
      paramsArr[10] = mode;
      paramsArr[11] = patCount;
      paramsArr[12] = 0;
      paramsArr[13] = cs;
      paramsArr[14] = MAX_RESULTS;
      paramsArr[15] = KEYS_PER_THREAD;
      const zeroCtr = new Uint32Array([0]);
      const keysPerDispatch = workgroups * WORKGROUP_SIZE * KEYS_PER_THREAD;

      const t0 = performance.now();
      this._submitSlot(slots[0], paramsArr, 100000, 0, workgroups, zeroCtr);
      for (let p = 1; p < passes; p++) {
        const nextIdx = p & 1;
        const prevIdx = (p - 1) & 1;
        this._submitSlot(slots[nextIdx], paramsArr, 100000 + p * keysPerDispatch, 0, workgroups, zeroCtr);
        await slots[prevIdx].readCtr.mapAsync(GPUMapMode.READ);
        slots[prevIdx].readCtr.unmap();
      }
      const lastSlot = slots[(passes - 1) & 1];
      await lastSlot.readCtr.mapAsync(GPUMapMode.READ);
      lastSlot.readCtr.unmap();
      const dt = (performance.now() - t0) / 1000;

      this._destroyPipelineSlot(slots[0]);
      this._destroyPipelineSlot(slots[1]);
      filterBuf.destroy();

      return (passes * keysPerDispatch) / Math.max(0.005, dt);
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
      const dummyRange = new Uint32Array(16);

      // Multi-stage warmup to compile shader and boost GPU clock
      await this._runSingleDispatch(seedWords, 0, 0, 0, 1, 0, 0, dummyRange, 128);
      await this._runSingleDispatch(seedWords, 50000, 0, 0, 1, 0, 0, dummyRange, 256);

      // Auto-tune workgroups for ~50-90ms per dispatch
      let wg = 512;
      const tuneT0 = performance.now();
      await this._runSingleDispatch(seedWords, 100000, 0, 0, 1, 0, 0, dummyRange, wg);
      const tuneDt = performance.now() - tuneT0;
      if (tuneDt < 45) {
        wg = Math.min(4096, Math.max(256, Math.round((wg * 70) / Math.max(6, tuneDt))));
      } else if (tuneDt > 150) {
        wg = Math.max(64, Math.round((wg * 70) / tuneDt));
      }
      wg = Math.max(64, Math.round(wg / 64) * 64);
      this.workgroups = wg;

      // Measure sustained pipelined prefix_range throughput over 4 dispatches
      const ratePrefix = await this._measurePipelinedRate(seedWords, 0, 1, 0, dummyRange, wg, 4);

      // Measure sustained pipelined full_b58 throughput (prefix1 dictionary-style bucket lookup)
      const dummyPat = packFullB58Filter({
        caseSensitive: true,
        useBucketIndex: true,
        dictOp: 1,
        suffixModMask: null,
        patterns: [{ op: 1, text: 'ZZZZZZZZZZ' }],
      });
      const wgFull = Math.max(64, Math.round((wg * 0.75) / 64) * 64);
      const rateFull = await this._measurePipelinedRate(seedWords, 1, 1, 1, dummyPat, wgFull, 3);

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
      const filterU32 = isPrefixRange ? gpuSpec.rangeBuffer : packFullB58Filter(gpuSpec);

      const device = this.device;
      const filterBuf = device.createBuffer({
        size: Math.max(16, filterU32.byteLength),
        usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_DST,
      });
      device.queue.writeBuffer(filterBuf, 0, filterU32);

      // Double-buffered ping-pong pipeline slots: GPU executes slot B while CPU maps & checks slot A!
      const slots = [this._createPipelineSlot(filterBuf), this._createPipelineSlot(filterBuf)];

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

      const wg = isPrefixRange ? this.workgroups : Math.max(64, Math.round((this.workgroups * 0.75) / 64) * 64);
      const keysPerDispatch = wg * WORKGROUP_SIZE * KEYS_PER_THREAD;
      const zeroCtr = new Uint32Array([0]);

      let offsetLo = 0;
      let offsetHi = 0;
      let totalChecked = 0;
      this.running = true;

      const advanceOffset = () => {
        const curLo = offsetLo;
        const curHi = offsetHi;
        const nextLo = (offsetLo + keysPerDispatch) >>> 0;
        if (nextLo < offsetLo) offsetHi = (offsetHi + 1) >>> 0;
        offsetLo = nextLo;
        return [curLo, curHi];
      };

      let inFlightIdx = 0;
      let inFlightSubmitted = false;

      try {
        // Prime slot 0
        const [lo0, hi0] = advanceOffset();
        this._submitSlot(slots[0], paramsArr, lo0, hi0, wg, zeroCtr);
        inFlightIdx = 0;
        inFlightSubmitted = true;

        while (this.running) {
          const t0 = performance.now();
          const curIdx = inFlightIdx;
          const nextIdx = 1 - curIdx;

          // Submit next slot IMMEDIATELY before awaiting curIdx readback -> 0% GPU idle bubble!
          const [nLo, nHi] = advanceOffset();
          this._submitSlot(slots[nextIdx], paramsArr, nLo, nHi, wg, zeroCtr);
          inFlightIdx = nextIdx;

          const curSlot = slots[curIdx];
          await curSlot.readCtr.mapAsync(GPUMapMode.READ);
          const count = Math.min(MAX_RESULTS, new Uint32Array(curSlot.readCtr.getMappedRange())[0]);
          curSlot.readCtr.unmap();

          totalChecked += keysPerDispatch;

          if (count > 0 && this.running) {
            await curSlot.readRes.mapAsync(GPUMapMode.READ);
            const view = new Uint32Array(curSlot.readRes.getMappedRange());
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
            curSlot.readRes.unmap();
          }

          if (this.running) {
            callbacks.onProgress(keysPerDispatch, performance.now() - t0);
          }
        }

        // Cleanly drain the last in-flight slot before destroying buffers
        if (inFlightSubmitted) {
          try {
            await slots[inFlightIdx].readCtr.mapAsync(GPUMapMode.READ);
            slots[inFlightIdx].readCtr.unmap();
          } catch (_) {
            // device may already be lost
          }
        }
      } finally {
        this._destroyPipelineSlot(slots[0]);
        this._destroyPipelineSlot(slots[1]);
        filterBuf.destroy();
      }
    }

    stop() {
      this.running = false;
    }
  }

  root.AEGpuEngine = GpuEngine;
})(typeof self !== 'undefined' ? self : globalThis);
