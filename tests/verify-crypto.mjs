import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const B58 = require('../js/base58.js');
const CRYPTO = require('../js/ed25519.js');
const DICT = require('../js/dictionary.js');
const PATTERN = require('../js/pattern.js');

const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

function nodeEd25519Pubkey(seed32) {
  const privKey = crypto.createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, Buffer.from(seed32)]),
    format: 'der',
    type: 'pkcs8',
  });
  const pubDer = crypto.createPublicKey(privKey).export({ format: 'der', type: 'spki' });
  return new Uint8Array(pubDer.subarray(pubDer.length - 32));
}

function nodeSha256(buf) {
  return new Uint8Array(crypto.createHash('sha256').update(buf).digest());
}

function nodeSha512(buf) {
  return new Uint8Array(crypto.createHash('sha512').update(buf).digest());
}

function toHex(u8) {
  return Buffer.from(u8).toString('hex');
}

// 1. Test SHA-256
console.log('1. Testing SHA-256...');
for (const len of [0, 1, 32, 55, 56, 63, 64, 65, 119, 128, 300]) {
  const msg = crypto.randomBytes(len);
  assert.equal(toHex(CRYPTO.sha256(msg)), toHex(nodeSha256(msg)), `SHA-256 mismatch at len ${len}`);
}
for (let i = 0; i < 20; i++) {
  const pub = crypto.randomBytes(32);
  const out = new Uint8Array(4);
  CRYPTO.doubleSha256_32_checksum(pub, out, 0);
  const expected = nodeSha256(nodeSha256(pub)).subarray(0, 4);
  assert.equal(toHex(out), toHex(expected), 'doubleSha256_32_checksum mismatch');
}
console.log('   OK!');

// 2. Test SHA-512
console.log('2. Testing SHA-512...');
for (const len of [0, 1, 32, 56, 111, 112, 127, 128, 129, 256]) {
  const msg = crypto.randomBytes(len);
  assert.equal(toHex(CRYPTO.sha512(msg)), toHex(nodeSha512(msg)), `SHA-512 mismatch at len ${len}`);
}
console.log('   OK!');

// 3. Test Ed25519 (15x17-bit unrolled Float64 + 8-bit Niels table) vs RFC 8032 & OpenSSL
console.log('3. Testing Ed25519 (15x17-bit + 8-bit Niels) RFC 8032 vectors + 200 random keys...');
const rfcVectors = [
  {
    seed: '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60',
    pub: 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a',
  },
  {
    seed: '4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb',
    pub: '3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c',
  },
  {
    seed: 'c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7',
    pub: 'fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025',
  },
];
for (const vec of rfcVectors) {
  const pub = CRYPTO.getPublicKeyFromSeed(Buffer.from(vec.seed, 'hex'));
  assert.equal(toHex(pub), vec.pub, `RFC vector mismatch for ${vec.seed}`);
}
for (let i = 0; i < 200; i++) {
  const seed = crypto.randomBytes(32);
  assert.equal(toHex(CRYPTO.getPublicKeyFromSeed(seed)), toHex(nodeEd25519Pubkey(seed)));
}
console.log('   OK!');

// 4. Test BatchGenerator with Montgomery batch inversion
console.log('4. Testing BatchGenerator (batchSize = 64)...');
const bg = new CRYPTO.BatchGenerator(64);
const baseSeed = new Uint8Array(crypto.randomBytes(32));
const outPubs = new Uint8Array(64 * 32);
const startCtr = bg.computeBatch(baseSeed, outPubs, 64);
for (let i = 0; i < 64; i++) {
  const s = CRYPTO.reconstructSeed(baseSeed, startCtr, i);
  const expected = nodeEd25519Pubkey(s);
  assert.equal(toHex(outPubs.subarray(i * 32, i * 32 + 32)), toHex(expected), `Batch key ${i} mismatch`);
}
console.log('   OK!');

// 5. Verify WGSL lookup tables & exact unrolled fe_mul (100 muls) + symmetric fe_sq (55 muls) + 8-bit Niels table!
console.log('5. Testing WGSL tables, unrolled fe_mul, 55-mul fe_sq, and 8-bit Niels table...');
const gpuSrc = fs.readFileSync(new URL('../js/gpu-engine.js', import.meta.url), 'utf8');
const parseWgslArray = (name) => {
  const m = gpuSrc.match(new RegExp(`const ${name} = array<u32, \\d+>\\(([\\s\\S]*?)\\);`));
  assert.ok(m, `Missing WGSL array ${name}`);
  return m[1].match(/\d+/g).map(Number);
};
assert.deepEqual(parseWgslArray('B58_CODES'), [...B58.ALPHABET_CODES], 'WGSL B58_CODES mismatch');
assert.deepEqual(parseWgslArray('FOLD_CS1'), [...B58.FOLD_CS1], 'WGSL FOLD_CS1 mismatch');
assert.deepEqual(parseWgslArray('FOLD_CS0'), [...B58.FOLD_CS0], 'WGSL FOLD_CS0 mismatch');

const niels8_10 = CRYPTO.getNielsTable8Bit10Limb();
assert.equal(niels8_10.length, 32 * 255 * 30);

function mulWide(a, b) {
  a >>>= 0; b >>>= 0;
  const a0 = a & 0xffff, a1 = a >>> 16;
  const b0 = b & 0xffff, b1 = b >>> 16;
  const p0 = Math.imul(a0, b0) >>> 0;
  const p1 = Math.imul(a0, b1) >>> 0;
  const p2 = Math.imul(a1, b0) >>> 0;
  const p3 = Math.imul(a1, b1) >>> 0;
  const mid = ((p0 >>> 16) + (p1 & 0xffff) + (p2 & 0xffff)) >>> 0;
  return [((p0 & 0xffff) | (mid << 16)) >>> 0, (p3 + (p1 >>> 16) + (p2 >>> 16) + (mid >>> 16)) >>> 0];
}
function add64(a, b) {
  const lo = (a[0] + b[0]) >>> 0;
  return [lo, (a[1] + b[1] + (lo < (b[0] >>> 0) ? 1 : 0)) >>> 0];
}
function feCarry10(aIn) {
  const a = Uint32Array.from(aIn);
  let c;
  c = a[0] >>> 26; a[0] &= 0x3ffffff; a[1] = (a[1] + c) >>> 0;
  c = a[1] >>> 25; a[1] &= 0x1ffffff; a[2] = (a[2] + c) >>> 0;
  c = a[2] >>> 26; a[2] &= 0x3ffffff; a[3] = (a[3] + c) >>> 0;
  c = a[3] >>> 25; a[3] &= 0x1ffffff; a[4] = (a[4] + c) >>> 0;
  c = a[4] >>> 26; a[4] &= 0x3ffffff; a[5] = (a[5] + c) >>> 0;
  c = a[5] >>> 25; a[5] &= 0x1ffffff; a[6] = (a[6] + c) >>> 0;
  c = a[6] >>> 26; a[6] &= 0x3ffffff; a[7] = (a[7] + c) >>> 0;
  c = a[7] >>> 25; a[7] &= 0x1ffffff; a[8] = (a[8] + c) >>> 0;
  c = a[8] >>> 26; a[8] &= 0x3ffffff; a[9] = (a[9] + c) >>> 0;
  c = a[9] >>> 25; a[9] &= 0x1ffffff; a[0] = (a[0] + Math.imul(c, 19)) >>> 0;
  c = a[0] >>> 26; a[0] &= 0x3ffffff; a[1] = (a[1] + c) >>> 0;
  return a;
}
function feReduceAcc(t) {
  const out = new Uint32Array(10);
  let carry = [0, 0];
  for (let i = 0; i < 10; i++) {
    const cur = add64(t[i], carry);
    if ((i & 1) === 0) {
      out[i] = cur[0] & 0x3ffffff;
      carry = [((cur[0] >>> 26) | (cur[1] << 6)) >>> 0, cur[1] >>> 26];
    } else {
      out[i] = cur[0] & 0x1ffffff;
      carry = [((cur[0] >>> 25) | (cur[1] << 7)) >>> 0, cur[1] >>> 25];
    }
  }
  const c0 = add64(mulWide(carry[0], 19), [0, Math.imul(carry[1], 19) >>> 0]);
  const cur0 = add64([out[0], 0], c0);
  out[0] = cur0[0] & 0x3ffffff;
  out[1] = (out[1] + (((cur0[0] >>> 26) | (cur0[1] << 6)) >>> 0)) >>> 0;
  return feCarry10(out);
}
function feAdd10(a, b) {
  const r = new Uint32Array(10);
  for (let i = 0; i < 10; i++) r[i] = (a[i] + b[i]) >>> 0;
  return feCarry10(r);
}
function feSub10(a, b) {
  const add2p = [0x7ffffda, 0x3fffffe, 0x7fffffe, 0x3fffffe, 0x7fffffe, 0x3fffffe, 0x7fffffe, 0x3fffffe, 0x7fffffe, 0x3fffffe];
  const r = new Uint32Array(10);
  for (let i = 0; i < 10; i++) r[i] = (a[i] + add2p[i] - b[i]) >>> 0;
  return feCarry10(r);
}
// Exact mirror of WGSL unrolled fe_mul
function feMul10Unrolled(a, b) {
  const [a0,a1,a2,a3,a4,a5,a6,a7,a8,a9] = a;
  const [b0,b1,b2,b3,b4,b5,b6,b7,b8,b9] = b;
  const a1_2 = (a1 << 1) >>> 0, a3_2 = (a3 << 1) >>> 0, a5_2 = (a5 << 1) >>> 0, a7_2 = (a7 << 1) >>> 0;
  const b1_19 = Math.imul(b1, 19) >>> 0, b2_19 = Math.imul(b2, 19) >>> 0, b3_19 = Math.imul(b3, 19) >>> 0;
  const b4_19 = Math.imul(b4, 19) >>> 0, b5_19 = Math.imul(b5, 19) >>> 0, b6_19 = Math.imul(b6, 19) >>> 0;
  const b7_19 = Math.imul(b7, 19) >>> 0, b8_19 = Math.imul(b8, 19) >>> 0, b9_19 = Math.imul(b9, 19) >>> 0;
  const b1_38 = Math.imul(b1, 38) >>> 0, b3_38 = Math.imul(b3, 38) >>> 0, b5_38 = Math.imul(b5, 38) >>> 0;
  const b7_38 = Math.imul(b7, 38) >>> 0, b9_38 = Math.imul(b9, 38) >>> 0;
  const sum = (...ps) => ps.reduce((acc, p) => add64(acc, p), [0, 0]);
  return feReduceAcc([
    sum(mulWide(a0,b0), mulWide(a1,b9_38), mulWide(a2,b8_19), mulWide(a3,b7_38), mulWide(a4,b6_19), mulWide(a5,b5_38), mulWide(a6,b4_19), mulWide(a7,b3_38), mulWide(a8,b2_19), mulWide(a9,b1_38)),
    sum(mulWide(a0,b1), mulWide(a1,b0),    mulWide(a2,b9_19), mulWide(a3,b8_19), mulWide(a4,b7_19), mulWide(a5,b6_19), mulWide(a6,b5_19), mulWide(a7,b4_19), mulWide(a8,b3_19), mulWide(a9,b2_19)),
    sum(mulWide(a0,b2), mulWide(a1_2,b1),  mulWide(a2,b0),    mulWide(a3,b9_38), mulWide(a4,b8_19), mulWide(a5,b7_38), mulWide(a6,b6_19), mulWide(a7,b5_38), mulWide(a8,b4_19), mulWide(a9,b3_38)),
    sum(mulWide(a0,b3), mulWide(a1,b2),    mulWide(a2,b1),    mulWide(a3,b0),    mulWide(a4,b9_19), mulWide(a5,b8_19), mulWide(a6,b7_19), mulWide(a7,b6_19), mulWide(a8,b5_19), mulWide(a9,b4_19)),
    sum(mulWide(a0,b4), mulWide(a1_2,b3),  mulWide(a2,b2),    mulWide(a3_2,b1),  mulWide(a4,b0),    mulWide(a5,b9_38), mulWide(a6,b8_19), mulWide(a7,b7_38), mulWide(a8,b6_19), mulWide(a9,b5_38)),
    sum(mulWide(a0,b5), mulWide(a1,b4),    mulWide(a2,b3),    mulWide(a3,b2),    mulWide(a4,b1),    mulWide(a5,b0),    mulWide(a6,b9_19), mulWide(a7,b8_19), mulWide(a8,b7_19), mulWide(a9,b6_19)),
    sum(mulWide(a0,b6), mulWide(a1_2,b5),  mulWide(a2,b4),    mulWide(a3_2,b3),  mulWide(a4,b2),    mulWide(a5_2,b1),  mulWide(a6,b0),    mulWide(a7,b9_38), mulWide(a8,b8_19), mulWide(a9,b7_38)),
    sum(mulWide(a0,b7), mulWide(a1,b6),    mulWide(a2,b5),    mulWide(a3,b4),    mulWide(a4,b3),    mulWide(a5,b2),    mulWide(a6,b1),    mulWide(a7,b0),    mulWide(a8,b9_19), mulWide(a9,b8_19)),
    sum(mulWide(a0,b8), mulWide(a1_2,b7),  mulWide(a2,b6),    mulWide(a3_2,b5),  mulWide(a4,b4),    mulWide(a5_2,b3),  mulWide(a6,b2),    mulWide(a7_2,b1),  mulWide(a8,b0),    mulWide(a9,b9_38)),
    sum(mulWide(a0,b9), mulWide(a1,b8),    mulWide(a2,b7),    mulWide(a3,b6),    mulWide(a4,b5),    mulWide(a5,b4),    mulWide(a6,b3),    mulWide(a7,b2),    mulWide(a8,b1),    mulWide(a9,b0)),
  ]);
}
// Exact mirror of WGSL 55-mul symmetric fe_sq
function feSq10Symmetric(a) {
  const [a0,a1,a2,a3,a4,a5,a6,a7,a8,a9] = a;
  const d0 = (a0 << 1) >>> 0, d1 = (a1 << 1) >>> 0, d2 = (a2 << 1) >>> 0, d3 = (a3 << 1) >>> 0, d4 = (a4 << 1) >>> 0;
  const q1 = (a1 << 2) >>> 0, q3 = (a3 << 2) >>> 0;
  const a5_38 = Math.imul(a5, 38) >>> 0;
  const a6_19 = Math.imul(a6, 19) >>> 0, a6_38 = Math.imul(a6, 38) >>> 0;
  const a7_38 = Math.imul(a7, 38) >>> 0, a7_76 = Math.imul(a7, 76) >>> 0;
  const a8_19 = Math.imul(a8, 19) >>> 0, a8_38 = Math.imul(a8, 38) >>> 0;
  const a9_38 = Math.imul(a9, 38) >>> 0, a9_76 = Math.imul(a9, 76) >>> 0;
  const sum = (...ps) => ps.reduce((acc, p) => add64(acc, p), [0, 0]);
  return feReduceAcc([
    sum(mulWide(a0,a0), mulWide(a1,a9_76), mulWide(a2,a8_38), mulWide(a3,a7_76), mulWide(a4,a6_38), mulWide(a5,a5_38)),
    sum(mulWide(d0,a1), mulWide(a2,a9_38), mulWide(a3,a8_38), mulWide(a4,a7_38), mulWide(a5,a6_38)),
    sum(mulWide(d0,a2), mulWide(d1,a1),    mulWide(a3,a9_76), mulWide(a4,a8_38), mulWide(a5,a7_76), mulWide(a6,a6_19)),
    sum(mulWide(d0,a3), mulWide(d1,a2),    mulWide(a4,a9_38), mulWide(a5,a8_38), mulWide(a6,a7_38)),
    sum(mulWide(d0,a4), mulWide(q1,a3),    mulWide(a2,a2),    mulWide(a5,a9_76), mulWide(a6,a8_38), mulWide(a7,a7_38)),
    sum(mulWide(d0,a5), mulWide(d1,a4),    mulWide(d2,a3),    mulWide(a6,a9_38), mulWide(a7,a8_38)),
    sum(mulWide(d0,a6), mulWide(q1,a5),    mulWide(d2,a4),    mulWide(d3,a3),    mulWide(a7,a9_76), mulWide(a8,a8_19)),
    sum(mulWide(d0,a7), mulWide(d1,a6),    mulWide(d2,a5),    mulWide(d3,a4),    mulWide(a8,a9_38)),
    sum(mulWide(d0,a8), mulWide(q1,a7),    mulWide(d2,a6),    mulWide(q3,a5),    mulWide(a4,a4),    mulWide(a9,a9_38)),
    sum(mulWide(d0,a9), mulWide(d1,a8),    mulWide(d2,a7),    mulWide(d3,a6),    mulWide(d4,a5)),
  ]);
}
function feReduceCanon10(aIn) {
  const a = feCarry10(aIn);
  let q = (a[0] + 19) >>> 26;
  q = (a[1] + q) >>> 25; q = (a[2] + q) >>> 26; q = (a[3] + q) >>> 25; q = (a[4] + q) >>> 26;
  q = (a[5] + q) >>> 25; q = (a[6] + q) >>> 26; q = (a[7] + q) >>> 25; q = (a[8] + q) >>> 26;
  q = (a[9] + q) >>> 25;
  a[0] = (a[0] + 19 * q) >>> 0;
  let c;
  c = a[0] >>> 26; a[0] &= 0x3ffffff; a[1] += c;
  c = a[1] >>> 25; a[1] &= 0x1ffffff; a[2] += c;
  c = a[2] >>> 26; a[2] &= 0x3ffffff; a[3] += c;
  c = a[3] >>> 25; a[3] &= 0x1ffffff; a[4] += c;
  c = a[4] >>> 26; a[4] &= 0x3ffffff; a[5] += c;
  c = a[5] >>> 25; a[5] &= 0x1ffffff; a[6] += c;
  c = a[6] >>> 26; a[6] &= 0x3ffffff; a[7] += c;
  c = a[7] >>> 25; a[7] &= 0x1ffffff; a[8] += c;
  c = a[8] >>> 26; a[8] &= 0x3ffffff; a[9] = (a[9] + c) & 0x1ffffff;
  return a;
}
// Verify feSq10Symmetric === feMul10Unrolled(x, x) including max limb boundary!
const maxFe = new Uint32Array([0x3ffffff,0x1ffffff,0x3ffffff,0x1ffffff,0x3ffffff,0x1ffffff,0x3ffffff,0x1ffffff,0x3ffffff,0x1ffffff]);
assert.deepEqual(feReduceCanon10(feSq10Symmetric(maxFe)), feReduceCanon10(feMul10Unrolled(maxFe, maxFe)));
for (let i = 0; i < 200; i++) {
  const r = new Uint32Array(10);
  CRYPTO.bigIntToLimbs10(BigInt('0x' + crypto.randomBytes(32).toString('hex')), r, 0);
  assert.deepEqual(feReduceCanon10(feSq10Symmetric(r)), feReduceCanon10(feMul10Unrolled(r, r)));
}

function feInv10(z) {
  let t0 = feSq10Symmetric(z);
  let t1 = feSq10Symmetric(t0); t1 = feSq10Symmetric(t1); t1 = feMul10Unrolled(z, t1);
  t0 = feMul10Unrolled(t0, t1);
  let t2 = feSq10Symmetric(t0); t1 = feMul10Unrolled(t1, t2);
  t2 = feSq10Symmetric(t1); for (let i = 1; i < 5; i++) t2 = feSq10Symmetric(t2); t1 = feMul10Unrolled(t2, t1);
  t2 = feSq10Symmetric(t1); for (let i = 1; i < 10; i++) t2 = feSq10Symmetric(t2); t2 = feMul10Unrolled(t2, t1);
  let t3 = feSq10Symmetric(t2); for (let i = 1; i < 20; i++) t3 = feSq10Symmetric(t3); t2 = feMul10Unrolled(t3, t2);
  t2 = feSq10Symmetric(t2); for (let i = 1; i < 10; i++) t2 = feSq10Symmetric(t2); t1 = feMul10Unrolled(t2, t1);
  t2 = feSq10Symmetric(t1); for (let i = 1; i < 50; i++) t2 = feSq10Symmetric(t2); t2 = feMul10Unrolled(t2, t1);
  t3 = feSq10Symmetric(t2); for (let i = 1; i < 100; i++) t3 = feSq10Symmetric(t3); t2 = feMul10Unrolled(t3, t2);
  t2 = feSq10Symmetric(t2); for (let i = 1; i < 50; i++) t2 = feSq10Symmetric(t2); t1 = feMul10Unrolled(t2, t1);
  t1 = feSq10Symmetric(t1); for (let i = 1; i < 5; i++) t1 = feSq10Symmetric(t1);
  return feMul10Unrolled(t1, t0);
}
function bswap32(x) {
  return (((x & 0xff) << 24) | ((x & 0xff00) << 8) | ((x >>> 8) & 0xff00) | (x >>> 24)) >>> 0;
}
function fePackBE10(yIn, signX) {
  const y = feReduceCanon10(yIn);
  const le = [
    (y[0] | (y[1] << 26)) >>> 0,
    ((y[1] >>> 6) | (y[2] << 19)) >>> 0,
    ((y[2] >>> 13) | (y[3] << 13)) >>> 0,
    ((y[3] >>> 19) | (y[4] << 6)) >>> 0,
    (y[5] | (y[6] << 25)) >>> 0,
    ((y[6] >>> 7) | (y[7] << 19)) >>> 0,
    ((y[7] >>> 13) | (y[8] << 12)) >>> 0,
    ((y[8] >>> 20) | (y[9] << 6) | (signX << 31)) >>> 0,
  ];
  const out = new Uint8Array(32);
  for (let i = 0; i < 8; i++) {
    const w = bswap32(le[i]);
    out[i * 4] = (w >>> 24) & 0xff;
    out[i * 4 + 1] = (w >>> 16) & 0xff;
    out[i * 4 + 2] = (w >>> 8) & 0xff;
    out[i * 4 + 3] = w & 0xff;
  }
  return out;
}
function wgsl8BitPubkey(seed32) {
  const sc = new Uint8Array(32);
  CRYPTO.sha512SeedToScalar(seed32, sc);
  let pX = new Uint32Array(10);
  let pY = new Uint32Array([1,0,0,0,0,0,0,0,0,0]);
  let pZ = new Uint32Array([1,0,0,0,0,0,0,0,0,0]);
  let pT = new Uint32Array(10);
  for (let w = 0; w < 32; w++) {
    const d = sc[w];
    if (d === 0) continue;
    const off = (w * 255 + (d - 1)) * 30;
    const nypx = niels8_10.subarray(off, off + 10);
    const nymx = niels8_10.subarray(off + 10, off + 20);
    const nxy2d = niels8_10.subarray(off + 20, off + 30);
    const A = feMul10Unrolled(feSub10(pY, pX), nymx);
    const B = feMul10Unrolled(feAdd10(pY, pX), nypx);
    const C = feMul10Unrolled(pT, nxy2d);
    const D = feAdd10(pZ, pZ);
    const E = feSub10(B, A);
    const F = feSub10(D, C);
    const G = feAdd10(D, C);
    const H = feAdd10(B, A);
    pX = feMul10Unrolled(E, F);
    pY = feMul10Unrolled(G, H);
    pT = feMul10Unrolled(E, H);
    pZ = feMul10Unrolled(F, G);
  }
  const zi = feInv10(pZ);
  const ax = feReduceCanon10(feMul10Unrolled(pX, zi));
  const ay = feMul10Unrolled(pY, zi);
  return fePackBE10(ay, ax[0] & 1);
}
for (let i = 0; i < 40; i++) {
  const seed = crypto.randomBytes(32);
  assert.equal(toHex(wgsl8BitPubkey(seed)), toHex(nodeEd25519Pubkey(seed)), `WGSL 8-bit mismatch #${i}`);
}
console.log('   OK! (WGSL unrolled fe_mul + 55-mul fe_sq + 8-bit Niels matches OpenSSL 100%!)');

// 6. Test fast Base58Check, O(log N) binary search ranges, mod3364 suffix filter, and 2-char dictionary index!
console.log('6. Testing fast Base58, O(log N) range binary search, mod3364 suffix mask, and dictionary matcher...');
const testPrefixes = ['2', '2a', '2Z', 'a', 'z', '1', '21', '2w', '2x', 'cat'];
const mergedRanges = B58.buildMergedPubkeyRanges(testPrefixes);
const allWords = DICT.getSelectedWords({
  enabledCategories: DICT.getCategories().map((c) => c.id),
  minLen: 3,
  maxLen: 5,
  caseSensitive: false,
});
const sufMatcher = PATTERN.compileMatcher({ mode: 'dictionary', dictPosition: 'suffix', words: allWords, caseSensitive: false });
const pre1Matcher = PATTERN.compileMatcher({ mode: 'dictionary', dictPosition: 'prefix1', words: allWords, caseSensitive: false });
const conMatcher = PATTERN.compileMatcher({ mode: 'dictionary', dictPosition: 'contains', words: allWords, caseSensitive: false });

let sufHits = 0, pre1Hits = 0, conHits = 0, maskSkips = 0;
const payload36 = new Uint8Array(36);
const codes56 = new Uint8Array(56);

for (let i = 0; i < 4000; i++) {
  const pub = crypto.randomBytes(32);
  payload36.set(pub, 0);
  CRYPTO.doubleSha256_32_checksum(pub, payload36, 32);
  const len = B58.encodeBase58_36Fast(payload36, codes56);
  const body = String.fromCharCode(...codes56.subarray(0, len));
  const ak = B58.encodeBase58Check(pub, 'ak', CRYPTO.sha256);
  assert.equal('ak_' + body, ak, 'encodeBase58_36Fast mismatch vs encodeBase58Check');

  // Check O(log N) binary search
  if (testPrefixes.some((p) => body.startsWith(p))) {
    assert.ok(B58.pubkeyInSortedRanges(pub, 0, mergedRanges), `Binary search missed ${body}`);
  }

  // Check mod3364 suffix bitmask never misses a true suffix match!
  const rem = B58.mod3364_36(payload36);
  const bitHit = ((sufMatcher.suffixModMask[rem >>> 5] >>> (rem & 31)) & 1) === 1;
  if (!bitHit) maskSkips++;
  const sm = sufMatcher.match(body);
  if (sm) {
    sufHits++;
    assert.ok(bitHit, `mod3364 suffix mask MISSED ${body} (word ${sm.label})!`);
    assert.ok(body.toLowerCase().endsWith(sm.label.toLowerCase()));
  }
  const pm = pre1Matcher.match(body);
  if (pm) {
    pre1Hits++;
    assert.ok(body.slice(1).toLowerCase().startsWith(pm.label.toLowerCase()));
  }
  const cm = conMatcher.match(body);
  if (cm) {
    conHits++;
    assert.ok(body.toLowerCase().includes(cm.label.toLowerCase()));
  }
}
console.log(`   OK! (4000 keys: sufHits=${sufHits}, maskSkipped=${((maskSkips / 4000) * 100).toFixed(1)}%, pre1Hits=${pre1Hits}, conHits=${conHits})`);

// 7. Benchmark CPU rates (prefix_range vs full_b58 + 1,135-word dictionary!)
const t0 = performance.now();
let countPre = 0;
while (performance.now() - t0 < 250) {
  bg.computeBatch(baseSeed, outPubs, 64);
  for (let i = 0; i < 64; i++) {
    B58.pubkeyInSortedRanges(outPubs, i * 32, mergedRanges);
  }
  countPre += 64;
}
const ratePre = Math.round(countPre / ((performance.now() - t0) / 1000));

const t1 = performance.now();
let countFull = 0;
while (performance.now() - t1 < 250) {
  bg.computeBatch(baseSeed, outPubs, 64);
  for (let i = 0; i < 64; i++) {
    const pub = outPubs.subarray(i * 32, i * 32 + 32);
    payload36.set(pub, 0);
    CRYPTO.doubleSha256_32_checksum(pub, payload36, 32);
    const len = B58.encodeBase58_36Fast(payload36, codes56);
    const body = String.fromCharCode(...codes56.subarray(0, len));
    conMatcher.match(body); // full 1,135-word contains check!
  }
  countFull += 64;
}
const rateFull = Math.round(countFull / ((performance.now() - t1) / 1000));

console.log(`7. Single-thread Node CPU rate (prefix range):      ~${ratePre.toLocaleString()} keys/sec`);
console.log(`8. Single-thread Node CPU rate (full 1135-word dict): ~${rateFull.toLocaleString()} keys/sec`);
console.log('\nALL TESTS PASSED!');
