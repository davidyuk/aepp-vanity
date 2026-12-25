import assert from 'node:assert/strict';
import crypto from 'node:crypto';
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

// 3. Test Ed25519 RFC 8032 test vectors #1, #2, #3
console.log('3. Testing Ed25519 RFC 8032 vectors + 100 random keys...');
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
for (let i = 0; i < 100; i++) {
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

// 5. Test WGSL 10-limb GF(2^255-19) arithmetic semantics line-for-line!
console.log('5. Testing exact WGSL 10-limb GF(2^255-19) + Niels table + packing...');
const niels10 = CRYPTO.getNielsTable10Limb();
function mulWide(a, b) {
  a >>>= 0; b >>>= 0;
  const a0 = a & 0xffff, a1 = a >>> 16;
  const b0 = b & 0xffff, b1 = b >>> 16;
  const p0 = Math.imul(a0, b0) >>> 0;
  const p1 = Math.imul(a0, b1) >>> 0;
  const p2 = Math.imul(a1, b0) >>> 0;
  const p3 = Math.imul(a1, b1) >>> 0;
  const mid = ((p0 >>> 16) + (p1 & 0xffff) + (p2 & 0xffff)) >>> 0;
  const lo = ((p0 & 0xffff) | (mid << 16)) >>> 0;
  const hi = (p3 + (p1 >>> 16) + (p2 >>> 16) + (mid >>> 16)) >>> 0;
  return [lo, hi];
}
function add64LH(a, b) {
  const lo = (a[0] + b[0]) >>> 0;
  const c = lo < (b[0] >>> 0) ? 1 : 0;
  const hi = (a[1] + b[1] + c) >>> 0;
  return [lo, hi];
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
function feMul10(a, b) {
  const t = Array.from({ length: 10 }, () => [0, 0]);
  for (let i = 0; i < 10; i++) {
    const ai = a[i];
    const iOdd = (i & 1) === 1;
    for (let j = 0; j < 10; j++) {
      const s = i + j;
      const two = (iOdd && (j & 1) === 1) ? 2 : 1;
      const k = s >= 10 ? s - 10 : s;
      const fac = s >= 10 ? two * 19 : two;
      const p = mulWide(ai, Math.imul(b[j], fac) >>> 0);
      t[k] = add64LH(t[k], p);
    }
  }
  const out = new Uint32Array(10);
  let carry = [0, 0];
  for (let i = 0; i < 10; i++) {
    const cur = add64LH(t[i], carry);
    if ((i & 1) === 0) {
      out[i] = cur[0] & 0x3ffffff;
      carry = [((cur[0] >>> 26) | (cur[1] << 6)) >>> 0, cur[1] >>> 26];
    } else {
      out[i] = cur[0] & 0x1ffffff;
      carry = [((cur[0] >>> 25) | (cur[1] << 7)) >>> 0, cur[1] >>> 25];
    }
  }
  const c0 = add64LH(mulWide(carry[0], 19), [0, Math.imul(carry[1], 19) >>> 0]);
  const cur0 = add64LH([out[0], 0], c0);
  out[0] = cur0[0] & 0x3ffffff;
  const c1 = ((cur0[0] >>> 26) | (cur0[1] << 6)) >>> 0;
  out[1] = (out[1] + c1) >>> 0;
  return feCarry10(out);
}
function feSq10(a) { return feMul10(a, a); }
function feInv10(z) {
  let t0 = feSq10(z);
  let t1 = feSq10(t0); t1 = feSq10(t1); t1 = feMul10(z, t1);
  t0 = feMul10(t0, t1);
  let t2 = feSq10(t0); t1 = feMul10(t1, t2);
  t2 = feSq10(t1); for (let i = 1; i < 5; i++) t2 = feSq10(t2); t1 = feMul10(t2, t1);
  t2 = feSq10(t1); for (let i = 1; i < 10; i++) t2 = feSq10(t2); t2 = feMul10(t2, t1);
  let t3 = feSq10(t2); for (let i = 1; i < 20; i++) t3 = feSq10(t3); t2 = feMul10(t3, t2);
  t2 = feSq10(t2); for (let i = 1; i < 10; i++) t2 = feSq10(t2); t1 = feMul10(t2, t1);
  t2 = feSq10(t1); for (let i = 1; i < 50; i++) t2 = feSq10(t2); t2 = feMul10(t2, t1);
  t3 = feSq10(t2); for (let i = 1; i < 100; i++) t3 = feSq10(t3); t2 = feMul10(t3, t2);
  t2 = feSq10(t2); for (let i = 1; i < 50; i++) t2 = feSq10(t2); t1 = feMul10(t2, t1);
  t1 = feSq10(t1); for (let i = 1; i < 5; i++) t1 = feSq10(t1);
  return feMul10(t1, t0);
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
  c = a[8] >>> 26; a[8] &= 0x3ffffff; a[9] += c;
  a[9] &= 0x1ffffff;
  return a;
}
function bswap32(x) {
  return (((x & 0xff) << 24) | ((x & 0xff00) << 8) | ((x >>> 8) & 0xff00) | (x >>> 24)) >>> 0;
}
function fePackBE10(yIn, signX) {
  const y = feReduceCanon10(yIn);
  const le = new Uint32Array(8);
  le[0] = (y[0] | (y[1] << 26)) >>> 0;
  le[1] = ((y[1] >>> 6) | (y[2] << 19)) >>> 0;
  le[2] = ((y[2] >>> 13) | (y[3] << 13)) >>> 0;
  le[3] = ((y[3] >>> 19) | (y[4] << 6)) >>> 0;
  le[4] = (y[5] | (y[6] << 25)) >>> 0;
  le[5] = ((y[6] >>> 7) | (y[7] << 19)) >>> 0;
  le[6] = ((y[7] >>> 13) | (y[8] << 12)) >>> 0;
  le[7] = ((y[8] >>> 20) | (y[9] << 6) | (signX << 31)) >>> 0;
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
function wgslPubkey(seed32) {
  const sc = new Uint8Array(32);
  CRYPTO.sha512SeedToScalar(seed32, sc);
  let pX = new Uint32Array(10);
  let pY = new Uint32Array([1,0,0,0,0,0,0,0,0,0]);
  let pZ = new Uint32Array([1,0,0,0,0,0,0,0,0,0]);
  let pT = new Uint32Array(10);
  for (let w = 0; w < 64; w++) {
    const d = (w & 1) === 0 ? (sc[w >> 1] & 0xf) : ((sc[w >> 1] >>> 4) & 0xf);
    if (d === 0) continue;
    const off = (w * 15 + (d - 1)) * 30;
    const nypx = niels10.subarray(off, off + 10);
    const nymx = niels10.subarray(off + 10, off + 20);
    const nxy2d = niels10.subarray(off + 20, off + 30);
    const A = feMul10(feSub10(pY, pX), nymx);
    const B = feMul10(feAdd10(pY, pX), nypx);
    const C = feMul10(pT, nxy2d);
    const D = feAdd10(pZ, pZ);
    const E = feSub10(B, A);
    const F = feSub10(D, C);
    const G = feAdd10(D, C);
    const H = feAdd10(B, A);
    pX = feMul10(E, F);
    pY = feMul10(G, H);
    pT = feMul10(E, H);
    pZ = feMul10(F, G);
  }
  const zi = feInv10(pZ);
  const ax = feReduceCanon10(feMul10(pX, zi));
  const ay = feMul10(pY, zi);
  return fePackBE10(ay, ax[0] & 1);
}
for (let i = 0; i < 20; i++) {
  const seed = crypto.randomBytes(32);
  assert.equal(toHex(wgslPubkey(seed)), toHex(nodeEd25519Pubkey(seed)), `WGSL 10-limb mismatch #${i}`);
}
console.log('   OK! (WGSL 10-limb unsigned GF(2^255-19) matches Node OpenSSL Ed25519 100%!)');

// 6. Test Base58Check encoding/decoding & ak_/sk_ lengths
console.log('6. Testing Base58Check ak_/sk_ roundtrip & prefix ranges...');
for (let i = 0; i < 200; i++) {
  const seed = crypto.randomBytes(32);
  const pub = nodeEd25519Pubkey(seed);
  const ak = B58.encodeBase58Check(pub, 'ak', CRYPTO.sha256);
  const sk = B58.encodeBase58Check(seed, 'sk', CRYPTO.sha256);
  assert.ok(ak.startsWith('ak_'));
  assert.ok(sk.startsWith('sk_'));
  assert.equal(toHex(B58.decodeBase58Check(ak, 'ak', CRYPTO.sha256).payload), toHex(pub));
  assert.equal(toHex(B58.decodeBase58Check(sk, 'sk', CRYPTO.sha256).payload), toHex(seed));
}
// Verify exact pubkey range filter never misses any match!
const testPrefixes = ['2', '2a', '2Z', 'a', 'z', '1', '21', '2w', '2x', 'cat'];
const rangeMap = new Map(testPrefixes.map((p) => [p, B58.prefixToPubkeyRanges(p)]));
for (let i = 0; i < 5000; i++) {
  const pub = crypto.randomBytes(32);
  const ak = B58.encodeBase58Check(pub, 'ak', CRYPTO.sha256);
  const body = ak.slice(3);
  for (const p of testPrefixes) {
    if (body.startsWith(p)) {
      const ranges = rangeMap.get(p);
      assert.ok(ranges.some((r) => B58.pubkeyInRange(pub, r)), `Range filter MISSED ${body} for prefix ${p}!`);
    }
  }
}
console.log('   OK!');

// 7. Test dictionary & probability estimator
console.log('7. Testing dictionary & exact probabilities...');
const cats = DICT.getCategories();
const nsfw = cats.find((c) => c.id === 'nsfw');
assert.ok(nsfw && nsfw.words.length >= 40, 'NSFW dictionary populated');
assert.ok(Math.abs(B58.exactPrefixProbability('2') - 0.49443) < 0.0002, 'Exact P(starts with 2)');
assert.ok(Math.abs(B58.exactPrefixProbability('a') - 0.00887) < 0.0002, 'Exact P(starts with a)');
assert.ok(B58.exactPrefixProbability('2') > B58.exactPrefixProbability('a') * 50);

const analysis = PATTERN.analyzeConfig({ mode: 'parts', prefix: '2cat', caseSensitive: false });
assert.ok(analysis.valid && analysis.probability > 0 && analysis.canUseGpu);
const badAnalysis = PATTERN.analyzeConfig({ mode: 'parts', prefix: '20OI', caseSensitive: true });
assert.ok(!badAnalysis.valid && badAnalysis.errors.length > 0);
console.log('   OK!');

// 8. Quick CPU throughput check
const t0 = Date.now();
let count = 0;
while (Date.now() - t0 < 250) {
  bg.computeBatch(baseSeed, outPubs, 64);
  count += 64;
}
const rate = Math.round(count / ((Date.now() - t0) / 1000));
console.log(`8. Single-thread Node CPU rate (Ed25519 batch=64): ~${rate.toLocaleString()} keys/sec`);
console.log('\nALL TESTS PASSED!');
