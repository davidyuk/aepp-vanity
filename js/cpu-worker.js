/**
 * High-speed Web Worker for CPU æternity vanity address generation.
 * Uses:
 * - 15 x 17-bit unrolled Float64 Ed25519 + 8-bit fixed-base Niels table (32 additions/key)
 * - Montgomery batch inversion (batchSize = 64 => 1 modular inverse per 64 keys!)
 * - O(log N) binary search over 256-bit pubkey ranges (skips SHA-256 & Base58!)
 * - 9-step mod-3364 (58^2) suffix bitmask filter (skips Base58 encoding on 95-99.97% of keys!)
 * - Radix-58^4 (11,316,496) zero-allocation 36-byte Base58 encoder
 */
importScripts('base58.js', 'ed25519.js', 'pattern.js');

const B58 = self.AEBase58;
const CRYPTO = self.AECrypto;
const PATTERN = self.AEPattern;

let running = false;
let batchGen = null;
const BATCH_SIZE = 64;
const _textDecoder = typeof TextDecoder !== 'undefined' ? new TextDecoder('ascii') : null;

function ensureGen() {
  if (!batchGen) {
    CRYPTO.buildNielsTable();
    batchGen = new CRYPTO.BatchGenerator(BATCH_SIZE);
  }
}

function randomSeed32() {
  const s = new Uint8Array(32);
  crypto.getRandomValues(s);
  return s;
}

function codesToAscii(codes, len) {
  if (_textDecoder) {
    return _textDecoder.decode(codes.subarray(0, len));
  }
  let s = '';
  for (let i = 0; i < len; i++) s += String.fromCharCode(codes[i]);
  return s;
}

function makeKeypairResult(seed32, pub32, matchInfo, attempts) {
  const ak = B58.encodeBase58Check(pub32, 'ak', CRYPTO.sha256);
  const sk = B58.encodeBase58Check(seed32, 'sk', CRYPTO.sha256);
  return {
    address: ak,
    secretKey: sk,
    matched: matchInfo.label,
    highlights: matchInfo.highlights,
    attempts,
  };
}

function runLoop(config, workerId) {
  ensureGen();
  const compiled = PATTERN.compileMatcher(config);
  const pubkeyRanges = compiled.pubkeyRanges;
  const useFastRange = Boolean(pubkeyRanges && pubkeyRanges.length > 0);
  const suffixModMask = compiled.suffixModMask;
  const matcher = compiled.match;

  const baseSeed = randomSeed32();
  const outPubs = new Uint8Array(BATCH_SIZE * 32);
  const payload36 = new Uint8Array(36);
  const b58Codes = new Uint8Array(56);

  let totalChecked = 0;
  let lastReport = performance.now();
  let sinceReport = 0;

  function step() {
    if (!running) return;
    const t0 = performance.now();

    while (running && performance.now() - t0 < 24) {
      const startCounter = batchGen.computeBatch(baseSeed, outPubs, BATCH_SIZE);

      for (let i = 0; i < BATCH_SIZE; i++) {
        const off = i * 32;
        if (useFastRange) {
          if (!B58.pubkeyInSortedRanges(outPubs, off, pubkeyRanges)) {
            continue;
          }
        }

        const pubSlice = outPubs.subarray(off, off + 32);
        payload36.set(pubSlice, 0);
        CRYPTO.doubleSha256_32_checksum(pubSlice, payload36, 32);

        if (suffixModMask) {
          const rem = B58.mod3364_36(payload36);
          if (((suffixModMask[rem >>> 5] >>> (rem & 31)) & 1) === 0) {
            continue;
          }
        }

        const len = B58.encodeBase58_36Fast(payload36, b58Codes);
        const body = codesToAscii(b58Codes, len);

        const matchInfo = matcher(body);
        if (matchInfo) {
          const seedCopy = CRYPTO.reconstructSeed(baseSeed, startCounter, i);
          const pubCopy = new Uint8Array(pubSlice);
          const res = makeKeypairResult(seedCopy, pubCopy, matchInfo, totalChecked + i + 1);
          self.postMessage({
            type: 'found',
            workerId,
            result: res,
          });
        }
      }

      totalChecked += BATCH_SIZE;
      sinceReport += BATCH_SIZE;
    }

    const now = performance.now();
    if (now - lastReport >= 180) {
      self.postMessage({
        type: 'progress',
        workerId,
        checked: sinceReport,
        elapsedMs: now - lastReport,
      });
      sinceReport = 0;
      lastReport = now;
    }

    if (running) {
      setTimeout(step, 0);
    }
  }

  step();
}

function runBenchmark(durationMs) {
  ensureGen();
  const baseSeed = randomSeed32();
  const outPubs = new Uint8Array(BATCH_SIZE * 32);
  const payload36 = new Uint8Array(36);
  const b58Codes = new Uint8Array(56);

  // Warmup JIT
  for (let w = 0; w < 4; w++) {
    batchGen.computeBatch(baseSeed, outPubs, BATCH_SIZE);
  }

  const half = Math.max(80, durationMs / 2);

  // Benchmark prefix-range mode (Ed25519 + binary search)
  const t0 = performance.now();
  let countPrefix = 0;
  while (performance.now() - t0 < half) {
    batchGen.computeBatch(baseSeed, outPubs, BATCH_SIZE);
    countPrefix += BATCH_SIZE;
  }
  const dtPrefix = (performance.now() - t0) / 1000;
  const ratePrefix = countPrefix / Math.max(0.001, dtPrefix);

  // Benchmark full Base58Check mode (Ed25519 + double SHA-256 + fast radix-58^4 Base58)
  const t1 = performance.now();
  let countFull = 0;
  while (performance.now() - t1 < half) {
    batchGen.computeBatch(baseSeed, outPubs, BATCH_SIZE);
    for (let i = 0; i < BATCH_SIZE; i++) {
      const pubSlice = outPubs.subarray(i * 32, i * 32 + 32);
      payload36.set(pubSlice, 0);
      CRYPTO.doubleSha256_32_checksum(pubSlice, payload36, 32);
      B58.encodeBase58_36Fast(payload36, b58Codes);
    }
    countFull += BATCH_SIZE;
  }
  const dtFull = (performance.now() - t1) / 1000;
  const rateFull = countFull / Math.max(0.001, dtFull);

  self.postMessage({
    type: 'benchmark',
    ratePrefix,
    rateFull,
  });
}

self.onmessage = function (e) {
  const msg = e.data;
  if (!msg) return;
  if (msg.type === 'start') {
    if (running) running = false;
    running = true;
    runLoop(msg.config, msg.workerId || 0);
  } else if (msg.type === 'stop') {
    running = false;
  } else if (msg.type === 'benchmark') {
    runBenchmark(msg.durationMs || 350);
  }
};
