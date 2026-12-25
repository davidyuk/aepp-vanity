/**
 * High-speed Web Worker for CPU æternity vanity address generation.
 * Uses:
 * - 4-bit fixed-base Niels table Ed25519
 * - Montgomery batch inversion (batchSize = 64 => 1 modular inverse per 64 keys!)
 * - Ultra-fast 256-bit pubkey range pre-filtering for prefix-only queries (skips SHA-256 & Base58!)
 * - Zero-allocation Base58 encoding into reusable typed arrays
 * - CSPRNG-seeded 64-bit counter per worker for independent, unguessable 32-byte seeds
 */
importScripts('base58.js', 'ed25519.js', 'pattern.js');

const B58 = self.AEBase58;
const CRYPTO = self.AECrypto;
const PATTERN = self.AEPattern;

let running = false;
let batchGen = null;
const BATCH_SIZE = 64;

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

function pubkeyInAnyRange(pub, off, ranges) {
  for (let r = 0; r < ranges.length; r++) {
    const lo = ranges[r].lo;
    const hi = ranges[r].hi;
    let geLo = true;
    for (let i = 0; i < 32; i++) {
      const pv = pub[off + i];
      const lv = lo[i];
      if (pv !== lv) {
        geLo = pv > lv;
        break;
      }
    }
    if (!geLo) continue;
    let leHi = true;
    for (let i = 0; i < 32; i++) {
      const pv = pub[off + i];
      const hv = hi[i];
      if (pv !== hv) {
        leHi = pv < hv;
        break;
      }
    }
    if (leHi) return true;
  }
  return false;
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
  const matcher = compiled.match;

  const baseSeed = randomSeed32();
  const outPubs = new Uint8Array(BATCH_SIZE * 32);
  const payload36 = new Uint8Array(36);
  const b58Codes = new Uint8Array(56);
  const b58Scratch = new Uint8Array(56);

  let totalChecked = 0;
  let lastReport = performance.now();
  let sinceReport = 0;

  function step() {
    if (!running) return;
    const t0 = performance.now();

    // Work in ~20ms slices so worker stays responsive to stop messages
    while (running && performance.now() - t0 < 24) {
      const startCounter = batchGen.computeBatch(baseSeed, outPubs, BATCH_SIZE);

      for (let i = 0; i < BATCH_SIZE; i++) {
        const off = i * 32;
        if (useFastRange) {
          if (!pubkeyInAnyRange(outPubs, off, pubkeyRanges)) {
            continue;
          }
        }

        const pubSlice = outPubs.subarray(off, off + 32);
        payload36.set(pubSlice, 0);
        CRYPTO.doubleSha256_32_checksum(pubSlice, payload36, 32);
        const len = B58.encodeBase58Into(payload36, b58Codes, b58Scratch);

        let body = '';
        for (let k = 0; k < len; k++) {
          body += String.fromCharCode(b58Codes[k]);
        }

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
  const b58Scratch = new Uint8Array(56);

  // Warmup
  batchGen.computeBatch(baseSeed, outPubs, BATCH_SIZE);

  // Benchmark prefix-range mode (Ed25519 only)
  const t0 = performance.now();
  let countPrefix = 0;
  const half = Math.max(80, durationMs / 2);
  while (performance.now() - t0 < half) {
    batchGen.computeBatch(baseSeed, outPubs, BATCH_SIZE);
    countPrefix += BATCH_SIZE;
  }
  const dtPrefix = (performance.now() - t0) / 1000;
  const ratePrefix = countPrefix / Math.max(0.001, dtPrefix);

  // Benchmark full Base58Check mode (Ed25519 + double SHA-256 + Base58)
  const t1 = performance.now();
  let countFull = 0;
  while (performance.now() - t1 < half) {
    batchGen.computeBatch(baseSeed, outPubs, BATCH_SIZE);
    for (let i = 0; i < BATCH_SIZE; i++) {
      const pubSlice = outPubs.subarray(i * 32, i * 32 + 32);
      payload36.set(pubSlice, 0);
      CRYPTO.doubleSha256_32_checksum(pubSlice, payload36, 32);
      B58.encodeBase58Into(payload36, b58Codes, b58Scratch);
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
