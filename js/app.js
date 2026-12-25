(function () {
  'use strict';

  const B58 = window.AEBase58;
  const CRYPTO = window.AECrypto;
  const DICT = window.AEDictionary;
  const PATTERN = window.AEPattern;
  const GpuEngine = window.AEGpuEngine;
  const I18N = window.AEI18n;
  const t = (key, params) => I18N.t(key, params);

  // ==================== State ====================
  const maxCores = Math.max(1, Math.min(32, navigator.hardwareConcurrency || 4));
  const defaultThreads = Math.max(1, maxCores - (maxCores > 2 ? 1 : 0));

  const state = {
    mode: 'parts', // 'parts' | 'dictionary' | 'mask' | 'regex'
    caseSensitive: false,
    outputMode: 'single', // 'single' | 'list'
    targetCount: 5, // 0 = unlimited
    dictPosition: 'prefix1',
    enabledCategories: new Set(DICT.getCategories().map((c) => c.id)),
    dictMinLen: 3,
    dictMaxLen: 5,
    enginePref: 'auto', // 'auto' | 'gpu' | 'cpu'
    threads: defaultThreads,
    running: false,
    activeEngine: null, // 'gpu' | 'cpu'
    showAllKeys: false,
    results: [],
    bench: {
      cpuPrefixPerThread: 2000,
      cpuFullPerThread: 1500,
      gpuPrefix: 0,
      gpuFull: 0,
      gpuReady: false,
      gpuName: null,
      gpuError: null,
      measured: false,
    },
    runStats: {
      startedAt: 0,
      checked: 0,
      speedSamples: [],
      lastSampleTime: 0,
      lastSampleChecked: 0,
      lastUiUpdate: 0,
      currentProb: 0,
      timerId: null,
    },
  };

  let workers = [];
  let wakeLockSentinel = null;
  const wakeLockSupported = typeof navigator !== 'undefined' && 'wakeLock' in navigator;
  const gpuEngine = new GpuEngine();

  // ==================== DOM Helpers ====================
  const $ = (id) => document.getElementById(id);

  const els = {
    gpuStatusBadge: $('gpuStatusBadge'),
    engineSelect: $('engineSelect'),
    threadsControl: $('threadsControl'),
    threadsRange: $('threadsRange'),
    threadsValue: $('threadsValue'),
    benchRateText: $('benchRateText'),
    btnBenchmark: $('btnBenchmark'),

    inputPrefix: $('inputPrefix'),
    inputContains: $('inputContains'),
    inputSuffix: $('inputSuffix'),
    prevPrefix: $('prevPrefix'),
    prevContains: $('prevContains'),
    prevSuffix: $('prevSuffix'),
    btnFixBase58: $('btnFixBase58'),

    dictPosGroup: $('dictPosGroup'),
    dictCategories: $('dictCategories'),
    dictMinLen: $('dictMinLen'),
    dictMinLenVal: $('dictMinLenVal'),
    dictMaxLen: $('dictMaxLen'),
    dictMaxLenVal: $('dictMaxLenVal'),
    dictCustomWords: $('dictCustomWords'),
    dictWordCount: $('dictWordCount'),
    dictWordCloud: $('dictWordCloud'),

    inputMask: $('inputMask'),
    inputRegex: $('inputRegex'),
    regexFlagSuffix: $('regexFlagSuffix'),

    chkCaseSensitive: $('chkCaseSensitive'),
    wakeLockStatus: $('wakeLockStatus'),
    wakeLockStatusText: $('wakeLockStatusText'),
    outputModeGroup: $('outputModeGroup'),
    targetCountWrap: $('targetCountWrap'),
    inputTargetCount: $('inputTargetCount'),
    validationBox: $('validationBox'),

    etaStrategyBadge: $('etaStrategyBadge'),
    etaMedian: $('etaMedian'),
    etaSummary: $('etaSummary'),
    difficultyFill: $('difficultyFill'),
    etaOdds: $('etaOdds'),
    etaAttempts: $('etaAttempts'),
    etaMean: $('etaMean'),
    eta95: $('eta95'),

    btnStartStop: $('btnStartStop'),
    runStatus: $('runStatus'),
    runProgressFill: $('runProgressFill'),
    runChecked: $('runChecked'),
    runSpeed: $('runSpeed'),
    runElapsed: $('runElapsed'),
    runChance: $('runChance'),
    speedChart: $('speedChart'),
    speedChartStats: $('speedChartStats'),

    resultsCount: $('resultsCount'),
    resultsEmpty: $('resultsEmpty'),
    resultsList: $('resultsList'),
    btnToggleKeys: $('btnToggleKeys'),
    btnCopyAll: $('btnCopyAll'),
    btnExportTxt: $('btnExportTxt'),
    btnExportCsv: $('btnExportCsv'),
    btnExportJson: $('btnExportJson'),
    btnClearResults: $('btnClearResults'),
    toast: $('toast'),
  };

  let toastTimer = null;
  function showToast(text) {
    els.toast.textContent = text;
    els.toast.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => els.toast.classList.remove('show'), 2200);
  }

  function escapeHtml(s) {
    return String(s).replace(/[&<>"']/g, (c) => ({
      '&': '&amp;',
      '<': '&lt;',
      '>': '&gt;',
      '"': '&quot;',
      "'": '&#39;',
    }[c]));
  }

  function formatRate(rate) {
    if (!Number.isFinite(rate) || rate <= 0) return '—';
    if (rate >= 1e6) return (rate / 1e6).toFixed(2) + t('rateM');
    if (rate >= 1e3) return (rate / 1e3).toFixed(rate >= 1e4 ? 0 : 1) + t('rateK');
    return Math.round(rate) + t('ratePerSec');
  }

  function updateLangButtons() {
    const lang = I18N.getLang();
    document.querySelectorAll('.lang-btn').forEach((btn) => {
      const active = btn.dataset.lang === lang;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-pressed', String(active));
    });
  }

  function refreshGpuStatusBadge() {
    if (!state.bench.measured) {
      els.gpuStatusBadge.className = 'badge badge-muted';
      els.gpuStatusBadge.innerHTML = '<span class="dot"></span> ' + escapeHtml(t('gpuChecking'));
      els.gpuStatusBadge.removeAttribute('title');
      return;
    }
    if (state.bench.gpuReady) {
      els.gpuStatusBadge.className = 'badge badge-gpu';
      els.gpuStatusBadge.innerHTML =
        '<span class="dot"></span> ' + escapeHtml(t('gpuReady', { name: state.bench.gpuName || 'GPU' }));
      els.gpuStatusBadge.title = t('gpuReadyTitle', {
        prefix: formatRate(state.bench.gpuPrefix),
        full: formatRate(state.bench.gpuFull),
      });
    } else if (!gpuEngine.supported) {
      els.gpuStatusBadge.className = 'badge badge-info';
      els.gpuStatusBadge.innerHTML = '<span class="dot"></span> ' + escapeHtml(t('cpuNoWebGpu'));
      els.gpuStatusBadge.title = t('cpuNoWebGpuTitle');
    } else {
      els.gpuStatusBadge.className = 'badge badge-warn';
      els.gpuStatusBadge.innerHTML = '<span class="dot"></span> ' + escapeHtml(t('cpuMode'));
      els.gpuStatusBadge.title = state.bench.gpuError || t('reasonUnavailable');
    }
  }

  function updateWakeLockUi() {
    if (!wakeLockSupported || !state.running) {
      els.wakeLockStatus.hidden = true;
      return;
    }
    els.wakeLockStatus.hidden = false;
    const active = Boolean(wakeLockSentinel && !wakeLockSentinel.released);
    els.wakeLockStatus.classList.toggle('inactive', !active);
    els.wakeLockStatusText.textContent = active ? t('wakeLockActive') : t('wakeLockInactive');
  }

  async function requestWakeLock() {
    if (!wakeLockSupported || !state.running) return;
    if (document.visibilityState !== 'visible') {
      updateWakeLockUi();
      return;
    }
    if (wakeLockSentinel && !wakeLockSentinel.released) {
      updateWakeLockUi();
      return;
    }
    try {
      const sentinel = await navigator.wakeLock.request('screen');
      wakeLockSentinel = sentinel;
      sentinel.addEventListener('release', () => {
        if (wakeLockSentinel === sentinel) wakeLockSentinel = null;
        updateWakeLockUi();
      });
      // Handle case where generation finished while await was pending
      if (!state.running) {
        await releaseWakeLock();
        return;
      }
    } catch (_) {
      wakeLockSentinel = null;
    }
    updateWakeLockUi();
  }

  async function releaseWakeLock() {
    const sentinel = wakeLockSentinel;
    wakeLockSentinel = null;
    if (sentinel && !sentinel.released) {
      try {
        await sentinel.release();
      } catch (_) {
        // ignore
      }
    }
    updateWakeLockUi();
  }

  function applyLanguage(lang) {
    I18N.setLang(lang);
    updateLangButtons();
    renderDictionaryCategories();
    updateDictionaryPreview();
    refreshGpuStatusBadge();
    updateWakeLockUi();
    els.btnStartStop.textContent = state.running ? t('btnStop') : t('btnStart');
    updateAnalysis();
    updateResultsToolbar();
    drawSpeedChart();
    // Update visible text inside existing result rows without re-creating DOM nodes
    const map = new Map(state.results.map((r) => [r.id, r]));
    els.resultsList.querySelectorAll('.result-item').forEach((el) => {
      const item = map.get(el.dataset.id);
      if (!item) return;
      const pairBtn = el.querySelector('[data-act="pair"]');
      const akBtn = el.querySelector('[data-act="ak"]');
      const skBtn = el.querySelector('[data-act="sk"]');
      const timeEl = el.querySelector('[data-elapsed]');
      if (pairBtn) pairBtn.textContent = t('btnCopyPair');
      if (akBtn) akBtn.textContent = t('btnCopy');
      if (skBtn) skBtn.textContent = t('btnCopy');
      if (timeEl) timeEl.textContent = item.elapsedSec.toFixed(2) + ' ' + t('secUnit');
      updateResultRowReveal(el, item);
    });
  }

  // ==================== Build Dictionary UI ====================
  function renderDictionaryCategories() {
    const cats = DICT.getCategories();
    const isEn = I18N.getLang() === 'en';
    els.dictCategories.innerHTML = '';
    for (const cat of cats) {
      const card = document.createElement('label');
      const selected = state.enabledCategories.has(cat.id);
      const label = isEn && cat.labelEn ? cat.labelEn : cat.label;
      const desc = isEn && cat.descriptionEn ? cat.descriptionEn : cat.description;
      card.className = 'cat-card' + (selected ? ' selected' : '') + (cat.isNsfw ? ' nsfw' : '');
      card.innerHTML =
        '<input type="checkbox" ' + (selected ? 'checked' : '') + ' data-cat="' + escapeHtml(cat.id) + '" />' +
        '<div class="cat-info">' +
          '<div class="cat-title-row">' +
            '<span class="cat-name">' + escapeHtml(label) + '</span>' +
            '<span class="cat-count">' + cat.words.length + '</span>' +
          '</div>' +
          '<div class="cat-desc">' + escapeHtml(desc) + '</div>' +
        '</div>';
      const chk = card.querySelector('input');
      chk.addEventListener('change', () => {
        if (chk.checked) state.enabledCategories.add(cat.id);
        else state.enabledCategories.delete(cat.id);
        card.classList.toggle('selected', chk.checked);
        updateDictionaryPreview();
        updateAnalysis();
      });
      els.dictCategories.appendChild(card);
    }
  }

  function getActiveDictionaryWords() {
    const customRaw = els.dictCustomWords.value || '';
    const customWords = customRaw.split(/[\s,;]+/).filter(Boolean);
    return DICT.getSelectedWords({
      enabledCategories: [...state.enabledCategories],
      minLen: state.dictMinLen,
      maxLen: state.dictMaxLen,
      caseSensitive: state.caseSensitive,
      customWords,
    });
  }

  function updateDictionaryPreview() {
    const words = getActiveDictionaryWords();
    els.dictWordCount.textContent = String(words.length);
    const maxPreview = 350;
    const shown = words.slice(0, maxPreview);
    els.dictWordCloud.innerHTML =
      shown.map((w) => '<span class="word-pill">' + escapeHtml(w) + '</span>').join('') +
      (words.length > maxPreview
        ? '<span class="word-pill">' + escapeHtml(t('dictMoreWords', { count: words.length - maxPreview })) + '</span>'
        : '');
  }

  // ==================== Config & Estimator ====================
  function getCurrentConfig() {
    const cfg = {
      mode: state.mode,
      caseSensitive: state.caseSensitive,
    };
    if (state.mode === 'parts') {
      cfg.prefix = els.inputPrefix.value.trim();
      cfg.contains = els.inputContains.value.trim();
      cfg.suffix = els.inputSuffix.value.trim();
    } else if (state.mode === 'dictionary') {
      cfg.dictPosition = state.dictPosition;
      cfg.words = getActiveDictionaryWords();
    } else if (state.mode === 'mask') {
      cfg.mask = els.inputMask.value.trim();
    } else if (state.mode === 'regex') {
      cfg.regex = els.inputRegex.value.trim();
    }
    return cfg;
  }

  function chooseEffectiveEngine(analysis) {
    const canGpuRun = state.bench.gpuReady && analysis.canUseGpu;
    if (state.enginePref === 'gpu') {
      if (canGpuRun) return 'gpu';
      return 'cpu';
    }
    if (state.enginePref === 'cpu') return 'cpu';
    // Auto: prefer GPU only if it's ready, supported for this mode, AND faster than CPU!
    if (canGpuRun) {
      const cpuRate = getCpuRate(analysis.gpuStrategy);
      const gpuRate = getGpuRate(analysis.gpuStrategy);
      if (gpuRate >= cpuRate * 0.9 || !state.bench.measured) return 'gpu';
    }
    return 'cpu';
  }

  function getCpuRate(strategy) {
    const perThread = strategy === 'prefix_range'
      ? state.bench.cpuPrefixPerThread
      : state.bench.cpuFullPerThread;
    return perThread * state.threads;
  }

  function getGpuRate(strategy) {
    return strategy === 'prefix_range' ? state.bench.gpuPrefix : state.bench.gpuFull;
  }

  function updateAnatomyPreview() {
    const pre = els.inputPrefix.value.trim();
    const mid = els.inputContains.value.trim();
    const suf = els.inputSuffix.value.trim();

    els.prevPrefix.textContent = pre || t('slotPrefix');
    els.prevPrefix.classList.toggle('filled', Boolean(pre));
    els.prevContains.textContent = mid || t('slotContains');
    els.prevContains.classList.toggle('filled', Boolean(mid));
    els.prevSuffix.textContent = suf || t('slotSuffix');
    els.prevSuffix.classList.toggle('filled', Boolean(suf));
  }

  function updateAnalysis() {
    updateAnatomyPreview();
    els.regexFlagSuffix.textContent = state.caseSensitive ? '/' : '/i';

    const cfg = getCurrentConfig();
    const analysis = PATTERN.analyzeConfig(cfg);
    state.lastAnalysis = analysis;

    // Show/hide 1-click Base58 fixer button
    els.btnFixBase58.hidden = !(state.mode === 'parts' && analysis.invalidChars && analysis.invalidChars.length > 0);

    // Highlight invalid inputs
    const checkInputBad = (el, val) => {
      if (!val) { el.classList.remove('invalid'); return; }
      el.classList.toggle('invalid', !B58.canMatchInBase58(val, state.caseSensitive));
    };
    if (state.mode === 'parts') {
      checkInputBad(els.inputPrefix, cfg.prefix);
      checkInputBad(els.inputContains, cfg.contains);
      checkInputBad(els.inputSuffix, cfg.suffix);
    }

    // Messages box
    const msgs = [];
    for (const e of analysis.errors) {
      msgs.push('<div class="msg msg-error">' + escapeHtml(e) + '</div>');
    }
    for (const w of analysis.warnings) {
      msgs.push('<div class="msg msg-warn">' + escapeHtml(w) + '</div>');
    }
    if (state.enginePref === 'gpu' && !state.bench.gpuReady) {
      msgs.push(
        '<div class="msg msg-warn">' +
          escapeHtml(t('warnGpuUnavailable', { reason: state.bench.gpuError || t('reasonFallbackCpu') })) +
          '</div>'
      );
    } else if (state.enginePref === 'gpu' && !analysis.canUseGpu && analysis.valid) {
      msgs.push('<div class="msg msg-warn">' + escapeHtml(t('warnGpuModeCpu')) + '</div>');
    }

    els.validationBox.innerHTML = msgs.join('');
    els.validationBox.hidden = msgs.length === 0;

    // Effective engine & speed
    const effEngine = chooseEffectiveEngine(analysis);
    const rate = effEngine === 'gpu'
      ? getGpuRate(analysis.gpuStrategy)
      : getCpuRate(analysis.gpuStrategy);

    els.benchRateText.textContent =
      (effEngine === 'gpu' ? 'GPU ' : 'CPU×' + state.threads + ' ') + formatRate(rate);

    if (!analysis.valid || analysis.probability <= 0) {
      els.etaMedian.textContent = '—';
      els.etaSummary.textContent = analysis.errors[0] || analysis.summary || t('etaConfigure');
      els.etaOdds.textContent = '—';
      els.etaAttempts.textContent = '—';
      els.etaMean.textContent = '—';
      els.eta95.textContent = '—';
      els.etaStrategyBadge.textContent = t('etaNotSet');
      els.difficultyFill.style.width = '0%';
      if (!state.running) els.btnStartStop.disabled = true;
      return;
    }

    if (!state.running) els.btnStartStop.disabled = false;

    const p = analysis.probability;
    const multiplier = state.outputMode === 'list' && state.targetCount > 1 ? state.targetCount : 1;
    const attempts50 = (Math.LN2 / p);
    const attemptsMean = (1 / p);
    const attempts95 = (-Math.log(0.05) / p);

    // For multiple addresses, expected total time = multiplier * mean; median ≈ multiplier * mean
    const sec50 = multiplier === 1 ? attempts50 / rate : (attemptsMean * multiplier) / rate;
    const secMean = (attemptsMean * multiplier) / rate;
    const sec95 = multiplier === 1 ? attempts95 / rate : ((multiplier + 1.65 * Math.sqrt(multiplier)) * attemptsMean) / rate;

    els.etaMedian.textContent = (analysis.isApproxProbability ? '~' : '') + PATTERN.formatDuration(sec50);
    els.etaSummary.textContent =
      analysis.summary +
      (multiplier > 1 ? ' × ' + multiplier + t('etaPieces') : '') +
      (state.outputMode === 'list' && state.targetCount === 0 ? t('etaInfiniteHint') : '');
    els.etaOdds.textContent = t('oddsOneIn', { n: PATTERN.formatNumber(1 / p) });
    els.etaAttempts.textContent = PATTERN.formatNumber(attempts50 * multiplier);
    els.etaMean.textContent = PATTERN.formatDuration(secMean);
    els.eta95.textContent = PATTERN.formatDuration(sec95);

    const strategyText = effEngine === 'gpu'
      ? (analysis.gpuStrategy === 'prefix_range' ? 'WebGPU · Fast Range' : 'WebGPU · Base58')
      : ('CPU ×' + state.threads + (analysis.gpuStrategy === 'prefix_range' ? ' · Fast' : ''));
    els.etaStrategyBadge.textContent = strategyText;

    // Log-scale difficulty bar: 0.05s -> 0%, 10^7s -> 100%
    const logSec = Math.log10(Math.max(0.01, sec50));
    const pct = Math.max(4, Math.min(100, ((logSec + 2) / 9) * 100));
    els.difficultyFill.style.width = pct.toFixed(1) + '%';
  }

  // ==================== Benchmark ====================
  async function runBenchmarks() {
    els.btnBenchmark.disabled = true;
    els.benchRateText.textContent = t('measuring');

    // 1. CPU single-thread micro-benchmark inside a temporary worker
    try {
      const cpuRes = await new Promise((resolve) => {
        const w = new Worker('js/cpu-worker.js');
        const timer = setTimeout(() => {
          w.terminate();
          resolve(null);
        }, 4000);
        w.onmessage = (e) => {
          if (e.data && e.data.type === 'benchmark') {
            clearTimeout(timer);
            w.terminate();
            resolve(e.data);
          }
        };
        w.onerror = () => {
          clearTimeout(timer);
          w.terminate();
          resolve(null);
        };
        w.postMessage({ type: 'benchmark', durationMs: 360 });
      });
      if (cpuRes) {
        state.bench.cpuPrefixPerThread = cpuRes.ratePrefix;
        state.bench.cpuFullPerThread = cpuRes.rateFull;
      }
    } catch (_) {
      // Fallback estimate remains
    }

    // 2. WebGPU check & micro-benchmark
    if (gpuEngine.supported) {
      els.gpuStatusBadge.innerHTML = '<span class="dot"></span> ' + escapeHtml(t('gpuChecking'));
      try {
        const gpuRes = await gpuEngine.benchmark();
        if (gpuRes) {
          state.bench.gpuReady = true;
          state.bench.gpuPrefix = gpuRes.ratePrefix;
          state.bench.gpuFull = gpuRes.rateFull;
          state.bench.gpuName = gpuRes.adapterName;
          state.bench.gpuError = null;
        } else {
          state.bench.gpuReady = false;
          state.bench.gpuError = gpuEngine.initError || t('reasonUnavailable');
        }
      } catch (err) {
        state.bench.gpuReady = false;
        state.bench.gpuError = err.message || String(err);
      }
    } else {
      state.bench.gpuReady = false;
      state.bench.gpuError = t('reasonNoWebGpu');
    }

    state.bench.measured = true;
    refreshGpuStatusBadge();
    els.btnBenchmark.disabled = false;
    updateAnalysis();
  }

  // ==================== Generation Controller ====================
  function startGeneration() {
    const cfg = getCurrentConfig();
    const analysis = PATTERN.analyzeConfig(cfg);
    if (!analysis.valid) {
      updateAnalysis();
      return;
    }

    state.running = true;
    const nowStart = performance.now();
    state.runStats.startedAt = nowStart;
    state.runStats.checked = 0;
    state.runStats.speedSamples = [];
    state.runStats.lastSampleTime = nowStart;
    state.runStats.lastSampleChecked = 0;
    state.runStats.currentProb = analysis.probability;
    state.runStats.foundThisRun = 0;
    state.runStats.lastUiUpdate = 0;

    els.btnStartStop.textContent = t('btnStop');
    els.btnStartStop.classList.add('running');
    els.runStatus.hidden = false;
    els.runChecked.textContent = '0';
    els.runSpeed.textContent = '…';
    els.runElapsed.textContent = '0.0 ' + t('secUnit');
    els.runChance.textContent = '0%';
    els.runProgressFill.style.width = '0%';
    drawSpeedChart();

    // Start live UI timer
    clearInterval(state.runStats.timerId);
    state.runStats.timerId = setInterval(updateRunUi, 150);
    requestWakeLock();

    const effEngine = chooseEffectiveEngine(analysis);
    state.activeEngine = effEngine;

    if (effEngine === 'gpu') {
      gpuEngine.start(cfg, {
        onProgress: (checked) => {
          state.runStats.checked += checked;
        },
        onFound: (result) => {
          handleFound(result);
        },
      }).catch((err) => {
        if (!state.running) return;
        console.warn('GPU run error, falling back to CPU:', err);
        showToast(t('toastGpuFallback'));
        state.activeEngine = 'cpu';
        startCpuWorkers(cfg);
      });
    } else {
      startCpuWorkers(cfg);
    }
  }

  function startCpuWorkers(cfg) {
    stopCpuWorkers();
    const count = state.threads;
    for (let i = 0; i < count; i++) {
      const w = new Worker('js/cpu-worker.js');
      w.onmessage = (e) => {
        const msg = e.data;
        if (!msg || !state.running) return;
        if (msg.type === 'progress') {
          state.runStats.checked += msg.checked;
        } else if (msg.type === 'found') {
          handleFound(msg.result);
        }
      };
      w.onerror = (err) => {
        console.error('Worker error:', err);
      };
      w.postMessage({ type: 'start', config: cfg, workerId: i });
      workers.push(w);
    }
  }

  function stopCpuWorkers() {
    for (const w of workers) {
      try { w.postMessage({ type: 'stop' }); } catch (_) {}
      w.terminate();
    }
    workers = [];
  }

  function stopGeneration() {
    if (!state.running) return;
    const elapsedSec = (performance.now() - state.runStats.startedAt) / 1000;
    const checked = state.runStats.checked;
    const usedEngine = state.activeEngine;
    const strategy = state.lastAnalysis ? state.lastAnalysis.gpuStrategy : 'prefix_range';

    state.running = false;
    clearInterval(state.runStats.timerId);
    gpuEngine.stop();
    stopCpuWorkers();
    releaseWakeLock();
    updateRunUi(true);

    // Refine benchmark estimate from sustained real run speed (>= 1.5s)
    if (elapsedSec >= 1.5 && checked > 0) {
      const realRate = checked / elapsedSec;
      if (usedEngine === 'gpu') {
        if (strategy === 'prefix_range') state.bench.gpuPrefix = realRate;
        else state.bench.gpuFull = realRate;
      } else if (usedEngine === 'cpu' && state.threads > 0) {
        const perThread = realRate / state.threads;
        if (strategy === 'prefix_range') state.bench.cpuPrefixPerThread = perThread;
        else state.bench.cpuFullPerThread = perThread;
      }
      updateAnalysis();
    }

    els.btnStartStop.textContent = t('btnStart');
    els.btnStartStop.classList.remove('running');
  }

  function handleFound(result) {
    if (!state.running) return;
    const elapsedSec = (performance.now() - state.runStats.startedAt) / 1000;
    const item = {
      id: Date.now() + '-' + Math.random().toString(36).slice(2, 7),
      address: result.address,
      secretKey: result.secretKey,
      matched: result.matched,
      highlights: result.highlights || [],
      attempts: state.runStats.checked || result.attempts,
      elapsedSec,
      foundAt: new Date().toISOString(),
      revealed: state.showAllKeys,
    };

    // Deduplicate just in case
    if (state.results.some((r) => r.address === item.address)) return;

    state.results.unshift(item);
    state.runStats.foundThisRun += 1;
    // Append ONLY the single new card without re-rendering existing items!
    prependResultItem(item, state.results.length);
    updateResultsToolbar();

    const wantSingle = state.outputMode === 'single';
    const wantLimit = state.outputMode === 'list' && state.targetCount > 0;
    if (wantSingle || (wantLimit && state.runStats.foundThisRun >= state.targetCount)) {
      stopGeneration();
      showToast(wantSingle ? t('toastFoundOne') : t('toastFoundMany', { count: state.runStats.foundThisRun }));
    }
  }

  const CHART_WINDOW_MS = 5 * 60 * 1000;

  function recordSpeedSample(force) {
    const now = performance.now();
    const dtMs = now - state.runStats.lastSampleTime;
    const minInterval = force ? 200 : 1000;
    if (dtMs < minInterval) return false;
    const deltaChecked = state.runStats.checked - state.runStats.lastSampleChecked;
    const rate = Math.max(0, deltaChecked / (dtMs / 1000));
    state.runStats.speedSamples.push({ t: now, rate });
    state.runStats.lastSampleTime = now;
    state.runStats.lastSampleChecked = state.runStats.checked;

    const cutoff = now - CHART_WINDOW_MS;
    const samples = state.runStats.speedSamples;
    while (samples.length > 0 && samples[0].t < cutoff) {
      samples.shift();
    }
    return true;
  }

  function formatAxisRate(rate) {
    if (!Number.isFinite(rate) || rate <= 0) return '0';
    if (rate >= 1e6) return (rate / 1e6).toFixed(rate >= 1e7 ? 0 : 1) + 'M';
    if (rate >= 1e3) return (rate / 1e3).toFixed(rate >= 1e4 ? 0 : 1) + 'K';
    return Math.round(rate).toString();
  }

  function drawSpeedChart() {
    const canvas = els.speedChart;
    if (!canvas || els.runStatus.hidden) return;
    const rect = canvas.getBoundingClientRect();
    const cssW = Math.max(160, Math.round(rect.width));
    const cssH = 72;
    const dpr = Math.min(2, window.devicePixelRatio || 1);
    if (canvas.width !== Math.round(cssW * dpr) || canvas.height !== Math.round(cssH * dpr)) {
      canvas.width = Math.round(cssW * dpr);
      canvas.height = Math.round(cssH * dpr);
    }

    const ctx = canvas.getContext('2d');
    if (!ctx) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, cssW, cssH);

    const samples = state.runStats.speedSamples;
    if (samples.length === 0) {
      els.speedChartStats.textContent = t('chartCollecting');
      ctx.font = '11px ui-monospace, SFMono-Regular, Menlo, monospace';
      ctx.fillStyle = 'rgba(154, 164, 184, 0.55)';
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillText(t('chartCollecting'), cssW / 2, cssH / 2);
      return;
    }

    let sum = 0;
    let peak = 0;
    for (let i = 0; i < samples.length; i++) {
      const r = samples[i].rate;
      sum += r;
      if (r > peak) peak = r;
    }
    const avg = sum / samples.length;
    els.speedChartStats.textContent = t('chartStats', {
      avg: formatRate(avg),
      peak: formatRate(peak),
    });

    const padL = 34;
    const padR = 6;
    const padT = 8;
    const padB = 16;
    const plotW = cssW - padL - padR;
    const plotH = cssH - padT - padB;
    const yMax = Math.max(1, peak * 1.15);

    const tEnd = samples[samples.length - 1].t;
    const tSpan = Math.max(10000, Math.min(CHART_WINDOW_MS, tEnd - samples[0].t));
    const tStart = tEnd - tSpan;

    const toX = (ts) => padL + ((ts - tStart) / tSpan) * plotW;
    const toY = (r) => padT + plotH - (r / yMax) * plotH;

    // Subtle grid lines & Y-axis labels
    ctx.font = '9.5px ui-monospace, SFMono-Regular, Menlo, monospace';
    ctx.textAlign = 'right';
    ctx.textBaseline = 'middle';
    const gridLevels = [0, 0.5, 1];
    for (const lvl of gridLevels) {
      const y = padT + plotH * (1 - lvl);
      ctx.strokeStyle = lvl === 0 ? 'rgba(255,255,255,0.12)' : 'rgba(255,255,255,0.06)';
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(padL, Math.round(y) + 0.5);
      ctx.lineTo(cssW - padR, Math.round(y) + 0.5);
      ctx.stroke();

      ctx.fillStyle = 'rgba(154, 164, 184, 0.7)';
      ctx.fillText(formatAxisRate(yMax * lvl), padL - 5, y);
    }

    // X-axis labels
    ctx.textBaseline = 'top';
    ctx.fillStyle = 'rgba(102, 112, 133, 0.9)';
    ctx.textAlign = 'left';
    const spanSec = Math.round(tSpan / 1000);
    ctx.fillText(
      spanSec >= 60 ? t('chartMinAgo', { m: Math.round(spanSec / 60) }) : t('chartSecAgo', { s: spanSec }),
      padL,
      padT + plotH + 4
    );
    ctx.textAlign = 'right';
    ctx.fillText(t('chartNow'), cssW - padR, padT + plotH + 4);

    // Dashed average line
    if (samples.length >= 2) {
      const avgY = toY(avg);
      ctx.save();
      ctx.setLineDash([3, 3]);
      ctx.strokeStyle = 'rgba(247, 41, 110, 0.55)';
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(padL, avgY);
      ctx.lineTo(cssW - padR, avgY);
      ctx.stroke();
      ctx.restore();
    }

    // Build path coordinates
    const pts = samples.map((s) => ({ x: toX(s.t), y: toY(s.rate) }));
    const isGpu = state.activeEngine === 'gpu';
    const lineColor = isGpu ? '#2dd4bf' : '#38bdf8';
    const fillTop = isGpu ? 'rgba(45, 212, 191, 0.28)' : 'rgba(56, 189, 248, 0.26)';
    const fillBot = isGpu ? 'rgba(45, 212, 191, 0.01)' : 'rgba(56, 189, 248, 0.01)';

    if (pts.length >= 2) {
      // Filled area under curve
      const grad = ctx.createLinearGradient(0, padT, 0, padT + plotH);
      grad.addColorStop(0, fillTop);
      grad.addColorStop(1, fillBot);
      ctx.beginPath();
      ctx.moveTo(pts[0].x, padT + plotH);
      ctx.lineTo(pts[0].x, pts[0].y);
      for (let i = 1; i < pts.length; i++) {
        ctx.lineTo(pts[i].x, pts[i].y);
      }
      ctx.lineTo(pts[pts.length - 1].x, padT + plotH);
      ctx.closePath();
      ctx.fillStyle = grad;
      ctx.fill();

      // Stroke line
      ctx.beginPath();
      ctx.moveTo(pts[0].x, pts[0].y);
      for (let i = 1; i < pts.length; i++) {
        ctx.lineTo(pts[i].x, pts[i].y);
      }
      ctx.strokeStyle = lineColor;
      ctx.lineWidth = 1.75;
      ctx.lineJoin = 'round';
      ctx.lineCap = 'round';
      ctx.stroke();
    }

    // Live dot on latest point
    const last = pts[pts.length - 1];
    ctx.beginPath();
    ctx.arc(last.x, last.y, 2.75, 0, Math.PI * 2);
    ctx.fillStyle = lineColor;
    ctx.fill();
  }

  function updateRunUi(forceSample) {
    const dt = Math.max(0.001, (performance.now() - state.runStats.startedAt) / 1000);
    const checked = state.runStats.checked;
    const speed = checked / dt;
    const p = state.runStats.currentProb;
    const chance = p > 0 ? (1 - Math.exp(-p * checked)) * 100 : 0;

    els.runChecked.textContent = checked.toLocaleString(I18N.getLang() === 'ru' ? 'ru-RU' : 'en-US');
    els.runSpeed.textContent = formatRate(speed);
    els.runElapsed.textContent = dt < 60 ? dt.toFixed(1) + ' ' + t('secUnit') : PATTERN.formatDuration(dt);
    els.runChance.textContent = chance >= 99.9 ? '99.9%' : chance.toFixed(chance < 1 ? 2 : 1) + '%';
    els.runProgressFill.style.width = Math.min(100, chance).toFixed(1) + '%';

    if (recordSpeedSample(Boolean(forceSample)) || forceSample) {
      drawSpeedChart();
    }
  }

  // ==================== Results Rendering & Export ====================
  function highlightAddressHtml(address, highlights) {
    const body = address.slice(3);
    if (!highlights || highlights.length === 0) {
      return '<span class="anat-static">ak_</span>' + escapeHtml(body);
    }
    // Sort and merge highlight intervals
    const ivs = highlights
      .map((h) => [Math.max(0, h.start), Math.min(body.length, h.end)])
      .filter(([s, e]) => e > s)
      .sort((a, b) => a[0] - b[0]);
    const merged = [];
    for (const iv of ivs) {
      if (merged.length && iv[0] <= merged[merged.length - 1][1]) {
        merged[merged.length - 1][1] = Math.max(merged[merged.length - 1][1], iv[1]);
      } else {
        merged.push(iv);
      }
    }
    let out = '<span class="anat-static">ak_</span>';
    let pos = 0;
    for (const [s, e] of merged) {
      if (s > pos) out += escapeHtml(body.slice(pos, s));
      out += '<span class="hl">' + escapeHtml(body.slice(s, e)) + '</span>';
      pos = e;
    }
    if (pos < body.length) out += escapeHtml(body.slice(pos));
    return out;
  }

  function updateResultsToolbar() {
    const n = state.results.length;
    els.resultsCount.textContent = String(n);
    els.resultsEmpty.hidden = n > 0;
    els.btnToggleKeys.disabled = n === 0;
    els.btnCopyAll.disabled = n === 0;
    els.btnExportTxt.disabled = n === 0;
    els.btnExportCsv.disabled = n === 0;
    els.btnExportJson.disabled = n === 0;
    els.btnClearResults.disabled = n === 0;
    els.btnToggleKeys.textContent = state.showAllKeys ? t('btnHideKeys') : t('btnShowKeys');
  }

  function formatSkDisplay(item) {
    return item.revealed
      ? item.secretKey
      : 'sk_' + '•'.repeat(28) + item.secretKey.slice(-6);
  }

  function updateResultRowReveal(el, item) {
    const valEl = el.querySelector('[data-sk-val]');
    const eyeBtn = el.querySelector('[data-act="eye"]');
    if (valEl) {
      valEl.textContent = formatSkDisplay(item);
      valEl.classList.toggle('masked', !item.revealed);
    }
    if (eyeBtn) {
      eyeBtn.textContent = item.revealed ? t('btnHide') : t('btnShow');
    }
  }

  function createResultElement(item, displayIdx) {
    const div = document.createElement('div');
    div.className = 'result-item';
    div.dataset.id = item.id;
    div.innerHTML =
      '<div class="result-top">' +
        '<div class="result-meta">' +
          '<strong>#' + displayIdx + '</strong>' +
          (item.matched ? '<span class="match-tag">' + escapeHtml(item.matched) + '</span>' : '') +
          '<span data-elapsed>' + escapeHtml(item.elapsedSec.toFixed(2) + ' ' + t('secUnit')) + '</span>' +
        '</div>' +
        '<button type="button" class="btn btn-ghost btn-sm" data-act="pair">' + escapeHtml(t('btnCopyPair')) + '</button>' +
      '</div>' +
      '<div class="kv-row">' +
        '<span class="kv-key ak">ak_</span>' +
        '<div class="kv-val">' + highlightAddressHtml(item.address, item.highlights) + '</div>' +
        '<div class="kv-btns">' +
          '<button type="button" class="btn btn-ghost btn-sm" data-act="ak">' + escapeHtml(t('btnCopy')) + '</button>' +
        '</div>' +
      '</div>' +
      '<div class="kv-row">' +
        '<span class="kv-key sk">sk_</span>' +
        '<div class="kv-val' + (item.revealed ? '' : ' masked') + '" data-sk-val>' + escapeHtml(formatSkDisplay(item)) + '</div>' +
        '<div class="kv-btns">' +
          '<button type="button" class="btn btn-ghost btn-sm" data-act="eye">' + escapeHtml(item.revealed ? t('btnHide') : t('btnShow')) + '</button>' +
          '<button type="button" class="btn btn-ghost btn-sm" data-act="sk">' + escapeHtml(t('btnCopy')) + '</button>' +
        '</div>' +
      '</div>';

    div.querySelector('[data-act="ak"]').addEventListener('click', () => copyText(item.address, t('toastCopiedAk')));
    div.querySelector('[data-act="sk"]').addEventListener('click', () => copyText(item.secretKey, t('toastCopiedSk')));
    div.querySelector('[data-act="pair"]').addEventListener('click', () =>
      copyText(item.address + '  ' + item.secretKey, t('toastCopiedPair'))
    );
    div.querySelector('[data-act="eye"]').addEventListener('click', () => {
      item.revealed = !item.revealed;
      updateResultRowReveal(div, item);
    });
    return div;
  }

  function prependResultItem(item, displayIdx) {
    const el = createResultElement(item, displayIdx);
    els.resultsList.prepend(el);
  }

  function renderResults() {
    updateResultsToolbar();
    els.resultsList.innerHTML = '';
    const n = state.results.length;
    state.results.forEach((item, idx) => {
      els.resultsList.appendChild(createResultElement(item, n - idx));
    });
  }

  function updateAllRevealStates() {
    updateResultsToolbar();
    const map = new Map(state.results.map((r) => [r.id, r]));
    els.resultsList.querySelectorAll('.result-item').forEach((el) => {
      const item = map.get(el.dataset.id);
      if (item) updateResultRowReveal(el, item);
    });
  }

  async function copyText(text, okMsg) {
    try {
      await navigator.clipboard.writeText(text);
      showToast(okMsg || t('toastCopied'));
    } catch (_) {
      const ta = document.createElement('textarea');
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
      showToast(okMsg || t('toastCopied'));
    }
  }

  function downloadFile(filename, content, mime) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  // ==================== Events ====================
  function bindEvents() {
    // Language switch
    document.querySelectorAll('.lang-btn').forEach((btn) => {
      btn.addEventListener('click', () => applyLanguage(btn.dataset.lang));
    });

    // Tabs
    document.querySelectorAll('.tab').forEach((tab) => {
      tab.addEventListener('click', () => {
        const mode = tab.dataset.mode;
        state.mode = mode;
        document.querySelectorAll('.tab').forEach((t) => {
          const active = t === tab;
          t.classList.toggle('active', active);
          t.setAttribute('aria-selected', String(active));
        });
        document.querySelectorAll('.tab-panel').forEach((p) => {
          p.classList.toggle('active', p.id === 'panel-' + mode);
        });
        if (mode === 'dictionary') updateDictionaryPreview();
        updateAnalysis();
      });
    });

    // Engine & threads
    els.threadsRange.max = String(maxCores);
    els.threadsRange.value = String(state.threads);
    els.threadsValue.textContent = String(state.threads);
    els.threadsRange.addEventListener('input', () => {
      state.threads = parseInt(els.threadsRange.value, 10) || 1;
      els.threadsValue.textContent = String(state.threads);
      updateAnalysis();
    });
    els.engineSelect.addEventListener('change', () => {
      state.enginePref = els.engineSelect.value;
      updateAnalysis();
    });
    els.btnBenchmark.addEventListener('click', runBenchmarks);

    // Parts inputs
    [els.inputPrefix, els.inputContains, els.inputSuffix].forEach((el) => {
      el.addEventListener('input', updateAnalysis);
    });
    els.btnFixBase58.addEventListener('click', () => {
      els.inputPrefix.value = B58.sanitizeBase58(els.inputPrefix.value);
      els.inputContains.value = B58.sanitizeBase58(els.inputContains.value);
      els.inputSuffix.value = B58.sanitizeBase58(els.inputSuffix.value);
      updateAnalysis();
      showToast(t('toastFixed'));
    });

    // Dictionary controls
    els.dictPosGroup.querySelectorAll('.seg-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.dictPosition = btn.dataset.pos;
        els.dictPosGroup.querySelectorAll('.seg-btn').forEach((b) => b.classList.toggle('active', b === btn));
        updateAnalysis();
      });
    });
    els.dictMinLen.addEventListener('input', () => {
      state.dictMinLen = parseInt(els.dictMinLen.value, 10);
      if (state.dictMinLen > state.dictMaxLen) {
        state.dictMaxLen = state.dictMinLen;
        els.dictMaxLen.value = String(state.dictMaxLen);
        els.dictMaxLenVal.textContent = String(state.dictMaxLen);
      }
      els.dictMinLenVal.textContent = String(state.dictMinLen);
      updateDictionaryPreview();
      updateAnalysis();
    });
    els.dictMaxLen.addEventListener('input', () => {
      state.dictMaxLen = parseInt(els.dictMaxLen.value, 10);
      if (state.dictMaxLen < state.dictMinLen) {
        state.dictMinLen = state.dictMaxLen;
        els.dictMinLen.value = String(state.dictMinLen);
        els.dictMinLenVal.textContent = String(state.dictMinLen);
      }
      els.dictMaxLenVal.textContent = String(state.dictMaxLen);
      updateDictionaryPreview();
      updateAnalysis();
    });
    els.dictCustomWords.addEventListener('input', () => {
      updateDictionaryPreview();
      updateAnalysis();
    });

    // Mask & Regex inputs
    els.inputMask.addEventListener('input', updateAnalysis);
    els.inputRegex.addEventListener('input', updateAnalysis);

    // Preset chips
    document.querySelectorAll('[data-preset]').forEach((chip) => {
      chip.addEventListener('click', () => {
        const type = chip.dataset.preset;
        if (type === 'parts') {
          els.inputPrefix.value = chip.dataset.prefix || '';
          els.inputContains.value = chip.dataset.contains || '';
          els.inputSuffix.value = chip.dataset.suffix || '';
        } else if (type === 'mask') {
          els.inputMask.value = chip.dataset.mask || '';
        } else if (type === 'regex') {
          els.inputRegex.value = chip.dataset.regex || '';
        }
        updateAnalysis();
      });
    });

    // Shared options
    els.chkCaseSensitive.addEventListener('change', () => {
      state.caseSensitive = els.chkCaseSensitive.checked;
      updateDictionaryPreview();
      updateAnalysis();
    });

    document.addEventListener('visibilitychange', () => {
      if (document.visibilityState === 'visible' && state.running) {
        requestWakeLock();
      } else {
        updateWakeLockUi();
      }
    });

    window.addEventListener('resize', () => {
      if (!els.runStatus.hidden) drawSpeedChart();
    });

    els.outputModeGroup.querySelectorAll('.seg-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.outputMode = btn.dataset.out;
        els.outputModeGroup.querySelectorAll('.seg-btn').forEach((b) => b.classList.toggle('active', b === btn));
        els.targetCountWrap.hidden = state.outputMode !== 'list';
        updateAnalysis();
      });
    });
    els.inputTargetCount.addEventListener('input', () => {
      const v = parseInt(els.inputTargetCount.value, 10);
      state.targetCount = Number.isFinite(v) && v >= 0 ? Math.min(1000, v) : 0;
      updateAnalysis();
    });

    // Start/Stop
    els.btnStartStop.addEventListener('click', () => {
      if (state.running) stopGeneration();
      else startGeneration();
    });

    // Results actions
    els.btnToggleKeys.addEventListener('click', () => {
      state.showAllKeys = !state.showAllKeys;
      for (const r of state.results) r.revealed = state.showAllKeys;
      updateAllRevealStates();
    });
    els.btnCopyAll.addEventListener('click', () => {
      const txt = state.results.map((r) => r.address + '\t' + r.secretKey).join('\n');
      copyText(txt, t('toastCopiedAll', { count: state.results.length }));
    });
    els.btnExportTxt.addEventListener('click', () => {
      const txt = state.results
        .map((r) => r.address + '  ' + r.secretKey + (r.matched ? '  # ' + r.matched : ''))
        .join('\n');
      downloadFile('aeternity-vanity-keys.txt', txt + '\n', 'text/plain;charset=utf-8');
    });
    els.btnExportCsv.addEventListener('click', () => {
      const rows = ['address,secret_key,matched,found_at'];
      for (const r of state.results) {
        rows.push(
          '"' + r.address + '","' + r.secretKey + '","' + (r.matched || '').replace(/"/g, '""') + '","' + r.foundAt + '"'
        );
      }
      downloadFile('aeternity-vanity-keys.csv', rows.join('\n') + '\n', 'text/csv;charset=utf-8');
    });
    els.btnExportJson.addEventListener('click', () => {
      const data = state.results.map((r) => ({
        address: r.address,
        secretKey: r.secretKey,
        matched: r.matched,
        foundAt: r.foundAt,
      }));
      downloadFile('aeternity-vanity-keys.json', JSON.stringify(data, null, 2) + '\n', 'application/json;charset=utf-8');
    });
    els.btnClearResults.addEventListener('click', () => {
      if (state.results.length === 0) return;
      state.results = [];
      renderResults();
    });
  }

  // ==================== Init ====================
  I18N.applyDom();
  updateLangButtons();
  renderDictionaryCategories();
  updateDictionaryPreview();
  bindEvents();
  refreshGpuStatusBadge();
  updateWakeLockUi();
  els.btnStartStop.textContent = t('btnStart');
  updateAnalysis();
  updateResultsToolbar();
  runBenchmarks();
})();
