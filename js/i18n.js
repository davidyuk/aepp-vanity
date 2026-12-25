/**
 * Lightweight RU/EN i18n module with automatic browser language detection.
 * - Priority: saved user preference (localStorage) -> navigator.languages / navigator.language.
 * - Any browser language starting with 'ru' defaults to Russian; all others default to English.
 */
(function (root) {
  'use strict';

  const STORAGE_KEY = 'ae-vanity-lang';
  const SUPPORTED = ['ru', 'en'];

  const MESSAGES = {
    ru: {
      // Meta / Header
      pageTitle: 'AE Fancy Address Generator — Красивые адреса æternity (WebGPU / CPU)',
      pageDesc: '100% локальный генератор красивых криптовалютных адресов æternity (ak_ / sk_) с ускорением через WebGPU, оценкой времени, масками и словарём английских слов.',
      subtitleHtml: 'Генерация красивых адресов <code>ak_</code> и ключей <code>sk_</code> æternity — локально в браузере',
      badgeLocal: '100% локально',
      badgeLocalTitle: 'Нет запросов на сервер — все ключи генерируются только на вашем устройстве',
      gpuChecking: 'Проверка WebGPU…',
      gpuReady: 'WebGPU: {name}',
      gpuReadyTitle: 'GPU скорость: ~{prefix} (префикс) / ~{full} (полный Base58)',
      cpuMode: 'CPU режим',
      cpuNoWebGpu: 'CPU (нет WebGPU)',
      cpuNoWebGpuTitle: 'Для WebGPU используйте Chrome / Edge 113+ или Safari 26+.',

      // Engine bar
      engineAria: 'Настройки движка и производительности',
      engineLabel: 'Движок',
      engineAuto: 'Авто (WebGPU если доступен)',
      engineGpu: 'WebGPU (GPU)',
      engineCpu: 'CPU (Web Workers)',
      threadsLabel: 'Потоки CPU:',
      speedLabel: 'Скорость',
      measuring: 'замер…',
      btnBenchmark: 'Замерить скорость',
      btnBenchmarkTitle: 'Перемерить скорость CPU и WebGPU',

      // Tabs
      tabsAria: 'Режим задания шаблона',
      tabParts: 'По частям',
      tabDict: 'Словарь EN / NSFW',
      tabMask: 'Маска',
      tabRegex: 'RegExp',

      // Parts
      anatomyAria: 'Превью структуры адреса',
      slotPrefix: 'начало',
      slotContains: 'внутри',
      slotSuffix: 'конец',
      labelPrefixHtml: 'Начало (после <code>ak_</code>)',
      placeholderPrefix: 'например: 2cat',
      hintPrefixHtml: '~49.4% адресов начинаются с <code>2</code>',
      labelContains: 'В середине (где угодно)',
      placeholderContains: 'например: love',
      hintContains: 'Подстрока в любой позиции',
      labelSuffix: 'Конец адреса',
      placeholderSuffix: 'например: 777',
      hintSuffix: 'Последние символы',
      examplesLabel: 'Примеры:',
      btnFixBase58: 'Исправить символы',
      toastFixed: 'Недопустимые символы удалены/заменены',

      // Dictionary
      dictWhereLabel: 'Где искать слово из словаря',
      dictPosPrefix1Html: 'После <code>ak_?</code> <span class="seg-tag">×55 быстрее</span>',
      dictPosPrefixHtml: 'Сразу после <code>ak_</code>',
      dictPosSuffix: 'В конце',
      dictPosContains: 'Где угодно',
      dictCatLabel: 'Категории английских слов (валидных для Base58)',
      dictMinLen: 'Мин. длина:',
      dictMaxLen: 'Макс. длина:',
      dictCustomLabel: 'Свои слова (через запятую или пробел)',
      dictCustomPlaceholder: 'например: denis, alpha, rekt, bitch',
      dictActiveWordsPrefix: 'Активные слова (',
      dictActiveWordsSuffix: ') — показать список',
      dictMoreWords: '+ ещё {count}',

      // Mask
      maskLabelHtml: 'Шаблон (маска после <code>ak_</code>)',
      maskLegendAny: 'любые символы',
      maskLegendOne: '1 любой символ Base58',
      maskLegendDigitHtml: 'цифра <code>1–9</code>',
      maskLegendLetter: 'буква Base58',

      // Regex
      regexLabelHtml: 'Регулярное выражение (применяется к части после <code>ak_</code>)',

      // Shared options
      caseSensitive: 'Учитывать регистр',
      wakeLockActive: 'Wake Lock активен — экран не погаснет от бездействия',
      wakeLockInactive: 'Wake Lock приостановлен (вкладка скрыта или заблокирована)',
      resultLabel: 'Результат:',
      outSingle: 'Один',
      outList: 'Список',
      targetCountTitle: '0 = без лимита (до остановки)',
      targetCountHint: 'шт. (0 = ∞)',

      // ETA panel
      etaAria: 'Оценка времени и управление генерацией',
      etaTitle: 'Оценка перед запуском',
      etaNotSet: 'Не задано',
      etaHeroLabel: 'Ожидаемое время (50% шанс)',
      etaConfigure: 'Настройте условие',
      diffInstant: 'мгновенно',
      diffSec: 'сек',
      diffMin: 'мин',
      diffHours: 'часы',
      diffForever: 'вечность',
      statProb: 'Вероятность',
      statAttempts: 'Попыток (50%)',
      statMean: 'Среднее (63%)',
      stat95: '95% шанс за',
      oddsOneIn: '1 из {n}',
      etaInfiniteHint: ' (до остановки, показано на 1 шт.)',
      etaPieces: ' шт.',
      btnStart: 'Запустить генерацию',
      btnStop: 'Остановить',
      runChecked: 'Проверено:',
      runSpeed: 'Скорость:',
      runElapsed: 'Время:',
      runChance: 'Шанс:',
      chartTitle: 'Скорость (последние 5 мин)',
      chartAria: 'График скорости генерации за последние 5 минут',
      chartStats: 'ср. {avg} · пик {peak}',
      chartCollecting: 'сбор данных…',
      chartMinAgo: '-{m} мин',
      chartSecAgo: '-{s} с',
      chartNow: 'сейчас',

      // Results
      resultsAria: 'Найденные адреса и ключи',
      resultsTitle: 'Найденные пары',
      resultsSubtitleHtml: 'Формат: адрес <code>ak_...</code> и приватный ключ <code>sk_...</code> (32-byte Ed25519 Base58Check)',
      btnShowKeys: 'Показать sk_',
      btnHideKeys: 'Скрыть sk_',
      btnCopyAll: 'Копировать все',
      btnClear: 'Очистить',
      emptyTitleHtml: 'Здесь появятся найденные пары <code>ak_</code> — <code>sk_</code>',
      emptyDesc: 'Настройте шаблон выше, проверьте оценку времени и нажмите «Запустить генерацию».',
      btnCopyPair: 'Копировать пару',
      btnCopy: 'Копировать',
      btnShow: 'Показать',
      btnHide: 'Скрыть',
      secUnit: 'с',
      unitPerSec: '/с',
      rateM: ' М/с',
      rateK: ' тыс./с',
      ratePerSec: '/с',

      // Toasts
      toastCopied: 'Скопировано',
      toastCopiedAk: 'Адрес скопирован',
      toastCopiedSk: 'Приватный ключ sk_ скопирован',
      toastCopiedPair: 'Пара ak_ / sk_ скопирована',
      toastCopiedAll: 'Скопировано пар: {count}',
      toastFoundOne: 'Адрес найден!',
      toastFoundMany: 'Найдено: {count} шт.',
      toastGpuFallback: 'WebGPU остановлен — переключение на CPU',

      // Info card
      infoSummary: 'Как работает ускорение WebGPU, формат ключей æternity и безопасность',
      infoGpuTitle: 'Ускорение через GPU (WebGPU)',
      infoGpuHtml: 'Встроенный WGSL-шейдер выполняет настоящий <code>SHA-512</code> и умножение точки на кривой <code>Ed25519</code> с предвычисленной таблицей Niels (8-битные окна — всего 32 сложения), развёрнутым <code>fe_mul</code>/<code>fe_sq</code>, пакетной инверсией Монтгомери и асинхронным конвейером <code>ping-pong</code>. Для префиксов используется бинарный поиск по диапазонам публичного ключа, для суффиксов — быстрый фильтр <code>mod 58²</code>, для словаря — <code>O(1)</code> индекс пар символов. Каждое совпадение с GPU повторно проверяется на CPU.',
      infoFormatTitleHtml: 'Точность формата <code>ak_</code> / <code>sk_</code>',
      infoFormatHtml: 'Генерируются стандартные 32-байтовые Ed25519 seed-ключи с двойным <code>SHA-256</code> checksum и кодированием <code>Base58Check</code>: совместимо с <code>@aeternity/aepp-sdk</code> v14+ и Superhero Wallet. Из алфавита Base58 исключены символы <code>0</code>, <code>O</code>, <code>I</code>, <code>l</code>.',
      infoWhy2TitleHtml: 'Почему <code>ak_2…</code> намного быстрее?',
      infoWhy2Html: '36-байтовая строка (32 байта ключа + 4 байта checksum) почти поровну делится между длиной 50 символов (<strong>48.56%</strong> — все начинаются с <code>2</code>!) и длиной 49 символов (<strong>50.56%</strong> — любая буква/цифра <code>2..z</code> по <strong>0.89%</strong>). Поэтому префикс <code>ak_2cat</code> находится примерно в <strong>55× быстрее</strong>, чем <code>ak_cat</code>.',
      infoSecTitle: 'Безопасность',
      infoSecHtml: 'Страница полностью статична (подходит для GitHub Pages и офлайн-использования). Приватные ключи никогда не покидают браузер. Начальные seed создаются через <code>crypto.getRandomValues</code>. Храните <code>sk_</code> в тайне и не отправляйте крупные суммы без резервной копии.',

      // Validation messages (app.js / pattern.js / gpu-engine.js)
      warnGpuUnavailable: 'WebGPU недоступен ({reason}). Генерация автоматически пойдёт на CPU.',
      warnGpuModeCpu: 'Этот режим использует CPU Web Workers для полной точности.',
      errGpuUnsupported: 'Браузер не поддерживает WebGPU (попробуйте Chrome/Edge 113+ или Safari 26+).',
      errGpuNoAdapter: 'Не удалось получить WebGPU-адаптер.',
      errGpuCompile: 'Ошибка компиляции WGSL: {msg}',
      errGpuSelfTest: 'Самопроверка WebGPU шейдера не прошла — переключение на CPU.',
      errGpuPattern: 'Данный шаблон не поддерживается на GPU — используется CPU.',
      reasonFallbackCpu: 'используется CPU',
      reasonNoWebGpu: 'браузер не поддерживает WebGPU',
      reasonUnavailable: 'недоступен',

      // Pattern analyzer
      patEmptyParts: 'Укажите хотя бы одно условие: начало, середину или конец адреса.',
      patAnyAddress: 'Любой адрес',
      patFieldStart: 'Начало',
      patFieldMid: 'Середина',
      patFieldEnd: 'Конец',
      patMixedL: '«{ch}» (в Base58 есть только заглавная L)',
      patMixedI: '«{ch}» (в Base58 есть только строчная i)',
      patMixedNote: 'Поле «{label}»: учтено ограничение Base58 — {list}.',
      patInvalidB58: 'Символы, невозможные в Base58: {list}. В адресах æternity нет символов 0, O, I, l.',
      patTooLong: 'Суммарная длина начала и конца превышает максимальную длину адреса (50 символов).',
      patFirstCharTip: 'Адреса ak_ начинаются с «2» в ~49.4% случаев, а с «{ch}» — только в ~0.89% случаев (длина 49). Чтобы ускорить поиск в ~55×, попробуйте «2{prefix}» или режим «После ak_?».',
      patRare2xTip: 'Комбинация «{p2}» встречается реже, чем «21»–«2w», так как 50-символьные адреса заканчиваются примерно на «2w».',
      patSumStart: 'нач. «{v}»',
      patSumMid: 'внутри «{v}»',
      patSumEnd: 'кон. «{v}»',
      patDictEmptyErr: 'Выберите хотя бы одну категорию словаря или добавьте свои слова.',
      patDictEmptySum: 'Пустой словарь',
      patDictNoValid: 'Ни одно слово из выбранного набора не подходит для Base58 с текущими настройками регистра.',
      patDictPrefixTip: 'Совет: «ak_2слово» (режим «После ak_?») находится примерно в ~10–55× быстрее, потому что ~49% всех адресов начинаются с «2».',
      patDictPosPrefix: 'сразу после ak_',
      patDictPosPrefix1: 'после ak_?',
      patDictPosSuffix: 'в конце адреса',
      patDictPosContains: 'где угодно',
      patDictSum: '{count} слов ({pos})',
      patMaskEmpty: 'Введите маску, например: 2cat* или *777 или 2??win.',
      patMaskEmptySum: 'Пустая маска',
      patMaskInvalid: 'Невозможные символы Base58 в маске: {list}',
      patMaskTooLong: 'Фиксированная часть маски длиннее максимального адреса (50 символов).',
      patMaskCpu: 'Сложная маска выполняется на CPU (все ядра Web Workers) для максимальной точности.',
      patMaskSum: 'маска «{mask}»',
      patRegexEmpty: 'Введите регулярное выражение для части адреса после ak_.',
      patRegexEmptySum: 'Пустое Regex',
      patRegexSyntax: 'Ошибка синтаксиса RegExp: {msg}',
      patRegexExact: 'Regex выполняется на CPU (Web Workers). Вероятность рассчитана точно.',
      patRegexApprox: 'Regex выполняется на CPU (Web Workers). Оценка вероятности приблизительная (Монте-Карло).',
      patUnknownMode: 'Неизвестный режим поиска',

      // Duration & number formatting
      durInstant: 'мгновенно',
      durMs: '{v} мс',
      durSec: '{v} сек',
      durMin: '{v} мин',
      durHour: '{v} ч',
      durDay: '{v} дн',
      durYear: '{v} лет',
      durKYear: '{v} тыс. лет',
      durMYear: '{v} млн лет',
      durBYear: '{v} млрд лет',
      durGtBYear: '>{v} млрд лет',
      numK: '{v} тыс.',
      numM: '{v} млн',
      numB: '{v} млрд',
      numT: '{v} трлн',
    },

    en: {
      // Meta / Header
      pageTitle: 'AE Fancy Address Generator — æternity Vanity Addresses (WebGPU / CPU)',
      pageDesc: '100% client-side æternity vanity address generator (ak_ / sk_) with WebGPU acceleration, ETA estimation, masks, and an English word dictionary.',
      subtitleHtml: 'Generate fancy æternity <code>ak_</code> addresses &amp; <code>sk_</code> keys — locally in your browser',
      badgeLocal: '100% local',
      badgeLocalTitle: 'Zero server requests — all keys are generated exclusively on your device',
      gpuChecking: 'Checking WebGPU…',
      gpuReady: 'WebGPU: {name}',
      gpuReadyTitle: 'GPU speed: ~{prefix} (prefix) / ~{full} (full Base58)',
      cpuMode: 'CPU mode',
      cpuNoWebGpu: 'CPU (no WebGPU)',
      cpuNoWebGpuTitle: 'For WebGPU, use Chrome / Edge 113+ or Safari 26+.',

      // Engine bar
      engineAria: 'Engine and performance settings',
      engineLabel: 'Engine',
      engineAuto: 'Auto (WebGPU if available)',
      engineGpu: 'WebGPU (GPU)',
      engineCpu: 'CPU (Web Workers)',
      threadsLabel: 'CPU threads:',
      speedLabel: 'Speed',
      measuring: 'measuring…',
      btnBenchmark: 'Benchmark',
      btnBenchmarkTitle: 'Re-measure CPU and WebGPU throughput',

      // Tabs
      tabsAria: 'Pattern matching mode',
      tabParts: 'By parts',
      tabDict: 'Dictionary EN / NSFW',
      tabMask: 'Mask',
      tabRegex: 'RegExp',

      // Parts
      anatomyAria: 'Address structure preview',
      slotPrefix: 'start',
      slotContains: 'middle',
      slotSuffix: 'end',
      labelPrefixHtml: 'Start (after <code>ak_</code>)',
      placeholderPrefix: 'e.g. 2cat',
      hintPrefixHtml: '~49.4% of addresses start with <code>2</code>',
      labelContains: 'Middle (anywhere)',
      placeholderContains: 'e.g. love',
      hintContains: 'Substring at any position',
      labelSuffix: 'End of address',
      placeholderSuffix: 'e.g. 777',
      hintSuffix: 'Trailing characters',
      examplesLabel: 'Examples:',
      btnFixBase58: 'Fix characters',
      toastFixed: 'Invalid Base58 characters removed/replaced',

      // Dictionary
      dictWhereLabel: 'Where to match dictionary words',
      dictPosPrefix1Html: 'After <code>ak_?</code> <span class="seg-tag">×55 faster</span>',
      dictPosPrefixHtml: 'Right after <code>ak_</code>',
      dictPosSuffix: 'At the end',
      dictPosContains: 'Anywhere',
      dictCatLabel: 'English word categories (Base58-valid)',
      dictMinLen: 'Min length:',
      dictMaxLen: 'Max length:',
      dictCustomLabel: 'Custom words (comma or space separated)',
      dictCustomPlaceholder: 'e.g. denis, alpha, rekt, bitch',
      dictActiveWordsPrefix: 'Active words (',
      dictActiveWordsSuffix: ') — show list',
      dictMoreWords: '+ {count} more',

      // Mask
      maskLabelHtml: 'Template (mask after <code>ak_</code>)',
      maskLegendAny: 'any characters',
      maskLegendOne: '1 any Base58 char',
      maskLegendDigitHtml: 'digit <code>1–9</code>',
      maskLegendLetter: 'Base58 letter',

      // Regex
      regexLabelHtml: 'Regular expression (matched against body after <code>ak_</code>)',

      // Shared options
      caseSensitive: 'Case-sensitive',
      wakeLockActive: 'Wake Lock active — screen stays awake while idle',
      wakeLockInactive: 'Wake Lock paused (tab hidden or locked)',
      resultLabel: 'Output:',
      outSingle: 'Single',
      outList: 'List',
      targetCountTitle: '0 = unlimited (until stopped)',
      targetCountHint: 'items (0 = ∞)',

      // ETA panel
      etaAria: 'Time estimate and generation controls',
      etaTitle: 'Estimated before start',
      etaNotSet: 'Not set',
      etaHeroLabel: 'Expected time (50% chance)',
      etaConfigure: 'Configure a pattern',
      diffInstant: 'instant',
      diffSec: 'sec',
      diffMin: 'min',
      diffHours: 'hours',
      diffForever: 'forever',
      statProb: 'Probability',
      statAttempts: 'Attempts (50%)',
      statMean: 'Average (63%)',
      stat95: '95% chance in',
      oddsOneIn: '1 in {n}',
      etaInfiniteHint: ' (until stopped, shown per 1 item)',
      etaPieces: ' items',
      btnStart: 'Start generation',
      btnStop: 'Stop',
      runChecked: 'Checked:',
      runSpeed: 'Speed:',
      runElapsed: 'Elapsed:',
      runChance: 'Chance:',
      chartTitle: 'Speed (last 5 min)',
      chartAria: 'Generation speed chart over the last 5 minutes',
      chartStats: 'avg {avg} · peak {peak}',
      chartCollecting: 'collecting…',
      chartMinAgo: '-{m}m',
      chartSecAgo: '-{s}s',
      chartNow: 'now',

      // Results
      resultsAria: 'Found addresses and keys',
      resultsTitle: 'Found pairs',
      resultsSubtitleHtml: 'Format: <code>ak_...</code> address and <code>sk_...</code> secret key (32-byte Ed25519 Base58Check)',
      btnShowKeys: 'Show sk_',
      btnHideKeys: 'Hide sk_',
      btnCopyAll: 'Copy all',
      btnClear: 'Clear',
      emptyTitleHtml: 'Found <code>ak_</code> — <code>sk_</code> pairs will appear here',
      emptyDesc: 'Configure your pattern above, check the ETA, and click “Start generation”.',
      btnCopyPair: 'Copy pair',
      btnCopy: 'Copy',
      btnShow: 'Show',
      btnHide: 'Hide',
      secUnit: 's',
      unitPerSec: '/s',
      rateM: ' M/s',
      rateK: ' K/s',
      ratePerSec: '/s',

      // Toasts
      toastCopied: 'Copied',
      toastCopiedAk: 'Address copied',
      toastCopiedSk: 'Secret key sk_ copied',
      toastCopiedPair: 'Pair ak_ / sk_ copied',
      toastCopiedAll: 'Copied pairs: {count}',
      toastFoundOne: 'Address found!',
      toastFoundMany: 'Found: {count} items',
      toastGpuFallback: 'WebGPU stopped — switching to CPU',

      // Info card
      infoSummary: 'How WebGPU acceleration works, æternity key format, and security',
      infoGpuTitle: 'GPU acceleration (WebGPU)',
      infoGpuHtml: 'The built-in WGSL compute shader runs real <code>SHA-512</code> and <code>Ed25519</code> fixed-base scalar multiplication (8-bit Niels table — just 32 additions, unrolled <code>fe_mul</code>/<code>fe_sq</code>, Montgomery batch inversion, and a double-buffered <code>ping-pong</code> pipeline) on the GPU. Prefixes use binary search over 256-bit pubkey ranges, suffixes use a fast <code>mod 58²</code> pre-filter, and dictionaries use an <code>O(1)</code> 2-char bucket index. Every GPU hit is re-verified on CPU.',
      infoFormatTitleHtml: 'Exact <code>ak_</code> / <code>sk_</code> format',
      infoFormatHtml: 'Generates standard 32-byte Ed25519 seed keys with double <code>SHA-256</code> checksum and <code>Base58Check</code> encoding, compatible with <code>@aeternity/aepp-sdk</code> v14+ and Superhero Wallet. The Base58 alphabet excludes <code>0</code>, <code>O</code>, <code>I</code>, and <code>l</code>.',
      infoWhy2TitleHtml: 'Why is <code>ak_2…</code> so much faster?',
      infoWhy2Html: 'A 36-byte payload (32-byte key + 4-byte checksum) splits roughly evenly between 50-char strings (<strong>48.56%</strong> — all starting with <code>2</code>!) and 49-char strings (<strong>50.56%</strong> — any char <code>2..z</code> at <strong>0.89%</strong> each). So prefix <code>ak_2cat</code> is roughly <strong>55× faster</strong> than <code>ak_cat</code>.',
      infoSecTitle: 'Security',
      infoSecHtml: 'This page is 100% static (ready for GitHub Pages and offline use). Secret keys never leave your browser. Base seeds are generated via <code>crypto.getRandomValues</code>. Keep <code>sk_</code> private and always back it up before sending significant funds.',

      // Validation messages
      warnGpuUnavailable: 'WebGPU is unavailable ({reason}). Generation will automatically run on CPU.',
      warnGpuModeCpu: 'This mode uses CPU Web Workers for exact matching.',
      errGpuUnsupported: 'Browser does not support WebGPU (try Chrome/Edge 113+ or Safari 26+).',
      errGpuNoAdapter: 'Failed to acquire a WebGPU adapter.',
      errGpuCompile: 'WGSL compilation error: {msg}',
      errGpuSelfTest: 'WebGPU shader self-test failed — switching to CPU.',
      errGpuPattern: 'This pattern is not supported on GPU — using CPU.',
      reasonFallbackCpu: 'falling back to CPU',
      reasonNoWebGpu: 'browser does not support WebGPU',
      reasonUnavailable: 'unavailable',

      // Pattern analyzer
      patEmptyParts: 'Enter at least one condition: start, middle, or end of the address.',
      patAnyAddress: 'Any address',
      patFieldStart: 'Start',
      patFieldMid: 'Middle',
      patFieldEnd: 'End',
      patMixedL: '“{ch}” (only uppercase L exists in Base58)',
      patMixedI: '“{ch}” (only lowercase i exists in Base58)',
      patMixedNote: 'Field “{label}”: Base58 constraint applied — {list}.',
      patInvalidB58: 'Characters not allowed in Base58: {list}. æternity addresses exclude 0, O, I, l.',
      patTooLong: 'Combined length of start and end exceeds maximum address length (50 chars).',
      patFirstCharTip: 'ak_ addresses start with “2” ~49.4% of the time, vs only ~0.89% for “{ch}” (length 49). For ~55× faster search, try “2{prefix}” or “After ak_?” mode.',
      patRare2xTip: 'Combination “{p2}” is rarer than “21”–“2w” because 50-char addresses end around “2w”.',
      patSumStart: 'start “{v}”',
      patSumMid: 'mid “{v}”',
      patSumEnd: 'end “{v}”',
      patDictEmptyErr: 'Select at least one dictionary category or add custom words.',
      patDictEmptySum: 'Empty dictionary',
      patDictNoValid: 'No words in the selected set are valid Base58 with the current case setting.',
      patDictPrefixTip: 'Tip: “ak_2word” (“After ak_?” mode) is ~10–55× faster because ~49% of all addresses start with “2”.',
      patDictPosPrefix: 'right after ak_',
      patDictPosPrefix1: 'after ak_?',
      patDictPosSuffix: 'at end',
      patDictPosContains: 'anywhere',
      patDictSum: '{count} words ({pos})',
      patMaskEmpty: 'Enter a mask, e.g. 2cat*, *777, or 2??win.',
      patMaskEmptySum: 'Empty mask',
      patMaskInvalid: 'Invalid Base58 characters in mask: {list}',
      patMaskTooLong: 'Fixed part of mask exceeds maximum address length (50 chars).',
      patMaskCpu: 'Complex mask runs on CPU (all Web Workers) for exact matching.',
      patMaskSum: 'mask “{mask}”',
      patRegexEmpty: 'Enter a regular expression for the address body after ak_.',
      patRegexEmptySum: 'Empty Regex',
      patRegexSyntax: 'RegExp syntax error: {msg}',
      patRegexExact: 'Regex runs on CPU (Web Workers). Probability calculated exactly.',
      patRegexApprox: 'Regex runs on CPU (Web Workers). Probability estimated via Monte-Carlo.',
      patUnknownMode: 'Unknown search mode',

      // Duration & number formatting
      durInstant: 'instant',
      durMs: '{v} ms',
      durSec: '{v} s',
      durMin: '{v} min',
      durHour: '{v} h',
      durDay: '{v} d',
      durYear: '{v} yr',
      durKYear: '{v}K yr',
      durMYear: '{v}M yr',
      durBYear: '{v}B yr',
      durGtBYear: '>{v}B yr',
      numK: '{v}K',
      numM: '{v}M',
      numB: '{v}B',
      numT: '{v}T',
    },
  };

  function detectLang() {
    try {
      const saved = typeof localStorage !== 'undefined' && localStorage.getItem(STORAGE_KEY);
      if (saved && SUPPORTED.includes(saved)) return saved;
    } catch (_) {
      // ignore storage errors
    }
    if (typeof navigator !== 'undefined') {
      const list = Array.isArray(navigator.languages) && navigator.languages.length
        ? navigator.languages
        : (navigator.language ? [navigator.language] : []);
      if (list.length > 0) {
        const primary = String(list[0] || '').toLowerCase();
        if (primary.startsWith('ru')) return 'ru';
        return 'en';
      }
    }
    return 'en';
  }

  let currentLang = detectLang();

  function getLang() {
    return currentLang;
  }

  function setLang(lang) {
    if (!SUPPORTED.includes(lang)) return currentLang;
    currentLang = lang;
    try {
      if (typeof localStorage !== 'undefined') localStorage.setItem(STORAGE_KEY, lang);
    } catch (_) {
      // ignore
    }
    applyDom();
    return currentLang;
  }

  function t(key, params) {
    const dict = MESSAGES[currentLang] || MESSAGES.en;
    let str = dict[key];
    if (str === undefined) str = MESSAGES.ru[key];
    if (str === undefined) return key;
    if (params) {
      str = str.replace(/\{(\w+)\}/g, (_, k) => (params[k] !== undefined ? String(params[k]) : ''));
    }
    return str;
  }

  function applyDom(doc) {
    const d = doc || (typeof document !== 'undefined' ? document : null);
    if (!d) return;
    d.documentElement.lang = currentLang;
    d.title = t('pageTitle');
    const metaDesc = d.querySelector('meta[name="description"]');
    if (metaDesc) metaDesc.setAttribute('content', t('pageDesc'));

    d.querySelectorAll('[data-i18n]').forEach((el) => {
      el.textContent = t(el.dataset.i18n);
    });
    d.querySelectorAll('[data-i18n-html]').forEach((el) => {
      el.innerHTML = t(el.dataset.i18nHtml);
    });
    d.querySelectorAll('[data-i18n-placeholder]').forEach((el) => {
      el.setAttribute('placeholder', t(el.dataset.i18nPlaceholder));
    });
    d.querySelectorAll('[data-i18n-title]').forEach((el) => {
      el.setAttribute('title', t(el.dataset.i18nTitle));
    });
    d.querySelectorAll('[data-i18n-aria]').forEach((el) => {
      el.setAttribute('aria-label', t(el.dataset.i18nAria));
    });
  }

  const api = {
    STORAGE_KEY,
    SUPPORTED,
    detectLang,
    getLang,
    setLang,
    t,
    applyDom,
  };

  root.AEI18n = api;
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  }
})(typeof self !== 'undefined' ? self : globalThis);
