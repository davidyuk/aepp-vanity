/**
 * Pattern parser, Base58 validator, EXACT probability & ETA estimator,
 * fast CPU matcher, GPU filter compiler, and UI match highlighter.
 *
 * Supported modes:
 * 1. 'parts'      — Visual anatomy builder: prefix, contains (middle), suffix
 * 2. 'mask'       — Template mask after ak_:
 *                   * = any sequence of chars
 *                   ? = any single Base58 char
 *                   # = any digit 1-9
 *                   @ = any Base58 letter (A-Z, a-z without O, I, l)
 *                   literal chars = exact (or case-insensitive)
 * 3. 'dictionary' — English & NSFW dictionary words at:
 *                   - 'prefix' (immediately after ak_, e.g. ak_fuck...)
 *                   - 'prefix1' (after ak_<any 1 char>, e.g. ak_2fuck... — MUCH faster!)
 *                   - 'suffix' (at the very end, e.g. ...fuck)
 *                   - 'contains' (anywhere)
 * 4. 'regex'      — Raw JavaScript RegExp applied to body (after ak_)
 */
(function (root) {
  'use strict';

  const B58 = root.AEBase58 || (typeof require !== 'undefined' ? require('./base58.js') : null);
  const ALPHABET = B58.ALPHABET;
  const DIGITS_58 = '123456789';
  const LETTERS_58 = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  const UPPER_58 = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
  const LOWER_58 = 'abcdefghijkmnopqrstuvwxyz';

  function escapeRegex(str) {
    return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }

  /**
   * Build case variants for a Base58 prefix string, capped at `limit` to avoid
   * exponential blowup on very long case-insensitive prefixes.
   */
  function expandCaseVariants(str, caseSensitive, limit) {
    const maxV = limit || 512;
    let variants = [''];
    for (let i = 0; i < str.length; i++) {
      const choices = B58.getValidCharCases(str[i], caseSensitive);
      if (choices.length === 0) return { variants: [], overflow: false };
      if (variants.length * choices.length > maxV) {
        return { variants: null, overflow: true };
      }
      const next = [];
      for (let v = 0; v < variants.length; v++) {
        for (let c = 0; c < choices.length; c++) {
          next.push(variants[v] + choices[c]);
        }
      }
      variants = next;
    }
    return { variants, overflow: false };
  }

  /**
   * Effective probability multiplier for a single character position in
   * uniform Base58 space (58 symbols total).
   */
  function charProbability(ch, caseSensitive) {
    if (ch === '?') return 1;
    if (ch === '#') return DIGITS_58.length / 58;
    if (ch === '@') return LETTERS_58.length / 58;
    const choices = B58.getValidCharCases(ch, caseSensitive);
    return choices.length / 58;
  }

  /**
   * Exact probability for a prefix string (possibly case-insensitive),
   * optionally skipping `skipFirst` leading characters (0 or 1).
   */
  function computePrefixProbability(prefix, caseSensitive, skipFirst) {
    if (!prefix) return 1;
    const skip = skipFirst || 0;
    const expanded = expandCaseVariants(prefix, caseSensitive, 256);

    if (!expanded.overflow && expanded.variants) {
      if (expanded.variants.length === 0) return 0;
      let total = 0;
      for (let i = 0; i < expanded.variants.length; i++) {
        total += B58.exactPrefixProbabilityWithWildcard(expanded.variants[i], skip);
      }
      return Math.min(1, total);
    }

    // Long case-insensitive prefix: use exact first-char scaling * remaining chars
    let p = 1;
    const firstChoices = B58.getValidCharCases(prefix[0], caseSensitive);
    if (firstChoices.length === 0) return 0;
    if (skip === 0) {
      let firstP = 0;
      for (let i = 0; i < firstChoices.length; i++) {
        firstP += B58.exactPrefixProbability(firstChoices[i]);
      }
      p *= firstP;
    } else {
      p *= firstChoices.length / 58;
    }
    for (let i = 1; i < prefix.length; i++) {
      const cp = charProbability(prefix[i], caseSensitive);
      if (cp === 0) return 0;
      p *= cp;
    }
    return Math.min(1, p);
  }

  /**
   * Probability for a suffix pattern (characters at end of ~49.5-char Base58 body).
   */
  function computeSuffixProbability(suffix, caseSensitive) {
    if (!suffix) return 1;
    let p = 1;
    for (let i = 0; i < suffix.length; i++) {
      const cp = charProbability(suffix[i], caseSensitive);
      if (cp === 0) return 0;
      p *= cp;
    }
    return p;
  }

  /**
   * Probability for a substring appearing anywhere in an ~49.5-char Base58 body.
   * P(at least one match) ≈ 1 - (1 - p_single)^positions
   */
  function computeContainsProbability(substr, caseSensitive) {
    if (!substr) return 1;
    const avgLen = 49.49; // exact expected length: 0.4856*50 + 0.5056*49 + 0.0089*48
    if (substr.length > 50) return 0;
    let pSingle = 1;
    for (let i = 0; i < substr.length; i++) {
      const cp = charProbability(substr[i], caseSensitive);
      if (cp === 0) return 0;
      pSingle *= cp;
    }
    const positions = Math.max(1, avgLen - substr.length + 1);
    if (pSingle * positions < 1e-4) {
      return Math.min(1, pSingle * positions);
    }
    return 1 - Math.pow(1 - pSingle, positions);
  }

  /**
   * Estimate probability for a mask pattern like "2ab*xy", "2??cat", "*777*".
   */
  function computeMaskProbability(mask, caseSensitive) {
    if (!mask) return 1;
    const clean = mask.replace(/\*+/g, '*');
    if (clean === '*') return 1;

    const parts = clean.split('*');
    let p = 1;

    for (let idx = 0; idx < parts.length; idx++) {
      const part = parts[idx];
      if (!part) continue;

      if (idx === 0) {
        // Anchored at start (may contain ?/#/@)
        let leadingQ = 0;
        while (leadingQ < part.length && part[leadingQ] === '?') leadingQ++;
        const afterQ = part.slice(leadingQ);
        if (leadingQ === 0) {
          // Exact leading literals up to first wildcard
          const m = part.match(/^([^?#@]+)/);
          const litPrefix = m ? m[1] : '';
          const rest = part.slice(litPrefix.length);
          if (litPrefix) p *= computePrefixProbability(litPrefix, caseSensitive, 0);
          for (let i = 0; i < rest.length; i++) {
            p *= charProbability(rest[i], caseSensitive);
          }
        } else if (leadingQ === 1 && afterQ) {
          const m = afterQ.match(/^([^?#@]+)/);
          const litPrefix = m ? m[1] : '';
          const rest = afterQ.slice(litPrefix.length);
          if (litPrefix) p *= computePrefixProbability(litPrefix, caseSensitive, 1);
          for (let i = 0; i < rest.length; i++) {
            p *= charProbability(rest[i], caseSensitive);
          }
        } else {
          for (let i = 0; i < part.length; i++) {
            p *= charProbability(part[i], caseSensitive);
          }
        }
      } else if (idx === parts.length - 1) {
        // Anchored at end
        p *= computeSuffixProbability(part, caseSensitive);
      } else {
        // Floating middle segment
        p *= computeContainsProbability(part, caseSensitive);
      }
      if (p === 0) return 0;
    }
    return Math.min(1, p);
  }

  /**
   * Build a validation & probability analysis report for the user's configuration.
   * Returned object also powers the UI warnings, ETA display, and runtime matchers.
   */
  function t(key, params) {
    const i18n = root.AEI18n;
    if (i18n && typeof i18n.t === 'function') return i18n.t(key, params);
    const fallback = {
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
    };
    let s = fallback[key] || key;
    if (params) s = s.replace(/\{(\w+)\}/g, (_, k) => (params[k] !== undefined ? String(params[k]) : ''));
    return s;
  }

  function analyzeConfig(config) {
    const mode = config.mode || 'parts';
    const caseSensitive = Boolean(config.caseSensitive);
    const errors = [];
    const warnings = [];
    let probability = 0;
    let canUseGpu = false;
    let gpuStrategy = 'none'; // 'prefix_range' | 'full_b58' | 'none'
    let prefixNote = null;
    let effectiveWords = [];
    let invalidChars = [];

    if (mode === 'parts') {
      const prefix = (config.prefix || '').trim();
      const contains = (config.contains || '').trim();
      const suffix = (config.suffix || '').trim();

      if (!prefix && !contains && !suffix) {
        warnings.push(t('patEmptyParts'));
        return {
          valid: false,
          mode,
          probability: 0,
          errors,
          warnings,
          invalidChars,
          canUseGpu: false,
          gpuStrategy: 'none',
          summary: t('patAnyAddress'),
        };
      }

      const checkPart = (str, label) => {
        if (!str) return;
        for (let i = 0; i < str.length; i++) {
          const ch = str[i];
          const choices = B58.getValidCharCases(ch, caseSensitive);
          if (choices.length === 0) {
            invalidChars.push({ char: ch, field: label });
          }
        }
        if (!caseSensitive) {
          const mixed = [];
          for (let i = 0; i < str.length; i++) {
            const ch = str[i];
            if (ch === 'l' || ch === 'L') {
              mixed.push(t('patMixedL', { ch }));
            } else if (ch === 'i' || ch === 'I') {
              mixed.push(t('patMixedI', { ch }));
            }
          }
          if (mixed.length > 0) {
            warnings.push(
              t('patMixedNote', { label, list: [...new Set(mixed)].join(', ') })
            );
          }
        }
      };

      checkPart(prefix, t('patFieldStart'));
      checkPart(contains, t('patFieldMid'));
      checkPart(suffix, t('patFieldEnd'));

      if (invalidChars.length > 0) {
        const list = [...new Set(invalidChars.map((x) => x.char))].join(', ');
        errors.push(t('patInvalidB58', { list }));
      }

      if (prefix.length + suffix.length > 50) {
        errors.push(t('patTooLong'));
      }

      if (errors.length === 0) {
        const pPre = computePrefixProbability(prefix, caseSensitive, 0);
        const pMid = computeContainsProbability(contains, caseSensitive);
        const pSuf = computeSuffixProbability(suffix, caseSensitive);
        probability = pPre * pMid * pSuf;

        if (prefix && !contains && !suffix) {
          canUseGpu = true;
          gpuStrategy = 'prefix_range';
          if (prefix[0] !== '2' && prefix[0] !== '1') {
            prefixNote = t('patFirstCharTip', { ch: prefix[0], prefix });
            warnings.push(prefixNote);
          } else if (prefix.startsWith('2') && prefix.length >= 2) {
            const p2 = B58.exactPrefixProbability(prefix.slice(0, 2));
            if (p2 < 0.002) {
              warnings.push(t('patRare2xTip', { p2: prefix.slice(0, 2) }));
            }
          }
        } else {
          canUseGpu = true;
          gpuStrategy = 'full_b58';
        }
      }

      const partsDesc = [];
      if (prefix) partsDesc.push(t('patSumStart', { v: prefix }));
      if (contains) partsDesc.push(t('patSumMid', { v: contains }));
      if (suffix) partsDesc.push(t('patSumEnd', { v: suffix }));

      return {
        valid: errors.length === 0 && probability > 0,
        mode,
        probability,
        errors,
        warnings,
        invalidChars,
        canUseGpu,
        gpuStrategy,
        summary: partsDesc.join(' + '),
      };
    }

    if (mode === 'dictionary') {
      const words = Array.isArray(config.words) ? config.words.filter(Boolean) : [];
      const dictPosition = config.dictPosition || 'prefix1'; // 'prefix' | 'prefix1' | 'suffix' | 'contains'

      if (words.length === 0) {
        errors.push(t('patDictEmptyErr'));
        return {
          valid: false,
          mode,
          probability: 0,
          errors,
          warnings,
          invalidChars,
          canUseGpu: false,
          gpuStrategy: 'none',
          effectiveWords: [],
          summary: t('patDictEmptySum'),
        };
      }

      effectiveWords = words.filter((w) => B58.canMatchInBase58(w, caseSensitive));
      if (effectiveWords.length === 0) {
        errors.push(t('patDictNoValid'));
      }

      if (errors.length === 0) {
        if (dictPosition === 'prefix' || dictPosition === 'prefix1') {
          const skip = dictPosition === 'prefix1' ? 1 : 0;
          // Deduplicate overlapping prefixes (if 'cat' is in list, 'cats' adds no extra probability)
          const sorted = [...effectiveWords].sort((a, b) => a.length - b.length);
          const minimal = [];
          for (const w of sorted) {
            const cmp = caseSensitive ? w : w.toLowerCase();
            if (!minimal.some((m) => cmp.startsWith(caseSensitive ? m : m.toLowerCase()))) {
              minimal.push(w);
            }
          }
          let sumP = 0;
          for (const w of minimal) {
            sumP += computePrefixProbability(w, caseSensitive, skip);
          }
          probability = Math.min(1, sumP);
          if (dictPosition === 'prefix') {
            warnings.push(t('patDictPrefixTip'));
            canUseGpu = true;
            gpuStrategy = 'prefix_range';
          } else {
            canUseGpu = true;
            gpuStrategy = 'full_b58';
          }
        } else if (dictPosition === 'suffix') {
          const sorted = [...effectiveWords].sort((a, b) => a.length - b.length);
          const minimal = [];
          for (const w of sorted) {
            const cmp = caseSensitive ? w : w.toLowerCase();
            if (!minimal.some((m) => cmp.endsWith(caseSensitive ? m : m.toLowerCase()))) {
              minimal.push(w);
            }
          }
          let sumP = 0;
          for (const w of minimal) {
            sumP += computeSuffixProbability(w, caseSensitive);
          }
          probability = Math.min(1, sumP);
          canUseGpu = true;
          gpuStrategy = 'full_b58';
        } else {
          // contains — probability union approximation: 1 - prod(1 - p_i)
          let probMiss = 1;
          for (const w of effectiveWords) {
            probMiss *= 1 - computeContainsProbability(w, caseSensitive);
          }
          probability = Math.min(1, 1 - probMiss);
          canUseGpu = true;
          gpuStrategy = 'full_b58';
        }
      }

      const posLabel = {
        prefix: t('patDictPosPrefix'),
        prefix1: t('patDictPosPrefix1'),
        suffix: t('patDictPosSuffix'),
        contains: t('patDictPosContains'),
      }[dictPosition];

      return {
        valid: errors.length === 0 && probability > 0,
        mode,
        probability,
        errors,
        warnings,
        invalidChars,
        canUseGpu,
        gpuStrategy,
        effectiveWords,
        summary: t('patDictSum', { count: effectiveWords.length, pos: posLabel }),
      };
    }

    if (mode === 'mask') {
      const mask = (config.mask || '').trim();
      if (!mask) {
        warnings.push(t('patMaskEmpty'));
        return {
          valid: false,
          mode,
          probability: 0,
          errors,
          warnings,
          invalidChars,
          canUseGpu: false,
          gpuStrategy: 'none',
          summary: t('patMaskEmptySum'),
        };
      }
      for (let i = 0; i < mask.length; i++) {
        const ch = mask[i];
        if (ch === '*' || ch === '?' || ch === '#' || ch === '@') continue;
        if (B58.getValidCharCases(ch, caseSensitive).length === 0) {
          invalidChars.push({ char: ch, field: 'Mask' });
        }
      }
      if (invalidChars.length > 0) {
        errors.push(
          t('patMaskInvalid', { list: [...new Set(invalidChars.map((x) => x.char))].join(', ') })
        );
      }
      const fixedLen = mask.replace(/\*/g, '').length;
      if (fixedLen > 50) {
        errors.push(t('patMaskTooLong'));
      }
      if (errors.length === 0) {
        probability = computeMaskProbability(mask, caseSensitive);
        // Masks run on CPU or GPU full_b58 when simple; let GPU handle simple literal masks too
        const isPurePrefix = /^[^*?#@]+\*?$/.test(mask);
        if (isPurePrefix) {
          canUseGpu = true;
          gpuStrategy = 'prefix_range';
        } else {
          canUseGpu = false;
          gpuStrategy = 'none';
          warnings.push(t('patMaskCpu'));
        }
      }
      return {
        valid: errors.length === 0 && probability > 0,
        mode,
        probability,
        errors,
        warnings,
        invalidChars,
        canUseGpu,
        gpuStrategy,
        summary: t('patMaskSum', { mask }),
      };
    }

    if (mode === 'regex') {
      const expr = (config.regex || '').trim();
      if (!expr) {
        warnings.push(t('patRegexEmpty'));
        return {
          valid: false,
          mode,
          probability: 0,
          errors,
          warnings,
          invalidChars,
          canUseGpu: false,
          gpuStrategy: 'none',
          summary: t('patRegexEmptySum'),
        };
      }
      try {
        new RegExp(expr, caseSensitive ? '' : 'i');
      } catch (err) {
        errors.push(t('patRegexSyntax', { msg: err.message }));
      }
      let isApprox = true;
      if (errors.length === 0) {
        const est = estimateRegexProbability(expr, caseSensitive);
        probability = est.prob;
        isApprox = !est.exact;
        warnings.push(est.exact ? t('patRegexExact') : t('patRegexApprox'));
      }
      return {
        valid: errors.length === 0 && probability > 0,
        mode,
        probability,
        errors,
        warnings,
        invalidChars,
        canUseGpu: false,
        gpuStrategy: 'none',
        isApproxProbability: isApprox,
        summary: '/' + expr + '/' + (caseSensitive ? '' : 'i'),
      };
    }

    return {
      valid: false,
      mode,
      probability: 0,
      errors: [t('patUnknownMode')],
      warnings,
      invalidChars,
      canUseGpu: false,
      gpuStrategy: 'none',
      summary: '',
    };
  }

  /**
   * Estimate probability for arbitrary Regexes using:
   * 1) Exact analytical evaluation for common regex patterns:
   *    - anchored prefix alternation: ^2(cat|dog|ape), ^(foo|bar)
   *    - anchored suffix alternation: (777|888|999)$
   *    - anchored prefix/suffix literals & char classes: ^2[1-9]{4}, ^2[a-z]{3}
   * 2) Cached fast Monte-Carlo sampling (8,000 realistic 36-byte Base58 strings)
   *    with a sensible alternation-aware fallback if 0 hits occur.
   */
  const _regexProbCache = new Map();

  function splitTopLevelAlt(str) {
    const parts = [];
    let depth = 0;
    let inClass = false;
    let start = 0;
    for (let i = 0; i < str.length; i++) {
      const ch = str[i];
      if (ch === '\\') { i++; continue; }
      if (inClass) {
        if (ch === ']') inClass = false;
        continue;
      }
      if (ch === '[') { inClass = true; continue; }
      if (ch === '(') { depth++; continue; }
      if (ch === ')') { depth = Math.max(0, depth - 1); continue; }
      if (ch === '|' && depth === 0) {
        parts.push(str.slice(start, i));
        start = i + 1;
      }
    }
    parts.push(str.slice(start));
    return parts;
  }

  function expandSimpleAlternations(expr) {
    // Expand simple non-nested groups like "2(cat|dog|ape)" -> ["2cat", "2dog", "2ape"]
    // Only expands literal/alnum branches (capped at 64 variants)
    const topParts = splitTopLevelAlt(expr);
    if (topParts.length > 1) {
      let out = [];
      for (const p of topParts) {
        const sub = expandSimpleAlternations(p);
        if (!sub) return null;
        out.push(...sub);
        if (out.length > 64) return null;
      }
      return out;
    }
    const grp = expr.match(/^([A-Za-z0-9]*)\(([^()]+)\)([A-Za-z0-9]*)$/);
    if (grp) {
      const pre = grp[1];
      const inner = grp[2].replace(/^\?:/, '');
      const post = grp[3];
      const branches = inner.split('|');
      if (branches.every((b) => /^[A-Za-z0-9]+$/.test(b)) && branches.length <= 64) {
        return branches.map((b) => pre + b + post);
      }
      return null;
    }
    if (/^[A-Za-z0-9]+$/.test(expr)) return [expr];
    return null;
  }

  function countBase58MatchingClass(classBody, caseSensitive) {
    let re;
    try {
      re = new RegExp('^[' + classBody + ']$', caseSensitive ? '' : 'i');
    } catch (_) {
      return 0;
    }
    let hits = 0;
    for (let i = 0; i < ALPHABET.length; i++) {
      if (re.test(ALPHABET[i])) hits++;
    }
    return hits;
  }

  function tryExactRegexProbability(expr, caseSensitive) {
    // 1. Anchored prefix alternation / literal: ^2(cat|dog|ape) or ^(cat|dog) or ^2abc
    if (expr.startsWith('^') && !expr.endsWith('$')) {
      const inner = expr.slice(1);
      const variants = expandSimpleAlternations(inner);
      if (variants && variants.length > 0) {
        // Deduplicate prefix-covered variants
        const sorted = [...variants].sort((a, b) => a.length - b.length);
        const minimal = [];
        for (const v of sorted) {
          const cmp = caseSensitive ? v : v.toLowerCase();
          if (!minimal.some((m) => cmp.startsWith(caseSensitive ? m : m.toLowerCase()))) {
            minimal.push(v);
          }
        }
        let sum = 0;
        for (const v of minimal) {
          sum += computePrefixProbability(v, caseSensitive, 0);
        }
        return { prob: Math.min(1, sum), exact: true };
      }

      // 2. Anchored prefix + char class + quantifier: ^2[1-9]{4} or ^[1-9]{3}
      const clsMatch = inner.match(/^([A-Za-z0-9]*)\[([^\]]+)\]\{(\d+)\}$/);
      if (clsMatch) {
        const pre = clsMatch[1];
        const clsHits = countBase58MatchingClass(clsMatch[2], caseSensitive);
        const rep = parseInt(clsMatch[3], 10);
        if (clsHits > 0 && rep > 0 && rep <= 50) {
          let p = pre ? computePrefixProbability(pre, caseSensitive, 0) : 1;
          if (!pre) {
            // First char class has non-uniform distribution at index 0
            let firstP = 0;
            const clsRe = new RegExp('^[' + clsMatch[2] + ']$', caseSensitive ? '' : 'i');
            for (let i = 0; i < ALPHABET.length; i++) {
              if (clsRe.test(ALPHABET[i])) firstP += B58.exactPrefixProbability(ALPHABET[i]);
            }
            p = firstP * Math.pow(clsHits / 58, rep - 1);
          } else {
            p *= Math.pow(clsHits / 58, rep);
          }
          return { prob: Math.min(1, p), exact: true };
        }
      }
    }

    // 3. Anchored suffix alternation / literal: (777|888|999)$ or abc$
    if (!expr.startsWith('^') && expr.endsWith('$')) {
      const inner = expr.slice(0, -1);
      const variants = expandSimpleAlternations(inner);
      if (variants && variants.length > 0) {
        const sorted = [...variants].sort((a, b) => a.length - b.length);
        const minimal = [];
        for (const v of sorted) {
          const cmp = caseSensitive ? v : v.toLowerCase();
          if (!minimal.some((m) => cmp.endsWith(caseSensitive ? m : m.toLowerCase()))) {
            minimal.push(v);
          }
        }
        let sum = 0;
        for (const v of minimal) {
          sum += computeSuffixProbability(v, caseSensitive);
        }
        return { prob: Math.min(1, sum), exact: true };
      }
    }

    // 4. Unanchored literal alternation: (cat|dog|ape)
    if (!expr.startsWith('^') && !expr.endsWith('$')) {
      const variants = expandSimpleAlternations(expr);
      if (variants && variants.length > 0) {
        let miss = 1;
        for (const v of variants) {
          miss *= 1 - computeContainsProbability(v, caseSensitive);
        }
        return { prob: Math.min(1, 1 - miss), exact: true };
      }
    }

    return null;
  }

  function estimateRegexProbability(expr, caseSensitive) {
    const exact = tryExactRegexProbability(expr, caseSensitive);
    if (exact) return exact;

    const cacheKey = (caseSensitive ? '1:' : '0:') + expr;
    if (_regexProbCache.has(cacheKey)) {
      return _regexProbCache.get(cacheKey);
    }

    let re;
    try {
      re = new RegExp(expr, caseSensitive ? '' : 'i');
    } catch (_) {
      return { prob: 0, exact: false };
    }

    const samples = 8000;
    let hits = 0;
    const buf = new Uint8Array(36);
    const outCodes = new Uint8Array(56);
    const scratch = new Uint8Array(56);
    for (let s = 0; s < samples; s++) {
      for (let i = 0; i < 36; i++) buf[i] = (Math.random() * 256) | 0;
      const len = B58.encodeBase58Into(buf, outCodes, scratch);
      let str = '';
      for (let i = 0; i < len; i++) str += String.fromCharCode(outCodes[i]);
      if (re.test(str)) hits++;
    }
    if (hits > 0) {
      const res = { prob: hits / samples, exact: false };
      _regexProbCache.set(cacheKey, res);
      return res;
    }

    // Smarter fallback when 0 hits in 8,000 samples:
    // take the average branch length instead of concatenating alternation branches!
    const branches = splitTopLevelAlt(expr);
    let est = 0;
    for (const br of branches) {
      const simplified = br
        .replace(/^\^|\$$/g, '')
        .replace(/\(([^()]*)\)/g, (_, g) => g.split('|')[0] || '')
        .replace(/\[[^\]]+\]/g, 'X');
      const len = simplified.replace(/[^A-Za-z0-9]/g, '').length || 4;
      est += Math.pow(1 / (caseSensitive ? 58 : 34), Math.min(len, 12));
    }
    const res = { prob: Math.min(1 / (samples * 2), est || 1e-6), exact: false };
    _regexProbCache.set(cacheKey, res);
    return res;
  }

  /**
   * Build fast O(1) 2-character Base58 bucket index + 3,364-bit pair bitmap for
   * large word lists (e.g. 1,100+ dictionary words).
   * Eliminates O(N) linear scanning and slow giant alternation RegExps!
   */
  function buildTwoCharWordIndex(entries, dictPosition, caseSensitive) {
    const foldTable = caseSensitive ? B58.FOLD_CS1 : B58.FOLD_CS0;
    const buckets = new Array(3364);
    const pairBitmap = new Uint32Array(106); // 3,364 bits
    const shortEntries = []; // words of length 1 (if any)

    for (let i = 0; i < entries.length; i++) {
      const e = entries[i];
      const raw = e.raw;
      if (raw.length < 2) {
        shortEntries.push(e);
        continue;
      }
      const c0 = dictPosition === 'suffix' ? raw.charCodeAt(raw.length - 2) : raw.charCodeAt(0);
      const c1 = dictPosition === 'suffix' ? raw.charCodeAt(raw.length - 1) : raw.charCodeAt(1);
      const i0 = c0 < 128 ? foldTable[c0] : 255;
      const i1 = c1 < 128 ? foldTable[c1] : 255;
      if (i0 === 255 || i1 === 255) continue;
      const key = i0 * 58 + i1;
      if (!buckets[key]) buckets[key] = [];
      buckets[key].push(e);
      pairBitmap[key >>> 5] |= 1 << (key & 31);
    }
    return { foldTable, buckets, pairBitmap, shortEntries };
  }

  /**
   * Compile a config into a fast CPU matcher returning `{ label, highlights } | null`
   * plus optional `pubkeyRanges` (for O(log N) binary search pre-filtering without SHA-256/Base58!)
   * and optional `suffixModMask` (for 9-step mod-3364 pre-filtering before Base58 encoding!).
   */
  function compileMatcher(config) {
    const mode = config.mode || 'parts';
    const caseSensitive = Boolean(config.caseSensitive);

    if (mode === 'parts') {
      const prefix = (config.prefix || '').trim();
      const contains = (config.contains || '').trim();
      const suffix = (config.suffix || '').trim();
      const pCmp = caseSensitive ? prefix : prefix.toLowerCase();
      const mCmp = caseSensitive ? contains : contains.toLowerCase();
      const sCmp = caseSensitive ? suffix : suffix.toLowerCase();

      let pubkeyRanges = null;
      if (prefix) {
        const exp = expandCaseVariants(prefix, caseSensitive, 512);
        if (!exp.overflow && exp.variants && exp.variants.length > 0) {
          pubkeyRanges = B58.buildMergedPubkeyRanges(exp.variants);
        }
      }

      let suffixModMask = null;
      if (suffix && !pubkeyRanges) {
        suffixModMask = B58.buildSuffixMod3364Mask([suffix], caseSensitive);
      }

      const match = (body) => {
        const hay = caseSensitive ? body : body.toLowerCase();
        if (pCmp && !hay.startsWith(pCmp)) return null;
        if (sCmp && !hay.endsWith(sCmp)) return null;
        if (mCmp) {
          const idx = hay.indexOf(mCmp);
          if (idx === -1) return null;
        }
        const highlights = [];
        if (prefix) highlights.push({ start: 0, end: prefix.length, label: prefix });
        if (contains) {
          const idx = hay.indexOf(mCmp);
          if (idx >= 0) highlights.push({ start: idx, end: idx + contains.length, label: contains });
        }
        if (suffix) {
          highlights.push({ start: body.length - suffix.length, end: body.length, label: suffix });
        }
        return {
          label: [prefix, contains, suffix].filter(Boolean).join(' · '),
          highlights,
        };
      };

      return {
        match,
        pubkeyRanges,
        suffixModMask,
        prefixOnly: Boolean(prefix && !contains && !suffix),
      };
    }

    if (mode === 'dictionary') {
      const dictPosition = config.dictPosition || 'prefix1';
      const rawWords = Array.isArray(config.words) ? config.words.filter(Boolean) : [];
      const words = rawWords
        .filter((w) => B58.canMatchInBase58(w, caseSensitive))
        .map((w) => ({
          raw: w,
          cmp: caseSensitive ? w : w.toLowerCase(),
        }))
        .sort((a, b) => b.raw.length - a.raw.length);

      const wordIdx = buildTwoCharWordIndex(words, dictPosition, caseSensitive);
      const { foldTable, buckets, pairBitmap, shortEntries } = wordIdx;

      let pubkeyRanges = null;
      if (dictPosition === 'prefix') {
        const allVariants = [];
        let overflow = false;
        for (const entry of words) {
          const exp = expandCaseVariants(entry.raw, caseSensitive, 64);
          if (exp.overflow || !exp.variants) {
            overflow = true;
            break;
          }
          for (let i = 0; i < exp.variants.length; i++) allVariants.push(exp.variants[i]);
          if (allVariants.length > 4096) {
            overflow = true;
            break;
          }
        }
        if (!overflow && allVariants.length > 0) {
          pubkeyRanges = B58.buildMergedPubkeyRanges(allVariants);
        }
      }

      let suffixModMask = null;
      if (dictPosition === 'suffix') {
        suffixModMask = B58.buildSuffixMod3364Mask(
          words.map((w) => w.raw),
          caseSensitive
        );
      }

      const match = (body) => {
        const bLen = body.length;
        const hay = caseSensitive ? body : body.toLowerCase();

        if (dictPosition === 'prefix' || dictPosition === 'prefix1') {
          const pos = dictPosition === 'prefix1' ? 1 : 0;
          if (bLen >= pos + 2) {
            const key = foldTable[body.charCodeAt(pos)] * 58 + foldTable[body.charCodeAt(pos + 1)];
            const bucket = buckets[key];
            if (bucket) {
              for (let i = 0; i < bucket.length; i++) {
                const e = bucket[i];
                if (hay.startsWith(e.cmp, pos)) {
                  return {
                    label: e.raw,
                    highlights: [{ start: pos, end: pos + e.raw.length, label: e.raw }],
                  };
                }
              }
            }
          }
          for (let i = 0; i < shortEntries.length; i++) {
            const e = shortEntries[i];
            if (hay.startsWith(e.cmp, pos)) {
              return {
                label: e.raw,
                highlights: [{ start: pos, end: pos + e.raw.length, label: e.raw }],
              };
            }
          }
          return null;
        }

        if (dictPosition === 'suffix') {
          if (bLen >= 2) {
            const key = foldTable[body.charCodeAt(bLen - 2)] * 58 + foldTable[body.charCodeAt(bLen - 1)];
            const bucket = buckets[key];
            if (bucket) {
              for (let i = 0; i < bucket.length; i++) {
                const e = bucket[i];
                if (hay.endsWith(e.cmp)) {
                  return {
                    label: e.raw,
                    highlights: [{ start: bLen - e.raw.length, end: bLen, label: e.raw }],
                  };
                }
              }
            }
          }
          for (let i = 0; i < shortEntries.length; i++) {
            const e = shortEntries[i];
            if (hay.endsWith(e.cmp)) {
              return {
                label: e.raw,
                highlights: [{ start: bLen - e.raw.length, end: bLen, label: e.raw }],
              };
            }
          }
          return null;
        }

        if (bLen >= 2) {
          let prevIdx = foldTable[body.charCodeAt(0)];
          for (let pos = 0; pos < bLen - 1; pos++) {
            const nextIdx = foldTable[body.charCodeAt(pos + 1)];
            const key = prevIdx * 58 + nextIdx;
            prevIdx = nextIdx;
            if (((pairBitmap[key >>> 5] >>> (key & 31)) & 1) === 0) continue;
            const bucket = buckets[key];
            if (!bucket) continue;
            for (let i = 0; i < bucket.length; i++) {
              const e = bucket[i];
              if (hay.startsWith(e.cmp, pos)) {
                return {
                  label: e.raw,
                  highlights: [{ start: pos, end: pos + e.raw.length, label: e.raw }],
                };
              }
            }
          }
        }
        for (let i = 0; i < shortEntries.length; i++) {
          const e = shortEntries[i];
          const idx = hay.indexOf(e.cmp);
          if (idx !== -1) {
            return {
              label: e.raw,
              highlights: [{ start: idx, end: idx + e.raw.length, label: e.raw }],
            };
          }
        }
        return null;
      };

      return {
        match,
        pubkeyRanges,
        suffixModMask,
        prefixOnly: dictPosition === 'prefix',
      };
    }

    if (mode === 'mask') {
      const mask = (config.mask || '').trim();
      let reStr = '^';
      for (let i = 0; i < mask.length; i++) {
        const ch = mask[i];
        if (ch === '*') reStr += '.*';
        else if (ch === '?') reStr += '.';
        else if (ch === '#') reStr += '[1-9]';
        else if (ch === '@') reStr += '[A-HJ-NP-Za-km-z]';
        else reStr += escapeRegex(ch);
      }
      reStr += '$';
      const re = new RegExp(reStr, caseSensitive ? '' : 'i');

      let pubkeyRanges = null;
      const leadAnchor = mask.match(/^([^*?#@]+)/);
      if (leadAnchor) {
        const exp = expandCaseVariants(leadAnchor[1], caseSensitive, 512);
        if (!exp.overflow && exp.variants && exp.variants.length > 0) {
          pubkeyRanges = B58.buildMergedPubkeyRanges(exp.variants);
        }
      }

      let suffixModMask = null;
      const trailAnchor = mask.match(/([^*?#@]+)$/);
      if (trailAnchor && !pubkeyRanges) {
        suffixModMask = B58.buildSuffixMod3364Mask([trailAnchor[1]], caseSensitive);
      }

      const pureMatch = mask.match(/^([^*?#@]+)\*?$/);
      const match = (body) => {
        if (!re.test(body)) return null;
        const highlights = [];
        if (leadAnchor) highlights.push({ start: 0, end: leadAnchor[1].length, label: leadAnchor[1] });
        if (trailAnchor && (!leadAnchor || trailAnchor[1] !== mask)) {
          highlights.push({ start: body.length - trailAnchor[1].length, end: body.length, label: trailAnchor[1] });
        }
        return { label: mask, highlights };
      };
      return { match, pubkeyRanges, suffixModMask, prefixOnly: Boolean(pureMatch) };
    }

    if (mode === 'regex') {
      const re = new RegExp(config.regex || '', caseSensitive ? '' : 'i');
      const match = (body) => {
        const m = re.exec(body);
        if (!m) return null;
        return {
          label: m[0] || config.regex,
          highlights: m[0] ? [{ start: m.index, end: m.index + m[0].length, label: m[0] }] : [],
        };
      };
      return { match, pubkeyRanges: null, suffixModMask: null, prefixOnly: false };
    }

    return { match: () => null, pubkeyRanges: null, suffixModMask: null, prefixOnly: false };
  }

  /**
   * Build compact GPU filter descriptor for WebGPU WGSL shader:
   * - strategy 'prefix_range': sorted disjoint 256-bit pubkey intervals (binary-searched on GPU!)
   * - strategy 'full_b58': includes optional 3,364-bit suffix-mod-58^2 pre-filter AND O(1) 2-char bucket index!
   */
  function buildGpuFilterSpec(config) {
    const mode = config.mode || 'parts';
    const caseSensitive = Boolean(config.caseSensitive);

    const compiled = compileMatcher(config);
    if (
      compiled.prefixOnly &&
      compiled.pubkeyRanges &&
      compiled.pubkeyRanges.length > 0 &&
      compiled.pubkeyRanges.length <= 4096
    ) {
      const ranges = compiled.pubkeyRanges;
      const flat = new Uint32Array(ranges.length * 16);
      for (let i = 0; i < ranges.length; i++) {
        flat.set(ranges[i].loWords, i * 16);
        flat.set(ranges[i].hiWords, i * 16 + 8);
      }
      return {
        strategy: 'prefix_range',
        rangeCount: ranges.length,
        rangeBuffer: flat,
      };
    }

    if (mode === 'parts' || mode === 'dictionary') {
      if (mode === 'parts') {
        const pre = (config.prefix || '').trim();
        const mid = (config.contains || '').trim();
        const suf = (config.suffix || '').trim();
        const patterns = [];
        if (pre) patterns.push({ op: 0, text: pre });
        if (mid) patterns.push({ op: 3, text: mid });
        if (suf) patterns.push({ op: 2, text: suf });
        const suffixModMask = suf ? B58.buildSuffixMod3364Mask([suf], caseSensitive) : null;
        return {
          strategy: 'full_b58',
          matchAll: true,
          caseSensitive,
          useBucketIndex: false,
          dictOp: 0,
          suffixModMask,
          patterns,
        };
      } else {
        const pos = config.dictPosition || 'prefix1';
        const opMap = { prefix: 0, prefix1: 1, suffix: 2, contains: 3 };
        const op = opMap[pos] !== undefined ? opMap[pos] : 1;
        const words = (config.words || []).filter((w) => B58.canMatchInBase58(w, caseSensitive));
        if (words.length > 0 && words.length <= 4096) {
          const allLenGe2 = words.every((w) => w.length >= 2);
          const suffixModMask = pos === 'suffix' ? B58.buildSuffixMod3364Mask(words, caseSensitive) : null;
          const patterns = words.map((w) => ({ op, text: w }));
          return {
            strategy: 'full_b58',
            matchAll: false,
            caseSensitive,
            useBucketIndex: allLenGe2,
            dictOp: op,
            suffixModMask,
            patterns,
          };
        }
      }
    }

    return null;
  }

  /**
   * Format ETA duration in natural Russian.
   */
  function formatDuration(seconds) {
    if (!Number.isFinite(seconds) || seconds < 0) return '∞';
    if (seconds < 0.05) return t('durInstant');
    if (seconds < 1) return t('durMs', { v: (seconds * 1000).toFixed(0) });
    if (seconds < 60) return t('durSec', { v: seconds.toFixed(seconds < 10 ? 1 : 0) });
    const mins = seconds / 60;
    if (mins < 60) return t('durMin', { v: mins.toFixed(mins < 10 ? 1 : 0) });
    const hours = mins / 60;
    if (hours < 24) return t('durHour', { v: hours.toFixed(hours < 10 ? 1 : 0) });
    const days = hours / 24;
    if (days < 365) return t('durDay', { v: days.toFixed(days < 10 ? 1 : 0) });
    const years = days / 365.25;
    if (years < 1000) return t('durYear', { v: years.toFixed(years < 10 ? 1 : 0) });
    if (years < 1e6) return t('durKYear', { v: (years / 1e3).toFixed(1) });
    if (years < 1e9) return t('durMYear', { v: (years / 1e6).toFixed(1) });
    if (years < 1e12) return t('durBYear', { v: (years / 1e9).toFixed(1) });
    return t('durGtBYear', { v: Math.round(years / 1e9).toExponential(1) });
  }

  function formatNumber(n) {
    if (!Number.isFinite(n)) return '∞';
    if (n < 1000) return Math.round(n).toString();
    if (n < 1e6) return t('numK', { v: (n / 1e3).toFixed(n < 1e4 ? 1 : 0) });
    if (n < 1e9) return t('numM', { v: (n / 1e6).toFixed(n < 1e7 ? 2 : 1) });
    if (n < 1e12) return t('numB', { v: (n / 1e9).toFixed(n < 1e10 ? 2 : 1) });
    if (n < 1e15) return t('numT', { v: (n / 1e12).toFixed(1) });
    return n.toExponential(2);
  }

  const api = {
    analyzeConfig,
    compileMatcher,
    buildGpuFilterSpec,
    expandCaseVariants,
    computePrefixProbability,
    computeSuffixProbability,
    computeContainsProbability,
    formatDuration,
    formatNumber,
  };

  root.AEPattern = api;
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  }
})(typeof self !== 'undefined' ? self : globalThis);
