/**
 * Curated English word dictionary for æternity vanity addresses.
 * Note on Base58: characters '0', 'O', 'I', 'l' do NOT exist in Base58.
 * - Lowercase 'o' and 'i', and uppercase 'L' ARE valid Base58 characters.
 * - Words strictly using lowercase Base58 chars (no 'l') work in BOTH
 *   case-sensitive and case-insensitive modes.
 * - Words containing 'l' work in case-insensitive mode (matching uppercase 'L').
 *
 * Categories are toggleable in the UI — including the explicitly requested
 * profanity / NSFW category.
 */
(function (root) {
  'use strict';

  const CATEGORIES = [
    {
      id: 'crypto',
      label: 'Крипта и Web3',
      description: 'Термины блокчейна, трейдинга и æternity',
      defaultEnabled: true,
      words: [
        'ae', 'aet', 'eth', 'btc', 'sol', 'bnb', 'trx', 'xrp', 'ada', 'dot',
        'dex', 'cex', 'defi', 'nft', 'web3', 'dao', 'dapp', 'gas', 'fee', 'apy',
        'apr', 'tvl', 'ath', 'atl', 'fud', 'fomo', 'rekt', 'ngmi', 'wagmi', 'gm',
        'gn', 'lfg', 'pump', 'dump', 'burn', 'mint', 'swap', 'farm', 'mine', 'hash',
        'key', 'keys', 'seed', 'sign', 'send', 'cash', 'bag', 'bags', 'rich', 'whale',
        'bull', 'bear', 'ape', 'apes', 'degen', 'chad', 'pepe', 'doge', 'shib', 'gem',
        'gems', 'fund', 'bank', 'pay', 'paid', 'safe', 'vault', 'trust', 'stake', 'yield',
        'node', 'nodes', 'sync', 'peer', 'chain', 'block', 'state', 'fate', 'name', 'aens',
        'scan', 'tx', 'ak', 'sk', 'ct', 'ok', 'bid', 'buy', 'sell', 'swap', 'earn',
        'win', 'bet', 'luck', 'fast', 'free', 'pure', 'rare', 'mega', 'meta', 'hyper',
        'alpha', 'beta', 'delta', 'gamma', 'sigma', 'omega', 'ultra', 'super', 'prime', 'max',
        'vip', 'pro', 'ace', 'king', 'queen', 'boss', 'guru', 'sage', 'myth', 'epic',
        'star', 'mars', 'sun', 'ray', 'sky', 'fire', 'heat', 'wave', 'wind', 'peak',
        'edge', 'apex', 'base', 'core', 'hub', 'lab', 'labs', 'net', 'web', 'app',
      ],
    },
    {
      id: 'nsfw',
      label: 'Нецензурные / NSFW',
      description: 'Английский мат, сленг и дерзкие слова (18+)',
      defaultEnabled: true,
      isNsfw: true,
      words: [
        'fuck', 'fuk', 'fck', 'fux', 'fvck', 'fucked', 'fucker', 'fuckup', 'fucky',
        'shit', 'sht', 'shyt', 'shitty', 'damn', 'dmn', 'hell', 'ass', 'arse', 'butt',
        'dick', 'dik', 'cock', 'cunt', 'cnt', 'piss', 'slut', 'bitch', 'btch', 'whore',
        'turd', 'fart', 'crap', 'suck', 'sucks', 'tits', 'tit', 'boob', 'boobs', 'sex',
        'sexy', 'porn', 'prn', 'nude', 'xxx', 'nsfw', 'wtf', 'stfu', 'gtfo', 'af',
        'thot', 'simp', 'twat', 'wank', 'prick', 'jizz', 'cum', 'cums', 'anal', 'puss',
        'pussy', 'hoe', 'hoes', 'dyke', 'fag', 'kunt', 'bastard', 'skank', 'douche', 'smut',
        'kink', 'kinky', 'lust', 'sin', 'sins', 'bad', 'badass', 'nasty', 'dirty', 'raw',
        'wet', 'hard', 'bang', 'slap', 'spank', 'choke', 'nuts', 'nut', 'deez', 'balls',
        'milf', 'dilf', 'daddy', 'mommy', 'papi', 'mama', 'thicc', 'juicy', 'freak', 'jerk',
        'scum', 'filth', 'trash', 'pimp', 'thug', 'punk', 'brat', 'cuck', 'incel', 'edgy',
        'dumb', 'idiot', 'nerds', 'suck', 'bite', 'kick', 'puke', 'vomit', 'pissed', 'shag',
        'fap', 'faps', 'gasm', 'orgasm', 'horny', 'perv', 'lewd', 'crude', 'vulgar', 'rude',
        'damn', 'dammit', 'hella', 'bitchy', 'asshat', 'dipshit', 'bullshit', 'fuckme', 'fuckit', 'fucku',
      ],
    },
    {
      id: 'common',
      label: 'Короткие и крутые слова',
      description: 'Узнаваемые английские слова без 0/O/I/l',
      defaultEnabled: true,
      words: [
        'hi', 'hey', 'yes', 'yep', 'yay', 'fun', 'sun', 'sky', 'sea', 'ice',
        'red', 'tan', 'zen', 'art', 'fan', 'man', 'men', 'guy', 'kid', 'sir',
        'mrs', 'dad', 'mom', 'bro', 'sis', 'fam', 'pal', 'bud', 'pet', 'day',
        'era', 'age', 'end', 'run', 'fly', 'hug', 'kiss', 'love', 'hate', 'wish',
        'hope', 'fear', 'rage', 'fury', 'calm', 'kind', 'wise', 'true', 'real', 'fake',
        'best', 'good', 'nice', 'neat', 'cool', 'epic', 'wild', 'free', 'dark', 'deep',
        'high', 'fast', 'easy', 'hard', 'fine', 'fair', 'rich', 'vast', 'huge', 'tiny',
        'mini', 'cute', 'dear', 'sweet', 'warm', 'pure', 'safe', 'sure', 'just', 'next',
        'last', 'past', 'ever', 'here', 'name', 'face', 'hand', 'head', 'mind', 'beat',
        'fire', 'rain', 'wind', 'snow', 'mist', 'dust', 'sand', 'rock', 'wave', 'star',
        'mars', 'dawn', 'dusk', 'heat', 'burn', 'beam', 'spark', 'ruby', 'jade', 'amber',
        'gold', 'mint', 'pink', 'cyan', 'gray', 'blue', 'aqua', 'sage', 'navy', 'teak',
        'jazz', 'punk', 'rock', 'funk', 'rave', 'bass', 'drum', 'beat', 'song', 'tune',
        'game', 'play', 'jump', 'dash', 'rush', 'race', 'hunt', 'raid', 'team', 'crew',
        'gang', 'army', 'hero', 'star', 'duke', 'king', 'sage', 'mage', 'monk', 'ninja',
        'aura', 'mana', 'myth', 'rune', 'gift', 'wish', 'luck', 'fate', 'time', 'space',
        'area', 'zone', 'city', 'town', 'park', 'yard', 'home', 'base', 'camp', 'fort',
        'gate', 'path', 'road', 'port', 'ship', 'cars', 'bike', 'wing', 'jet', 'van',
        'tea', 'rum', 'gin', 'ale', 'pie', 'jam', 'ham', 'egg', 'nut', 'fig',
        'rice', 'cake', 'meat', 'beef', 'fish', 'tuna', 'pear', 'kiwi', 'plum', 'sage',
      ],
    },
    {
      id: 'tech',
      label: 'IT и киберпанк',
      description: 'Хакерский, софтверный и железячный словарь',
      defaultEnabled: false,
      words: [
        'dev', 'ops', 'sys', 'bin', 'hex', 'bit', 'byte', 'cpu', 'gpu', 'ram',
        'rom', 'ssd', 'usb', 'lan', 'wan', 'vpn', 'ssh', 'tls', 'dns', 'tcp',
        'udp', 'http', 'api', 'sdk', 'cli', 'gui', 'tui', 'ide', 'git', 'vim',
        'nix', 'gnu', 'mac', 'win', 'app', 'exe', 'zip', 'tar', 'pdf', 'svg',
        'png', 'jpg', 'css', 'php', 'sql', 'asm', 'zig', 'nim', 'lua', 'awk',
        'sed', 'cat', 'man', 'env', 'var', 'let', 'def', 'fun', 'ret', 'err',
        'bug', 'fix', 'run', 'map', 'set', 'vec', 'ptr', 'ref', 'key', 'sig',
        'mac', 'crc', 'md5', 'sha', 'aes', 'rsa', 'ecc', 'zkp', 'mpc', 'tee',
        'hack', 'hax', 'pwn', 'pwned', 'leet', 'nerd', 'geek', 'byte', 'data', 'sync',
        'push', 'pull', 'fork', 'diff', 'grep', 'ping', 'pong', 'pipe', 'scan', 'ping',
        'unit', 'test', 'mock', 'stub', 'type', 'enum', 'cast', 'heap', 'stack', 'task',
        'grid', 'mesh', 'node', 'edge', 'wire', 'chip', 'card', 'disk', 'tape', 'beam',
        'cyber', 'neon', 'synth', 'matrix', 'nexus', 'prism', 'pulse', 'spark', 'quark', 'hydra',
      ],
    },
    {
      id: 'animals',
      label: 'Животные и природа',
      description: 'Короткие названия зверей и птиц',
      defaultEnabled: false,
      words: [
        'cat', 'cats', 'dog', 'dogs', 'ape', 'apes', 'bat', 'bee', 'bug', 'ant',
        'rat', 'pig', 'cow', 'ram', 'yak', 'emu', 'jay', 'fox', 'cub', 'pup',
        'kit', 'hen', 'egg', 'fin', 'paw', 'fur', 'jay', 'lynx', 'bear', 'deer',
        'duck', 'swan', 'hawk', 'kite', 'crow', 'dove', 'wren', 'crab', 'carp', 'pike',
        'tuna', 'moth', 'wasp', 'tick', 'flea', 'slug', 'newt', 'fish', 'fawn', 'stag',
        'puma', 'orca', 'yeti', 'mink', 'hare', 'bird', 'bees', 'ants', 'bats', 'rats',
        'tree', 'bush', 'fern', 'moss', 'bark', 'vine', 'seed', 'stem', 'leaf', 'pine',
        'palm', 'sage', 'mint', 'herb', 'reed', 'iris', 'rose', 'pear', 'kiwi', 'figs',
        'cave', 'dune', 'reef', 'lake', 'pond', 'peak', 'mesa', 'crag', 'vale', 'glen',
        'tide', 'surf', 'foam', 'gale', 'gust', 'mist', 'haze', 'dews', 'rain', 'snow',
      ],
    },
  ];

  // Clean & validate words against Base58 (checking lowercase Base58 compatibility)
  function getCleanCategories() {
    const base58 = root.AEBase58;
    return CATEGORIES.map((cat) => {
      const seen = new Set();
      const validWords = [];
      for (const raw of cat.words) {
        const w = raw.trim().toLowerCase();
        if (!w || w.length < 2 || seen.has(w)) continue;
        // Must be matchable in Base58 (case-insensitive)
        if (!base58 || base58.canMatchInBase58(w, false)) {
          seen.add(w);
          validWords.push({
            word: w,
            length: w.length,
            exactLowerValid: base58 ? base58.canMatchInBase58(w, true) : true,
          });
        }
      }
      validWords.sort((a, b) => a.length - b.length || a.word.localeCompare(b.word));
      return {
        ...cat,
        words: validWords,
      };
    });
  }

  /**
   * Collect unique words across selected categories, filtered by length range and custom extras.
   */
  function getSelectedWords(options) {
    const {
      enabledCategories = ['crypto', 'nsfw', 'common'],
      minLen = 3,
      maxLen = 6,
      caseSensitive = false,
      customWords = [],
    } = options || {};

    const base58 = root.AEBase58;
    const catSet = new Set(enabledCategories);
    const seen = new Set();
    const result = [];

    const cats = getCleanCategories();
    for (const cat of cats) {
      if (!catSet.has(cat.id)) continue;
      for (const entry of cat.words) {
        if (entry.length < minLen || entry.length > maxLen) continue;
        if (caseSensitive && !entry.exactLowerValid) continue;
        if (!seen.has(entry.word)) {
          seen.add(entry.word);
          result.push(entry.word);
        }
      }
    }

    for (const raw of customWords) {
      const w = raw.trim();
      if (!w) continue;
      if (w.length < minLen || w.length > maxLen) continue;
      if (base58 && !base58.canMatchInBase58(w, caseSensitive)) continue;
      const key = caseSensitive ? w : w.toLowerCase();
      if (!seen.has(key)) {
        seen.add(key);
        result.push(key);
      }
    }

    return result;
  }

  const api = {
    RAW_CATEGORIES: CATEGORIES,
    getCategories: getCleanCategories,
    getSelectedWords,
  };

  root.AEDictionary = api;
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  }
})(typeof self !== 'undefined' ? self : globalThis);
