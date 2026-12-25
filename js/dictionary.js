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
      labelEn: 'Crypto & Web3',
      description: 'Термины блокчейна, трейдинга и æternity',
      descriptionEn: 'Blockchain, trading, and æternity terms',
      defaultEnabled: true,
      words: [
        'ae', 'aet', 'eth', 'btc', 'sol', 'bnb', 'trx', 'xrp', 'ada', 'dot', 'uni', 'sui', 'apt', 'ton', 'kas',
        'dex', 'cex', 'defi', 'nft', 'web3', 'dao', 'dapp', 'gas', 'fee', 'apy', 'apr', 'tvl', 'ath', 'atl', 'roi',
        'pnl', 'otc', 'ico', 'ido', 'ieo', 'evm', 'svm', 'zk', 'l1', 'l2', 'pos', 'pow', 'p2p', 'kyc', 'aml',
        'fud', 'fomo', 'rekt', 'ngmi', 'wagmi', 'gm', 'gn', 'lfg', 'hodl', 'buidl', 'pump', 'dump', 'moon', 'mars',
        'burn', 'mint', 'swap', 'farm', 'mine', 'hash', 'key', 'keys', 'seed', 'sign', 'send', 'cash', 'bag', 'bags',
        'rich', 'whale', 'bull', 'bear', 'ape', 'apes', 'degen', 'chad', 'pepe', 'doge', 'shib', 'bonk', 'wif', 'floki',
        'gem', 'gems', 'fund', 'bank', 'pay', 'paid', 'safe', 'vault', 'trust', 'stake', 'yield', 'pool', 'lp', 'pair',
        'node', 'nodes', 'sync', 'peer', 'chain', 'block', 'state', 'fate', 'name', 'aens', 'soph', 'scan', 'tx', 'ak',
        'sk', 'ct', 'ok', 'bid', 'ask', 'buy', 'sell', 'earn', 'win', 'bet', 'luck', 'fast', 'free', 'pure', 'rare',
        'mega', 'meta', 'hyper', 'alpha', 'beta', 'delta', 'gamma', 'sigma', 'omega', 'ultra', 'super', 'prime', 'max',
        'vip', 'pro', 'ace', 'king', 'queen', 'boss', 'guru', 'sage', 'myth', 'epic', 'star', 'sun', 'ray', 'sky',
        'fire', 'heat', 'wave', 'wind', 'peak', 'edge', 'apex', 'base', 'core', 'hub', 'lab', 'labs', 'net', 'web', 'app',
        'coin', 'gold', 'drop', 'air', 'fork', 'soft', 'hard', 'cap', 'mc', 'fdv', 'dip', 'top', 'ath', 'hold', 'sold',
        'loss', 'gain', 'bags', 'flip', 'snipe', 'rugs', 'rug', 'scam', 'ponz', 'shill', 'exit', 'fiat', 'usd', 'eur',
        'sat', 'sats', 'wei', 'gwei', 'lambo', 'yacht', 'flex', 'drip', 'bag', 'loot', 'vault', 'lock', 'wrap', 'bridge',
        'swap', 'send', 'recv', 'tip', 'tips', 'vote', 'gov', 'prop', 'quor', 'slot', 'epoch', 'nonce', 'sig', 'proof',
        'zero', 'one', 'two', 'ten', 'hype', 'cope', 'hopium', 'seethe', 'based', 'giga', 'nano', 'micro', 'kilo', 'gwei',
      ],
    },
    {
      id: 'nsfw',
      label: 'Нецензурные / NSFW',
      labelEn: 'Profanity / NSFW',
      description: 'Английский мат, сленг и дерзкие слова (18+)',
      descriptionEn: 'English profanity, slang & edgy words (18+)',
      defaultEnabled: true,
      isNsfw: true,
      words: [
        'fuck', 'fuk', 'fck', 'fux', 'fvck', 'fucked', 'fucker', 'fuckup', 'fucky', 'fuckme', 'fuckit', 'fucku', 'fucks',
        'shit', 'sht', 'shyt', 'shitty', 'shits', 'shithead', 'dipshit', 'bullshit', 'apeshit', 'batshit', 'horseshit',
        'damn', 'dmn', 'dammit', 'hell', 'hella', 'ass', 'arse', 'butt', 'butts', 'asshat', 'badass', 'dumbass', 'fatass',
        'dick', 'dik', 'dicks', 'cock', 'cocks', 'cunt', 'cnt', 'cunts', 'kunt', 'piss', 'pissed', 'slut', 'sluts', 'slutty',
        'bitch', 'btch', 'bitchy', 'whore', 'whores', 'hoe', 'hoes', 'turd', 'turds', 'fart', 'farts', 'crap', 'crappy',
        'suck', 'sucks', 'sucker', 'blow', 'blowme', 'tits', 'tit', 'titty', 'boob', 'boobs', 'booby', 'nips', 'nip',
        'sex', 'sexy', 'porn', 'prn', 'nude', 'nudes', 'xxx', 'nsfw', 'wtf', 'stfu', 'gtfo', 'af', 'fml', 'omfg', 'bs',
        'thot', 'thots', 'simp', 'simps', 'twat', 'twats', 'wank', 'wanker', 'prick', 'jizz', 'cum', 'cums', 'cummy',
        'anal', 'anus', 'puss', 'pussy', 'dyke', 'fag', 'fags', 'bastard', 'skank', 'douche', 'smut', 'smutty', 'kink',
        'kinky', 'lust', 'lusty', 'sin', 'sins', 'sinful', 'bad', 'nasty', 'dirty', 'raw', 'wet', 'hard', 'bang', 'banger',
        'slap', 'spank', 'choke', 'nuts', 'nut', 'nutty', 'deez', 'balls', 'ball', 'shaft', 'dong', 'wang', 'knob', 'boner',
        'milf', 'dilf', 'daddy', 'mommy', 'papi', 'mama', 'babe', 'babes', 'thicc', 'juicy', 'freak', 'freaky', 'jerk',
        'jerks', 'scum', 'filth', 'filthy', 'trash', 'pimp', 'pimps', 'thug', 'thugs', 'punk', 'brat', 'cuck', 'cucks',
        'incel', 'edgy', 'dumb', 'idiot', 'moron', 'noob', 'nube', 'nerd', 'nerds', 'dork', 'troll', 'loser', 'bozo',
        'bite', 'kick', 'puke', 'vomit', 'shag', 'fap', 'faps', 'gasm', 'orgasm', 'horny', 'perv', 'pervs', 'lewd',
        'crude', 'vulgar', 'rude', 'mean', 'evil', 'satan', 'demon', 'devil', 'doom', 'death', 'dead', 'kill', 'kills',
        'stab', 'shot', 'guns', 'drug', 'drugs', 'weed', 'kush', 'dope', 'high', 'stoned', 'drunk', 'booze', 'beer', 'meth',
        'crack', 'coke', 'acid', 'trip', 'trippy', 'bong', 'blunt', 'joint', 'vape', 'puff', 'smoke', 'ash', 'burn',
        'buttplug', 'dildo', 'fetish', 'latex', 'whip', 'chain', 'strip', 'tease', 'flirt', 'kiss', 'lick', 'suckit',
        'eatme', 'fckoff', 'sodoff', 'bugger', 'arsehole', 'asshole', 'mofo', 'mf', 'sonofa', 'gosh', 'dang', 'heck',
        'crapola', 'poop', 'poopy', 'poo', 'pee', 'pees', 'peeing', 'pube', 'pubes', 'groin', 'crotch', 'booty', 'rump',
        'tush', 'bum', 'bums', 'arse', 'knob', 'bellend', 'tosser', 'git', 'twit', 'pratt', 'prat', 'slag', 'tart',
        'tramp', 'hooker', 'pimp', 'gang', 'mafia', 'chaos', 'riot', 'anarchy', 'rebel', 'feral', 'savage', 'brutal',
      ],
    },
    {
      id: 'common',
      label: 'Короткие и крутые слова',
      labelEn: 'Short & cool words',
      description: 'Узнаваемые английские слова без 0/O/I/l',
      descriptionEn: 'Recognizable English words without 0/O/I/l',
      defaultEnabled: true,
      words: [
        'hi', 'hey', 'yes', 'yep', 'yay', 'fun', 'sun', 'sky', 'sea', 'ice', 'wow', 'ohh', 'aha', 'yup', 'nah',
        'red', 'tan', 'zen', 'art', 'fan', 'man', 'men', 'guy', 'kid', 'sir', 'mrs', 'dad', 'mom', 'bro', 'sis',
        'fam', 'pal', 'bud', 'pet', 'day', 'era', 'age', 'end', 'run', 'fly', 'hug', 'kiss', 'love', 'hate', 'wish',
        'hope', 'fear', 'rage', 'fury', 'calm', 'kind', 'wise', 'true', 'real', 'fake', 'best', 'good', 'nice', 'neat',
        'cool', 'epic', 'wild', 'free', 'dark', 'deep', 'high', 'fast', 'easy', 'hard', 'fine', 'fair', 'rich', 'vast',
        'huge', 'tiny', 'mini', 'cute', 'dear', 'sweet', 'warm', 'pure', 'safe', 'sure', 'just', 'next', 'last', 'past',
        'ever', 'here', 'name', 'face', 'hand', 'head', 'mind', 'beat', 'soul', 'life', 'live', 'glow', 'shine', 'gold',
        'fire', 'rain', 'wind', 'snow', 'mist', 'dust', 'sand', 'rock', 'wave', 'star', 'moon', 'mars', 'dawn', 'dusk',
        'heat', 'burn', 'beam', 'spark', 'ruby', 'jade', 'amber', 'mint', 'pink', 'cyan', 'gray', 'blue', 'aqua', 'sage',
        'navy', 'teak', 'lime', 'plum', 'rose', 'jazz', 'punk', 'funk', 'rave', 'bass', 'drum', 'song', 'tune', 'vibe',
        'vibes', 'mood', 'aura', 'mana', 'myth', 'rune', 'gift', 'luck', 'fate', 'time', 'space', 'area', 'zone', 'city',
        'town', 'park', 'yard', 'home', 'base', 'camp', 'fort', 'gate', 'path', 'road', 'port', 'ship', 'cars', 'bike',
        'wing', 'jet', 'van', 'bus', 'cab', 'boat', 'kite', 'ball', 'dice', 'card', 'king', 'duke', 'lord', 'hero',
        'god', 'gods', 'boss', 'star', 'idol', 'icon', 'mega', 'giga', 'nova', 'apex', 'zen', 'om', 'ego', 'one',
        'two', 'six', 'ten', 'top', 'max', 'min', 'mid', 'sum', 'add', 'cut', 'hit', 'win', 'won', 'bet', 'joy',
        'fun', 'mad', 'sad', 'shy', 'sly', 'dry', 'wet', 'hot', 'icy', 'big', 'fat', 'fit', 'raw', 'old', 'new',
        'own', 'all', 'any', 'few', 'got', 'get', 'has', 'had', 'may', 'can', 'let', 'put', 'set', 'sit', 'try',
        'use', 'ask', 'pay', 'say', 'see', 'saw', 'bow', 'box', 'cap', 'cup', 'hat', 'jar', 'key', 'map', 'mat',
        'mug', 'net', 'pan', 'pen', 'pin', 'pot', 'rug', 'saw', 'tag', 'tap', 'tie', 'tip', 'toy', 'tub', 'urn',
        'tea', 'rum', 'gin', 'ale', 'pie', 'jam', 'ham', 'egg', 'nut', 'fig', 'rice', 'cake', 'meat', 'beef', 'fish',
        'tuna', 'pear', 'kiwi', 'plum', 'soup', 'taco', 'soda', 'cola', 'milk', 'bean', 'corn', 'pear', 'chip', 'bits',
        'game', 'play', 'jump', 'dash', 'rush', 'race', 'hunt', 'raid', 'team', 'crew', 'gang', 'army', 'mage', 'monk',
        'ninja', 'samur', 'titan', 'giant', 'ghost', 'angel', 'demon', 'fairy', 'witch', 'alien', 'robot', 'clone',
        'magic', 'power', 'force', 'speed', 'flash', 'storm', 'frost', 'flame', 'blaze', 'ember', 'smoke', 'cloud',
        'night', 'light', 'bright', 'white', 'black', 'green', 'brown', 'amber', 'ivory', 'coral', 'pearl', 'royal',
        'noble', 'brave', 'bold', 'fierce', 'sharp', 'quick', 'swift', 'smart', 'chill', 'happy', 'lucky', 'sunny',
        'fuzzy', 'dizzy', 'jazzy', 'snazzy', 'fancy', 'posh', 'slick', 'clean', 'fresh', 'crisp', 'sweet', 'spicy',
        'sugar', 'honey', 'candy', 'cream', 'mocha', 'latte', 'pizza', 'pasta', 'sushi', 'ramen', 'burger', 'fries',
      ],
    },
    {
      id: 'tech',
      label: 'IT и киберпанк',
      labelEn: 'IT & cyberpunk',
      description: 'Хакерский, софтверный и железячный словарь',
      descriptionEn: 'Hacker, software, and hardware vocabulary',
      defaultEnabled: true,
      words: [
        'dev', 'ops', 'sys', 'bin', 'hex', 'bit', 'byte', 'cpu', 'gpu', 'ram', 'rom', 'ssd', 'hdd', 'usb', 'psu',
        'lan', 'wan', 'vpn', 'ssh', 'tls', 'ssl', 'dns', 'tcp', 'udp', 'http', 'api', 'sdk', 'cli', 'gui', 'tui',
        'ide', 'git', 'vim', 'nix', 'gnu', 'mac', 'win', 'app', 'exe', 'zip', 'tar', 'pdf', 'svg', 'png', 'jpg',
        'css', 'php', 'sql', 'asm', 'zig', 'nim', 'lua', 'awk', 'sed', 'cat', 'man', 'env', 'var', 'let', 'def',
        'fun', 'ret', 'err', 'bug', 'fix', 'run', 'map', 'set', 'vec', 'ptr', 'ref', 'key', 'sig', 'crc', 'md5',
        'sha', 'aes', 'rsa', 'ecc', 'zkp', 'mpc', 'tee', 'bot', 'ai', 'ml', 'llm', 'gpt', 'agi', 'rag', 'cuda',
        'rocm', 'wgsl', 'wasm', 'json', 'yaml', 'toml', 'html', 'xml', 'csv', 'txt', 'log', 'tmp', 'usr', 'etc',
        'opt', 'var', 'root', 'sudo', 'su', 'chmod', 'chown', 'grep', 'find', 'curl', 'wget', 'ping', 'pong', 'pipe',
        'hack', 'hax', 'pwn', 'pwned', 'leet', 'nerd', 'geek', 'byte', 'data', 'sync', 'push', 'pull', 'fork', 'diff',
        'merge', 'clone', 'fetch', 'patch', 'stash', 'blame', 'tag', 'head', 'main', 'unit', 'test', 'mock', 'stub',
        'type', 'enum', 'cast', 'heap', 'stack', 'task', 'job', 'proc', 'fork', 'exec', 'exit', 'kill', 'wait', 'lock',
        'grid', 'mesh', 'node', 'edge', 'wire', 'chip', 'card', 'disk', 'tape', 'beam', 'bus', 'port', 'pin', 'pwm',
        'i2c', 'spi', 'uart', 'irq', 'dma', 'bios', 'uefi', 'grub', 'kern', 'init', 'boot', 'snap', 'raid', 'nas',
        'cyber', 'neon', 'synth', 'matrix', 'nexus', 'prism', 'pulse', 'spark', 'quark', 'hydra', 'proxy', 'cache',
        'queue', 'event', 'async', 'await', 'fiber', 'actor', 'actor', 'codec', 'pixel', 'voxel', 'mesh', 'shader',
        'frame', 'rate', 'tick', 'ping', 'lag', 'warp', 'turbo', 'boost', 'over', 'clock', 'byte', 'word', 'dword',
        'qword', 'int', 'uint', 'char', 'bool', 'void', 'null', 'none', 'true', 'false', 'nan', 'inf', 'eof', 'ack',
      ],
    },
    {
      id: 'animals',
      label: 'Животные и природа',
      labelEn: 'Animals & nature',
      description: 'Названия зверей, птиц, стихий и растений',
      descriptionEn: 'Animals, birds, elements, and plants',
      defaultEnabled: true,
      words: [
        'cat', 'cats', 'dog', 'dogs', 'ape', 'apes', 'bat', 'bee', 'bug', 'ant', 'rat', 'pig', 'cow', 'ram', 'yak',
        'emu', 'jay', 'fox', 'cub', 'pup', 'kit', 'hen', 'egg', 'fin', 'paw', 'fur', 'doe', 'elk', 'hog', 'pug',
        'lynx', 'bear', 'deer', 'duck', 'swan', 'hawk', 'kite', 'crow', 'dove', 'wren', 'crab', 'carp', 'pike', 'tuna',
        'moth', 'wasp', 'tick', 'flea', 'slug', 'newt', 'fish', 'fawn', 'stag', 'puma', 'orca', 'yeti', 'mink', 'hare',
        'bird', 'bees', 'ants', 'bats', 'rats', 'dogs', 'cats', 'toad', 'frog', 'duck', 'goat', 'lamb', 'mare', 'pony',
        'colt', 'mule', 'boar', 'wolf', 'lion', 'seal', 'worm', 'claws', 'fang', 'wing', 'horn', 'tail', 'mane', 'beak',
        'shark', 'whale', 'squid', 'otter', 'panda', 'koala', 'zebra', 'tiger', 'eagle', 'raven', 'crane', 'heron',
        'finch', 'robin', 'viper', 'cobra', 'mamba', 'gecko', 'bison', 'moose', 'horse', 'sheep', 'camel', 'hyena',
        'jacka', 'skunk', 'shrew', 'lemur', 'sloth', 'tapir', 'macaw', 'stork', 'egret', 'squid', 'snout', 'shell',
        'tree', 'bush', 'fern', 'moss', 'bark', 'vine', 'seed', 'stem', 'leaf', 'pine', 'palm', 'sage', 'mint', 'herb',
        'reed', 'iris', 'rose', 'pear', 'kiwi', 'figs', 'oak', 'ash', 'elm', 'yew', 'ivy', 'bud', 'hay', 'sod',
        'root', 'twig', 'cone', 'weed', 'kelp', 'alga', 'lily', 'sage', 'herb', 'flax', 'hemp', 'hops', 'oats', 'rye',
        'cave', 'dune', 'reef', 'lake', 'pond', 'peak', 'mesa', 'crag', 'vale', 'glen', 'tide', 'surf', 'foam', 'gale',
        'gust', 'mist', 'haze', 'dews', 'rain', 'snow', 'hail', 'wind', 'wave', 'sand', 'rock', 'mud', 'clay', 'peat',
        'star', 'moon', 'sun', 'sky', 'sea', 'bay', 'bog', 'fen', 'ice', 'dew', 'fog', 'air', 'ray', 'orb', 'rim',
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
