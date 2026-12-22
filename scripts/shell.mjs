// Reads Bash and PowerShell command lines without running anything.
// The rule here: when something is unclear, show it as a command anyway. Never skip it.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const WIN = process.platform === 'win32';

/** Reads the lines of a heredoc that starts at i. Returns [body, where it ends]. */
function heredoc(src, i, { word, dash }) {
  const start = i;
  while (i < src.length) {
    let e = src.indexOf('\n', i); if (e < 0) e = src.length;
    let l = src.slice(i, e).replace(/\r$/, ''); if (dash) l = l.replace(/^\t+/, '');
    if (l === word) return [src.slice(start, i), e];
    i = e + 1;
  }
  return [src.slice(start), src.length];
}
/** Reads "<<WORD" at i. Returns the heredoc's details, or null. */
function heredocStart(src, i) {
  const m = /^<<(-?)[ \t]*(?:'([^'\n]+)'|"([^"\n]+)"|(\\?)([^\s'"<>|;&()`$]+))/.exec(src.slice(i, i + 200));
  if (!m) return null;
  return { word: m[2] ?? m[3] ?? m[5], dash: m[1] === '-', live: !(m[2] ?? m[3]) && !m[4], size: m[0].length };
}

/** From an opening bracket at i, finds the matching close. Knows quotes, comments and heredocs. */
export function closeOf(src, i, ps = false) {
  let depth = 0; const waiting = [];
  for (; i < src.length; i++) {
    const c = src[i];
    if (c === (ps ? '`' : '\\')) { i++; continue; }
    if (c === "'") { const e = src.indexOf("'", i + 1); if (e < 0) return src.length; i = e; continue; }
    if (c === '"') { i = quoteEnd(src, i, ps); continue; }
    if (c === '#' && /[\s;(]/.test(src[i - 1] ?? ' ')) { const e = src.indexOf('\n', i); if (e < 0) return src.length; i = e - 1; continue; }
    if (!ps && c === '<' && src[i + 1] === '<' && src[i + 2] !== '<' && src[i - 1] !== '<') { const h = heredocStart(src, i); if (h) { waiting.push(h); i += h.size - 1; continue; } }
    if (c === '\n' && waiting.length) { for (const h of waiting.splice(0)) i = heredoc(src, i + 1, h)[1]; i--; if (src[i + 1] !== '\n') i++; continue; }
    if (c === '(') depth++;
    else if (c === ')' && --depth <= 0) return i;
  }
  return src.length;
}
/** From an opening double quote at i, finds the closing one. A $( ) inside may hold more quotes. */
function quoteEnd(src, i, ps) {
  for (i++; i < src.length; i++) {
    if (src[i] === (ps ? '`' : '\\')) i++;
    else if (src[i] === '$' && src[i + 1] === '(') i = closeOf(src, i + 1, ps);
    else if (src[i] === '"') { if (ps && src[i + 1] === '"') { i++; continue; } return i; }
  }
  return src.length;
}

/** Splits a line into commands. Each word keeps its parts: t = text, lit = no variables, q = quoted. */
function lex(src, ps) {
  const cmds = [], bodies = [], waiting = [];
  let words = [], parts = null;
  const push = (t, lit, q = lit) => { (parts ??= []).push({ t, lit, q }); };
  const endWord = () => { if (parts) words.push({ parts }); parts = null; };
  const endCmd = (sep) => { endWord(); if (words.length) cmds.push({ words, sep }); else if (cmds.length && sep === '|') cmds.at(-1).sep ??= '|'; words = []; };
  const body = (text, live) => { endWord(); words.push({ body: bodies.push({ text, live }) - 1 }); };
  const esc = ps ? '`' : '\\';
  for (let i = 0; i < src.length; i++) {
    const c = src[i], n = src[i + 1];
    if (c === esc && n !== undefined) {
      if (n === '\r' && src[i + 2] === '\n') i++;
      else if (n !== '\n') push(n, true);
      i++;
    } else if (ps && c === '<' && n === '#') { const e = src.indexOf('#>', i + 2); i = e < 0 ? src.length : e + 1; endWord(); }
    else if (ps && c === '@' && /['"]/.test(n ?? '') && /^\r?\n/.test(src.slice(i + 2, i + 4))) {
      const at = src.indexOf('\n', i) + 1, close = '\n' + n + '@'; let e = src.indexOf(close, at - 1); if (e < 0) e = src.length;
      body(src.slice(at, Math.max(at, e)), n === '"'); i = e + 2;
    } else if (!ps && c === '$' && n === "'") {
      let s = ''; for (i += 2; i < src.length && src[i] !== "'"; i++) { if (src[i] === '\\') { const m = /^\\(x[\da-f]{1,2}|u[\da-f]{1,4}|[0-7]{1,3}|[^])/i.exec(src.slice(i, i + 8)); const v = m[1]; s += /^[xu]/i.test(v) && v.length > 1 ? String.fromCodePoint(parseInt(v.slice(1), 16)) : /^[0-7]/.test(v) ? String.fromCharCode(parseInt(v, 8)) : { n: '\n', t: '\t', r: '\r' }[v] ?? v; i += m[0].length - 1; } else s += src[i]; }
      push(s, true);
    } else if (c === "'") {
      let s = '';
      for (i++; i < src.length; i++) { if (src[i] === "'") { if (ps && src[i + 1] === "'") { s += "'"; i++; continue; } break; } s += src[i]; }
      push(s, true);
    } else if (c === '"') {
      const e = quoteEnd(src, i, ps); let s = '', lit = '';
      for (let j = i + 1; j < e; j++) {
        if (src[j] === '$' && src[j + 1] === '(') { const k = closeOf(src, j + 1, ps); s += src.slice(j, Math.min(k + 1, e)); j = k; }
        else if (src[j] === esc && (ps || /[$`"\\\n]/.test(src[j + 1] ?? ''))) { if (src[j + 1] === '$') { if (s) push(s, false, true); s = ''; push('$', true); } else if (src[j + 1] !== '\n') s += src[j + 1] ?? ''; j++; }
        else s += src[j];
      }
      push(s + lit, false, true); i = e;
    } else if (c === '$' && n === '{') { let d = 0, e = i + 1; for (; e < src.length && src[e] !== '\n'; e++) { if (src[e] === '{') d++; else if (src[e] === '}' && !--d) break; } push(src.slice(i, e + 1), false, true); i = e; }
    else if (c === '$' && n === '(') { const e = closeOf(src, i + 1, ps); push(src.slice(i, e + 1), false, true); i = e; }
    else if (!ps && c === '`') { const e = src.indexOf('`', i + 1), k = e < 0 ? src.length : e; push('$(' + src.slice(i + 1, k) + ')', false, true); i = k; }
    else if (c === '#' && !parts) { while (i + 1 < src.length && src[i + 1] !== '\n') i++; }
    else if (c === '>') {
      if (parts?.length && /^[\d*&]$/.test(parts.map((p) => p.t).join(''))) parts = null; // "2>" is a stream number
      endWord();
      const append = n === '>'; if (append) i++; else if (n === '|') i++;
      if (src[i + 1] === '&') { i++; if (/[\d-]/.test(src[i + 1] ?? '')) { while (/[\d-]/.test(src[i + 1] ?? '')) i++; continue; } }
      if (!ps && src[i + 1] === '(') { const e = closeOf(src, i + 1); push('$(' + src.slice(i + 2, e) + ')', false, true); endWord(); i = e; continue; }
      words.push({ redirect: append ? '>>' : '>' });
    } else if (!ps && c === '<' && n === '<') {
      if (src[i + 2] === '<') { i += 2; endWord(); words.push({ redirect: '<<<' }); continue; }
      const h = heredocStart(src, i); if (h) { endWord(); h.slot = { body: -1 }; words.push(h.slot); waiting.push(h); i += h.size - 1; } else i++;
    } else if (!ps && c === '<' && n === '(') { const e = closeOf(src, i + 1); push('$(' + src.slice(i + 2, e) + ')', false, true); endWord(); i = e; }
    else if (c === '<') { if (/^\d$/.test(parts?.map((p) => p.t).join('') ?? '')) parts = null; endWord(); words.push({ redirect: '<' }); }
    else if (c === '&' && n === '>') endWord();
    else if (c === '\n') { endCmd(';'); if (waiting.length) { for (const h of waiting.splice(0)) { const [t, e] = heredoc(src, i + 1, h); h.slot.body = bodies.push({ text: t, live: h.live }) - 1; i = e; } } }
    else if (c === ';') endCmd(';');
    else if (c === '&') {
      if (n === '&') { i++; endCmd('&&'); }
      else if (ps) endWord(); // the call operator
      else endCmd('&');
    } else if (c === '|') { if (n === '|') { i++; endCmd('||'); } else { if (n === '&') i++; endCmd('|'); } }
    else if (!ps && c === '(' && n === '(' && !parts) { const e = src.indexOf('))', i), nl = src.indexOf('\n', i); if (e > 0 && (nl < 0 || e < nl)) { for (const s of src.slice(i, e).matchAll(/\$\(/g)) push(src.slice(i + s.index, closeOf(src, i + s.index + 1) + 1), false, true); i = e + 1; } else endCmd(';'); }
    else if (/[()]/.test(c)) endCmd(ps && c === '(' ? '(' : ps && /^\s*\|/.test(src.slice(i + 1, i + 40)) ? '|' : ';');
    else if (ps ? /[{}]/.test(c) && !(parts?.at(-1)?.t.endsWith('$')) : (c === '{' && !parts && /\s/.test(n ?? ' ')) || (c === '}' && !parts)) endCmd(';');
    else if (/\s/.test(c)) endWord();
    else {
      const m = /[\s'"`\\$;&|<>()#]/g; m.lastIndex = i + 1; let e = m.exec(src)?.index ?? src.length;
      if (ps) { const b = src.slice(i + 1, e).search(/[{}]/); if (b >= 0) e = i + 1 + b; }
      let s = src.slice(i, e); i = e - 1;
      if (s.endsWith('$') && src[i + 1] === '{') { const z = src.indexOf('}', i); if (z > 0) { s += src.slice(i + 1, z + 1); i = z; } }
      if (src[i + 1] === '#') { s += '#'; i++; } // a # inside a word is just a letter
      if (ps && s === '\\') s = '\\';
      push(s, false, false);
    }
  }
  for (const h of waiting) h.slot.body = bodies.push({ text: '', live: false }) - 1;
  endCmd(';');
  return { cmds, bodies };
}

function expand(text, vars, ps, cwd) {
  const get = (k) => {
    const key = ps ? k.toLowerCase() : k;
    if (Object.hasOwn(vars, key)) return vars[key];
    if (/^(home|userprofile|env:userprofile|env:home)$/i.test(k)) return os.homedir();
    if (/^pwd$/i.test(k)) return cwd;
    if (ps && /^profile$/i.test(k)) return path.join(os.homedir(), 'Documents', 'WindowsPowerShell', 'profile.ps1');
    if (/^(env:)?(temp|tmp|tmpdir)$/i.test(k)) return os.tmpdir();
    if (/^(env:)?appdata$/i.test(k)) return path.join(os.homedir(), 'AppData', 'Roaming');
    if (/^(env:)?localappdata$/i.test(k)) return path.join(os.homedir(), 'AppData', 'Local');
    if (k === '_') return undefined;
    // Other settings only when they are plainly a folder, so a key is never copied into a message.
    const v = process.env[k.replace(/^env:/i, '')]; if (v && /^([a-z]:([\\/]|$)|\/)[^;:]*$/i.test(v) && !/token|secret|key|pass/i.test(k)) return v;
    return undefined;
  };
  // Leave anything inside $( ) alone: it is read as a command of its own.
  let out = '', i = 0;
  while (i < text.length) {
    if (text[i] === '$' && text[i + 1] === '(') { const e = closeOf(text, i + 1, ps), t = text.slice(i, e + 1); out += /^\$\(\s*(pwd|get-location)\s*\)$/i.test(t) ? cwd : /^\$\(\s*mktemp\b[^;|&$]*\)$/.test(t) ? path.join(os.tmpdir(), 'mktemp-new', 'x') : t; i = e + 1; continue; }
    const m = text[i] === '$' && /^\$(?:\{((?:(?:env|global|script):)?\w+)((?::?[-+?=]|[%#/^,:@])(?:[^{}]|\{[^{}]*\})*)?\}|((?:env:|global:|script:)?\w+))/i.exec(text.slice(i, i + 400));
    if (m) { const v = get((m[1] ?? m[3]).replace(/^(global|script):/i, '')), d = /^:?[-=]([\s\S]*)$/.exec(m[2] ?? '')?.[1]; out += v ?? (d !== undefined ? expand(d, vars, ps, cwd) : m[0]); i += m[0].length; } else { const e = text.indexOf('$', i + 1); out += text.slice(i, e < 0 ? undefined : e); i = e < 0 ? text.length : e; }
  }
  return out;
}

/** a{b,c} becomes ab and ac, as Bash does. */
export function braces(s, room = 64) {
  const m = /\{([^{}]*,[^{}]*)\}/.exec(s); if (!m || room < 2) return [s];
  return m[1].split(',').slice(0, room).flatMap((x) => braces(s.slice(0, m.index) + x + s.slice(m.index + m[0].length), Math.floor(room / 2)));
}
/** Turns simple PowerShell path and text joining into plain text first. */
function tidyPs(s) {
  const A = `("[^"\\n]*"|'[^'\\n]*'|[^\\s()'";|]+)`, bare = (x) => x.replace(/^["']|["']$/g, ''), join = new RegExp(`(\\()?[ \\t]*\\bjoin-path[ \\t]+(?:-path[ \\t]+)?${A}[ \\t]+(?:-childpath[ \\t]+)?${A}(?:[ \\t]+("[^"\\n]*"|'[^'\\n]*'))?([ \\t]*\\))?`, 'gi');
  for (let i = 0; i < 4 && /join-path/i.test(s); i++) s = s.replace(join, (m, o, a, b, c3, z) => (o && !z ? '(' : ' ') + `"${bare(a)}\\${bare(b)}${c3 ? '\\' + bare(c3) : ''}"` + (z && !o ? ')' : ''));
  const spots = { mydocuments: 'Documents', desktop: 'Desktop', desktopdirectory: 'Desktop', userprofile: '', applicationdata: 'AppData/Roaming', localapplicationdata: 'AppData/Local', startup: 'AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup' };
  s = s.replace(/\(?\[(?:System\.)?Environment\]::GetFolderPath\(\s*['"](\w+)['"]\s*\)\)?/gi, (m, k) => (k.toLowerCase() in spots ? '"' + path.join(os.homedir(), spots[k.toLowerCase()]) + '"' : m));
  for (let i = 0; i < 4 && /join-path/i.test(s); i++) s = s.replace(join, (m, o, a, b, c3, z) => (o && !z ? '(' : ' ') + `"${bare(a)}\\${bare(b)}${c3 ? '\\' + bare(c3) : ''}"` + (z && !o ? ')' : ''));
  for (let i = 0; i < 12; i++) { const t = s.replace(/'([^'"\n]{0,200})'[ \t]{0,9}\+[ \t]{0,9}'([^'"\n]{0,200})'/g, "'$1$2'").replace(/"([^'"\n]{0,200})"[ \t]{0,9}\+[ \t]{0,9}"([^'"\n]{0,200})"/g, '"$1$2"'); if (t === s) break; s = t; }
  s = s.replace(/\([ \t]{0,9}('[^'\n]{0,200}'|"[^"\n]{0,200}")[ \t]{0,9}\)/g, ' $1 ');
  return s.replace(/(^|[\s;|{(])[&.][ \t]{0,9}(['"])([\w-]+)\2/g, '$1 $3');
}

const SKIP = /^(sudo|doas|command|builtin|exec|time|timeout|nohup|env|nice|ionice|stdbuf|setsid|unbuffer|busybox|gtimeout|caffeinate|xvfb-run|strace|ltrace|chrt|taskset|coproc|then|do|else|elif|if|while|until|!|try|finally|catch|return)$/i;

/** Turn a command string into [{ argv, redirects, bodies, live, cwd, sep, background }]. */
export function parseCommands(command, { ps = false, cwd = process.cwd() } = {}) {
  const { cmds, bodies } = lex(ps ? tidyPs(String(command ?? '')) : String(command ?? ''), ps), vars = {}, out = [], stack = [];
  let here = cwd;
  for (const { words, sep } of cmds) {
    let argv = [];
    const redirects = [], used = [], live = [], extra = [];
    const text = (w) => (w.parts ?? []).map((p) => (p.lit ? p.t : expand(p.t, vars, ps, here))).join('');
    for (let i = 0; i < words.length; i++) {
      const w = words[i];
      if (w.redirect) {
        if (w.redirect === '<<<') { const t = words[i + 1]?.parts ? text(words[++i]) : ''; used.push(t); extra.push(t); continue; }
        const target = words[i + 1]?.parts ? text(words[++i]) : '';
        if (target) redirects.push({ input: w.redirect === '<', append: w.redirect === '>>', target });
        continue;
      }
      if (w.body !== undefined) { const b = bodies[w.body]; if (b) { used.push(b.text); if (b.live) live.push(b.text); } continue; }
      let s = text(w); const open = w.parts.some((p) => !p.q && /[{,:]/.test(p.t));
      if (!ps && open && /\{[^{}]*,/.test(s)) argv.push(...braces(s));
      else if (ps && open) {
        const flag = /^(-[a-z]+):([\s\S]+)$/i.exec(s); if (flag) { argv.push(flag[1]); s = flag[2]; }
        // a.txt,.env is a list of two
        const bits = []; let cur = ''; for (const p of flag ? [{ t: s, q: false, lit: true }] : w.parts) { const t = p.lit ? p.t : expand(p.t, vars, ps, here); if (p.q) cur += t; else { const L = t.split(','); cur += L[0]; for (const x of L.slice(1)) { bits.push(cur); cur = x; } } } bits.push(cur);
        argv.push(...bits.filter(Boolean));
      } else argv.push(s);
    }
    if (ps) {
      // $x = something, [string]$x += something, $a,$b = something
      const eq = argv.findIndex((a) => /^[+*/-]?=$/.test(a));
      const glued = /^(\$[\w:.]+|\[[\w.[\]]+\]\$[\w:.]+)[+*/-]?=([\s\S]+)$/.exec(argv[0] ?? '');
      let name = null, rest = null;
      if (eq > 0 && eq < 7 && /^[$[(]/.test(words[0]?.parts?.[0]?.t ?? '')) { name = words[0].parts.map((p) => p.t).join(''); rest = argv.slice(eq + 1); }
      else if (glued && /^[$[]/.test(words[0]?.parts?.[0]?.t ?? '')) { name = glued[1]; rest = [glued[2], ...argv.slice(1)]; }
      if (rest) {
        const key = /\$(?:global:|script:)?(\w+)$/i.exec(name)?.[1]?.toLowerCase();
        if (key && rest.length === 1 && !/^[a-z]+-[a-z]+$/i.test(rest[0])) vars[key] = rest[0];
        else if (key && /^(gc|get-content|cat|type)$/i.test(rest[0] ?? '')) vars[key] = `$(${rest.map((r) => (/\s/.test(r) ? `"${r}"` : r)).join(' ')})`;
        if (rest.length === 1 && !/^[a-z]+(-[a-z]+)?$/i.test(rest[0])) argv = ['assign', rest[0]]; else argv = rest;
      }
    } else {
      while (/^[A-Za-z_]\w*\+?=/.test(argv[0] ?? '')) {
        const a = argv.shift(), k = a.slice(0, a.indexOf('=')).replace(/\+$/, ''), v = a.slice(a.indexOf('=') + 1);
        vars[k] = v; extra.push(a);
      }
      if (/^(export|declare|local|readonly|typeset)$/.test(argv[0] ?? '')) for (const a of argv.slice(1)) { const m = /^([A-Za-z_]\w*)=([\s\S]*)$/.exec(a); if (m) vars[m[1]] = m[2]; }
      if (argv[0] === 'for' && argv[2] === 'in' && argv[3]) vars[argv[1]] = argv.slice(3).find((a) => /^\.|\.env|\.\*/.test(a)) ?? argv[3];
      if (!argv.length && extra.length) argv = ['assign', ...extra.splice(0)];
    }
    while (argv.length && (SKIP.test(argv[0]) || (ps && argv[0] === '.' && argv[1] && !/[\\/]|\.\w+$/.test(argv[1])))) {
      const was = argv.shift(); if (/^env$/i.test(was) && !argv.length) { argv = ['env']; break; }
      if (/^env$/i.test(was) && /^-S$|^--split-string/.test(argv[0] ?? '')) { argv = ['eval', ...argv.slice(1)]; break; }
      const takes = { sudo: /^-[ugChprtUDRT]$|^--(user|group|chdir|host|prompt)$/, doas: /^-[uC]$/, env: /^-[uC]$|^--(unset|chdir)$/, timeout: /^-[sk]$|^--(signal|kill-after)$/, gtimeout: /^-[sk]$|^--(signal|kill-after)$/, nice: /^-n$|^--adjustment$/, ionice: /^-[cnp]$|^--class(data)?$/, stdbuf: /^-[ioe]$/, exec: /^-a$/, 'xvfb-run': /^-[nefsw]$|^--(server-num|server-args|error-file|auth-file)$/, strace: /^-[eopsuE]$/, ltrace: /^-[eopsu]$/, taskset: /^-[cp]$/, chrt: /^-[pTPD]$/ }[was.toLowerCase()];
      if (takes || /^(setsid|time|command|unbuffer|caffeinate|busybox)$/i.test(was)) while (/^(-|\d+(\.\d+)?[smhd]?$|[A-Za-z_]\w*=)/.test(argv[0] ?? '')) { const a = argv.shift(); if (/=/.test(a) && !a.startsWith('-')) extra.push(a); if (takes?.test(a)) argv.shift(); }
      while (!ps && /^[A-Za-z_]\w*=/.test(argv[0] ?? '')) extra.push(argv.shift());
    }
    if (!argv.length && !redirects.length && !used.length) continue;
    const verb = (argv[0] ?? '').toLowerCase(), item = { argv, redirects, bodies: used, live, extra, cwd: here, sep, background: sep === '&' };
    if (/^(popd|pop-location)$/.test(verb)) { here = stack.pop() ?? here; continue; }
    if (/^(pushd|push-location)$/.test(verb)) stack.push(here);
    if (/^(cd|chdir|set-location|push-location|pushd|sl)$/.test(verb)) {
      const to = argv.slice(1).find((a) => !/^(-[A-Za-z]+|\/d)$/.test(a)), next = to && resolvePath(to, here);
      const maybe = /^(\[\[?|test)$/.test(out.at(-1)?.argv[0] ?? '') && out.at(-1).sep === '&&'; // "[ -d x ] && cd x"
      if (next && !(maybe && !fs.existsSync(next))) here = next;
      if (argv.some((a) => a.includes('$(')) || redirects.length || extra.length) out.push(item);
      continue;
    }
    out.push(item);
  }
  return out;
}

/** Absolute path, or null when the text holds something we cannot work out. */
export function resolvePath(p, cwd) {
  if (typeof p === 'string') p = p.replace(/^%(userprofile|homedrive%%homepath|homepath|appdata|localappdata|temp|tmp|systemdrive)%/i, (m, k) => ({ userprofile: os.homedir(), appdata: path.join(os.homedir(), 'AppData', 'Roaming'), localappdata: path.join(os.homedir(), 'AppData', 'Local'), temp: os.tmpdir(), tmp: os.tmpdir(), systemdrive: path.parse(os.homedir()).root })[k.toLowerCase()] ?? os.homedir());
  if (typeof p !== 'string' || !p || p.length > 4000 || /[$*?\0'"<>|\n]|%\w+%|^[a-z][a-z\d+.-]+:\/\//i.test(p)) return null;
  if (/^HK(CU|LM|CR|U|CC):/i.test(p) || /^(env|function|variable|cert):/i.test(p)) return null;
  if (p === '~' || /^~[\\/]/.test(p)) p = path.join(os.homedir(), p.slice(1));
  if (WIN) {
    if (/^\/tmp(\/|$)/.test(p)) p = path.join(os.tmpdir(), p.slice(4));
    else p = p.replace(/^\/(?:mnt\/|cygdrive\/)?([a-z])(?=\/|$)/i, (_, d) => d.toUpperCase() + ':/');
  }
  return path.resolve(cwd || process.cwd(), p);
}
