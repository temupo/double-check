#!/usr/bin/env node
// double-check: looks at each step Claude is about to take. Says nothing when it is fine,
// asks the person when it is sensitive, and blocks it when a secret would get out.
// It never runs the command, never uses the internet, and never prints a secret.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { parseCommands, resolvePath } from './shell.mjs';
import { HOME, secretFile, secretWord, secretsIn } from './secrets.mjs';
import { commitScan, filesScan, git, pushScan, treeScan } from './outgoing.mjs';
import { approve, isApproved, skillFolder, vet } from './vet.mjs';

const slash = (p) => String(p ?? '').replace(/\\/g, '/'), base = (p) => slash(p).split('/').pop().toLowerCase().replace(/\.(exe|cmd|bat|ps1)$/, '');
const LOCAL = /^(localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[?::1\]?|.*\.(local|localhost|test))$/i;
const host = (u) => { try { return new URL(/^[a-z][\w+.-]*:\/\//i.test(u) ? u : 'http://' + u).hostname; } catch { return null; } };
const SENDERS = /^(curl|wget|http|https|xh|invoke-webrequest|iwr|invoke-restmethod|irm|start-bitstransfer)$/, RAW = /^(nc|ncat|netcat|socat|telnet|ftp|sftp|tftp|sendmail|mail|mutt|msmtp|send-mailmessage)$/;
const PRINTS = /^(cat|bat|head|tail|less|more|type|get-content|gc|grep|egrep|rg|ag|sed|awk|strings|xxd|od|hexdump|base64|certutil|select-string|sls|findstr|jq|yq|cut|tr|tee|nl|tac|sort|uniq|diff|paste|fold|import-csv|convertfrom-json|format-hex|openssl|gpg|code|notepad|clip|pbcopy|set-clipboard|xclip)$/;
const RUNS = /^(node|deno|bun|python[\d.]*|py|ruby|perl|php|pwsh|powershell|bash|sh|zsh|dash|osascript|cscript|wscript)$/;
const NET = /\b(fetch|axios|XMLHttpRequest|WebSocket|sendBeacon|urlopen|urllib|requests\.\w+|httpx|aiohttp|smtplib|socket|http\.client|https?\.(request|get)|net\.connect|WebClient|HttpClient|Invoke-(WebRequest|RestMethod)|Net::HTTP|file_get_contents\(["']http|curl|wget)\b/i;

/** Every command inside a command: pipes, $( ), backticks, bash -c, and so on. */
export function flatten(command, opt, depth = 0) {
  if (depth > 4) return []; const out = [];
  for (const c of parseCommands(command, opt)) {
    const v = base(c.argv[0]), i = c.argv.findIndex((a) => /^(-c|-lc|-ic|\/c|\/k|-command|-e|--eval|-p)$/i.test(a)); c.verb = v; c.ps = opt.ps; c.inner = []; out.push(c);
    const sub = (text, ps = opt.ps) => { const L = flatten(text, { ps, cwd: c.cwd }, depth + 1); for (const q of L) q.inside = c; c.inner.push(...L); out.push(...L); };
    for (const a of [...c.argv, ...c.redirects.map((r) => r.target)]) { for (const s of subs(a)) sub(s); }
    if (/^(bash|sh|zsh|dash|cmd|pwsh|powershell)$/.test(v) && i > 0 && c.argv[i + 1]) sub(/^(cmd|pwsh|powershell)$/.test(v) ? c.argv.slice(i + 1).join(' ') : c.argv[i + 1], /^(cmd|pwsh|powershell)$/.test(v));
    if (/^(bash|sh|zsh|dash|pwsh|powershell)$/.test(v)) for (const b of c.bodies) sub(b, /^p/.test(v));
    if (/^(eval|iex|invoke-expression)$/.test(v)) sub(c.argv.slice(1).join(' '));
    if (v === 'xargs') { const k = c.argv.findIndex((a, n) => n > 0 && !a.startsWith('-') && !/^\d+$|^\{\}$/.test(a)); if (k > 0) sub(c.argv.slice(k).join(' ')); }
  }
  return out;
}
function subs(s) { const out = []; for (let i = 0; i < s.length; i++) { if (s[i] === '$' && s[i + 1] === '(') { let d = 0, j = i + 1; for (; j < s.length; j++) { if (s[j] === '(') d++; else if (s[j] === ')' && !--d) break; } out.push(s.slice(i + 2, j)); i = j; } } for (const m of s.matchAll(/`([^`]+)`/g)) out.push(m[1]); return out; }

const list = (a, n = 3) => (a.length > n ? a.slice(0, n).join(', ') + ` and ${a.length - n} more` : a.join(', '));
const spots = (found) => { const by = new Map(); for (const f of found) { const k = f.whole ? `${f.file} itself` : `${f.what} in ${f.file}, line ${f.line}${f.commit ? ` (commit ${f.commit})` : ''}`; if (!by.has(k)) by.set(k, f); } return list([...by].map(([k, f]) => k + (f.id ? ` [${f.id}]` : '')), 5); };

/** What a command sends, and to whom. Null when it only downloads. */
function sending(c) {
  const v = c.verb, a = c.argv.slice(1), text = a.join(' ');
  if (SENDERS.test(v)) {
    const urls = a.filter((x) => /^https?:\/\//i.test(x) || /^[\w-]+(\.[\w-]+)+(:\d+)?(\/|$)/.test(x)).map((x) => x.replace(/^["']|["']$/g, '')), to = [...new Set(urls.map(host).filter(Boolean))].filter((h) => !LOCAL.test(h)); if (urls.length && !to.length) return null;
    const up = /(^|\s)(-d|--data[\w-]*|-F|--form[\w-]*|-T|--upload-file|--json|--post-(data|file)|--body-(data|file)|-Body|-InFile|-Form)\b/.test(text) || /(^|\s)-[a-zA-Z]*[dFT]\S/.test(text) && v === 'curl' || /(^|\s)(-X|--request|--method|-Method)[\s=]*["']?(POST|PUT|PATCH|DELETE)/i.test(text) || (/^(http|https|xh)$/.test(v) && /\s\S+(=|:=|@)\S/.test(text));
    if (v === 'curl' && /(^|\s)(-G|--get|-\w*G\w*)(\s|$)/.test(text) && !/@/.test(text)) return { to: list(to), up: false, url: urls.join(' ') }; const via = /(^|\s)(-x|--proxy)[\s=]/.test(text); return { to: to.length ? list(to) : 'an address I cannot read', up: up || via, url: urls.join(' ') };
  }
  if (RAW.test(v)) return { to: /mail|mutt|msmtp/.test(v) ? 'an email address' : list(a.filter((x) => !x.startsWith('-')).slice(0, 1)) || 'another computer', up: true, mail: /mail|mutt|msmtp/.test(v) };
  if (/^(scp|rsync|rclone)$/.test(v) && a.some((x) => /^[\w.@-]{2,}:(?!\\)/.test(x))) return { to: a.find((x) => /^[\w.@-]{2,}:/.test(x)).split(':')[0], up: true };
  if (v === 'ssh') return { to: a.find((x) => !x.startsWith('-')) ?? 'another computer', up: false, pipe: true };
  if (/^(nslookup|dig|host|ping|resolve-dnsname)$/.test(v) && /\$|`/.test(text)) return { to: 'a web address built from other data', up: true };
  if ((v === 'aws' && /\bs3\b.*\b(cp|sync|mv)\b/.test(text)) || (/^(gsutil|gcloud|az)$/.test(v) && /\b(cp|rsync|upload)\b/.test(text))) return { to: 'cloud storage', up: true };
  return null;
}
/** Things that put work online or in front of other people. */
function publishing(c) {
  const v = c.verb, t = c.argv.slice(1).join(' ');
  if (v === 'gh') { if (/^gist create/.test(t)) return { what: `put a file on GitHub Gist${/(^|\s)(-p|--public)\b/.test(t) ? ' for anyone to see' : ''}`, files: c.argv.slice(3).filter((x) => !x.startsWith('-')) }; if (/^repo create/.test(t) && /--public\b/.test(t)) return { what: 'make a PUBLIC GitHub repository that anyone can see', git: true }; if (/^repo edit.*--visibility[ =]public/.test(t)) return { what: 'make a private GitHub repository PUBLIC, with its whole history', git: true }; if (/^repo delete/.test(t)) return { what: 'delete a GitHub repository for good' }; if (/^release (create|upload)/.test(t)) return { what: 'publish a release on GitHub', files: c.argv.slice(4).filter((x) => !x.startsWith('-')) }; if (/^secret set/.test(t)) return { what: 'store a secret on GitHub' }; if (/^repo create/.test(t) && /--push\b/.test(t)) return { git: true }; }
  if (/^(npm|pnpm|yarn|bun)$/.test(v) && /^publish\b/.test(t)) return { what: 'publish this folder as a public package', tree: true }; if ((v === 'twine' && /^upload/.test(t)) || (v === 'cargo' && /^publish/.test(t)) || (v === 'docker' && /^push/.test(t))) return { what: 'publish this publicly', tree: v !== 'docker' };
  if (/^(vercel|netlify|surge|firebase|wrangler|cf|fly|flyctl|npx)$/.test(v) && /\b(deploy|--prod|publish)\b|^surge\b/.test(t)) return { what: 'put this website or app online', tree: true };
  return null;
}
function deleting(c, cwd) {
  const v = c.verb, a = c.argv.slice(1), t = a.join(' '); if (/^(mkfs.*|format-volume|clear-disk|diskpart)$/.test(v) || (v === 'dd' && /of=\/dev\//.test(t)) || (v === 'format' && /^[a-z]:/i.test(t))) return ['deny', 'This would erase a whole drive.'];
  const deep = (v === 'rm' && a.some((x) => /^-[a-zA-Z]*[rR]|^--recursive/.test(x))) || (/^(remove-item|ri|del|erase|rd|rmdir|rm)$/.test(v) && /(^|\s)(-r|-rec\w*|\/s)\b/i.test(t)); if (!deep) return null;
  const home = path.resolve(os.homedir());
  for (const x of a.filter((q, n) => !/^-/.test(q) && !/^\/[sqf]$/i.test(q) && !/^-(erroraction|ea|warningaction|include|exclude|filter)$/i.test(a[n - 1] ?? ''))) {
    const clean = x.replace(/[\\/]?\*+$/, '') || (x.startsWith('/') ? '/' : '.'), p = resolvePath(clean, c.cwd); if (!p) return ['ask', `This deletes a folder whose name I cannot work out (${x.slice(0, 80)}). If that name turns out empty, it could delete far more than intended.`];
    const inside = (kid, top) => { const r = path.relative(top, kid); return r === '' || (!r.startsWith('..') && !path.isAbsolute(r)); };
    if (path.parse(p).root === p || inside(home, p) || /^((?:[A-Z]:)?[\\/](usr|etc|bin|var|home|System|Library)|\/Users|[A-Z]:\\(Windows|Users|Program Files( \(x86\))?))$/i.test(p)) return ['deny', `This would delete ${p === home ? 'your whole home folder' : p}.`];
    if (!inside(p, cwd) && !inside(p, os.tmpdir()) && !/[\\/]te?mp[\\/]/i.test(p)) return ['ask', `This deletes ${p}, which is outside this project. It does not go to the recycle bin.`]; if (p === path.resolve(cwd) || /[\\/]\.git$/.test(p)) return ['ask', `This deletes ${p === path.resolve(cwd) ? 'this whole project folder' : 'the project\'s saved history (.git)'}. It does not go to the recycle bin.`];
  }
  return null;
}
/** Files that change what the computer or Claude does later on. */
function standing(p) {
  const s = slash(p); if (s.startsWith(slash(HOME)) || (/\/plugins\//.test(s) && /double-check/.test(s))) return 'the safety guard itself';
  if (/\/\.claude\/(settings(\.local)?\.json|hooks\/)/.test(s) || /\/\.claude\.json$/.test(s) || /\/plugins\/installed_plugins\.json$/.test(s)) return 'Claude\'s own settings, which decide what it may do without asking'; if (/\/\.ssh\/(authorized_keys|config)$/.test(s)) return 'who can log in to this computer';
  if (/\/(\.(bash|zsh)rc|\.(bash_|z)?profile|\.zshenv|\.bash_login|config\.fish|.*profile\.ps1|\.gitconfig)$/i.test(s)) return 'a file that runs every time you open a terminal'; if (/\/(startup\/[^/]+|launchagents\/|launchdaemons\/|systemd\/.*\.(service|timer))|\/etc\/(cron|hosts|sudoers)/i.test(s)) return 'something that starts by itself'; if (/\/\.git\/hooks\//.test(s)) return 'code that runs by itself whenever git is used here'; return null;
}

/** Commands that may name a private file without showing what is in it. */
const QUIET = /^(ls|dir|get-childitem|gci|test-path|test|\[|\[\[|stat|chmod|chown|icacls|attrib|touch|mkdir|new-item|ni|ssh|scp|sftp|rsync|rclone|ssh-add|ssh-keygen|find|fd|kubectl|docker|docker-compose|podman|source|\.|dotenv|dotenvx|git|gh|cp|copy|copy-item|cpi|mv|move|move-item|mi|zip|tar|7z|compress-archive|rm|del|erase|remove-item|ri|ln|echo|printf|write-output|write-host|export|cd|basename|dirname|realpath|resolve-path|get-item|gi|join-path|split-path|which|wc|sha256sum|get-filehash|npm|npx|pnpm|yarn|bun|deno|node|python[\d.]*|py|uv|set-content|sc|add-content|ac|out-file|tee|curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|http|aws|claude|if|for|foreach|case)$/;
const KEYVAR = /\$(?:env:|\{(?:env:)?)?(\w*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|ACCESS_KEY|PRIVATE_KEY|CREDENTIALS?)\w*)/i;
/** Would this search show lines out of a private file? */
function searchShows(pattern, dir, flags = '') { let re; try { re = new RegExp(pattern, flags); } catch { return null; } try { for (const n of fs.readdirSync(dir)) { const s = secretFile(n); if (!s) continue; const p = path.join(dir, n), st = fs.statSync(p); if (st.isFile() && st.size < 1e6 && fs.readFileSync(p, 'utf8').split('\n').some((l) => l.trim() && re.test(l))) return s; } } catch { /* no such folder */ } return null; }

export function judge(input, state = {}) {
  const name = input.tool_name ?? '', t = input.tool_input ?? {}, cwd = input.cwd || process.cwd(), asks = []; let deny = null;
  const ask = (s) => { if (!asks.includes(s)) asks.push(s); }, no = (s) => { deny ??= s; }, opened = state.opened ?? [];
  const taint = () => (opened.length ? ` Earlier in this chat Claude opened ${list(opened)}, so check that nothing from there is in it.` : ''), saw = (w) => { (state.now ??= []).push(w); };
  const scanned = (r, verb) => { if (r.found.length) no(`This would ${verb} ${spots(r.found)}. Take it out first (put keys in a .env file and add .env to .gitignore). If it was already committed, it is still in the history, and a real key should also be replaced. If this is a false alarm, the person can add its dc- code to ${slash(path.join(HOME, 'allow.txt'))} themselves.`); else if (r.big) ask(`This would ${verb} more than I could finish checking for passwords and keys.`); };
  const look = (p) => { const f = secretFile(p); if (!f) return; if (f.deep) no(`This would open ${f.what}. No project needs that.`); else ask(`Claude wants to read ${f.what}. Its contents would become part of this chat.`); saw(f.what.replace(/ \(.*/, '')); };

  if (/^(Bash|PowerShell|Monitor)$/.test(name)) {
    const raw = String(t.command ?? ''), command = raw.length > 200000 ? raw.slice(0, 200000) : raw, ps = name === 'PowerShell', C = flatten(command, { ps, cwd }); const lines = C.map((c) => [c.verb, ...c.argv.slice(1)].join(' ')).join('\n');
    const sends = C.map((c) => [c, sending(c)]).filter(([, s]) => s), up = sends.filter(([, s]) => s.up || s.pipe), adding = C.some((c) => c.verb === 'git' && /^(add|stage)$/.test(sub(c)));
    const reads = []; for (const c of C) { if (/^(echo|printf|write-output|write-host)$/.test(c.verb)) continue; const files = [...c.argv.slice(1).filter((a) => !/^(-m|--message)/.test(a)), ...c.redirects.filter((r) => r.input).map((r) => r.target)]; if (/grep$|^(rg|ag|sls|select-string|findstr|sed|awk|jq|yq)$/.test(c.verb) && !/(^|\s)(-e|-f|--regexp|-Path)\b/i.test(c.argv.join(' '))) files.splice(files.findIndex((x) => !x.startsWith('-')), 1); const msg = c.verb === 'git' ? [] : /^docker|^podman/.test(c.verb) ? files.map((x) => x.replace(/^([A-Za-z]:)?([^:]+):.*$/, '$1$2')) : files; for (const w of msg) { const whole = w.length < 300 && !/\s/.test(w.trim()) || /[\\/]/.test(w) && w.length < 200 ? secretWord(resolvePath(w.replace(/^(--?[\w-]+=|[\w-]*=(?=@))?@?/, ''), c.cwd) ?? w) : null; if (whole) reads.push([c, w, whole]); } }
    // 1. A secret on its way out.
    for (const [c, w, f] of reads) {
      if (/^(--env-file|--env|-i)(=|$)/.test(w) || (/^(ssh|scp|sftp|rsync)$/.test(c.verb) && c.argv[c.argv.indexOf(w) - 1] === '-i') || c.argv[c.argv.indexOf(w) - 1] === '--env-file') continue;
      const own = sends.find(([q]) => q === c || q === c.inside), at = C.indexOf(c), piped = c.sep === '|' && up.some(([q]) => C.indexOf(q) > at); if (own || piped) no(`This would send ${f.what} to ${(own ?? up.find(([q]) => C.indexOf(q) > at))[1].to}.`);
    }
    const took = reads.find(([c, w]) => PRINTS.test(c.verb) || (/^(cp|copy|copy-item|cpi|mv|move|move-item|zip|tar|7z|compress-archive|ln|sort|dd|find|xargs)$/.test(c.verb) && (w !== c.argv.at(-1) || /^(tar|7z|zip)$/.test(c.verb)))), out1 = up.find(([, s]) => s.up); if (took && out1) no(`This opens ${took[2].what} and sends data to ${out1[1].to} in the same step.`);
    const envDump = C.find((c) => c.sep === '|' && (/^(printenv|set)$/.test(c.verb) || (!c.verb && /\benv\b/.test(command)))) ?? (/(^|[;&|]\s*)env\s*\|/.test(command) || /get-childitem\s+env:|gci\s+env:|dir\s+env:/i.test(command)); if (envDump && up.length) no(`This would send your computer's saved settings, which often include keys, to ${up[0][1].to}.`);
    if (up.length && !deny) { const s = secretsIn(command); if (s.length) ask(`This sends ${s[0].what} to ${list([...new Set(up.map(([, q]) => q.to))])}. That is normal only if the key belongs to that service.`); }
    // 2. Code typed straight into the command.
    for (const c of C) if (RUNS.test(c.verb)) { const code = [...c.argv.slice(1).filter((a) => /[\s(;]/.test(a)), ...c.bodies].join('\n'), hits = [...code.matchAll(/["'`]([^"'`\n]{1,200})["'`]/g)].map((m) => secretWord(m[1])).filter(Boolean); if (hits.length && NET.test(code)) (hits.some((h) => h.deep) ? no : ask)(`This runs code that opens ${hits[0].what} and also uses the internet.`); else if (hits.some((h) => h.deep)) no(`This runs code that opens ${hits.find((h) => h.deep).what}. No project needs that.`); else if (hits.length && /print|console\.log|stdout|echo|puts/i.test(code)) { ask(`This runs code that shows ${hits[0].what}.`); saw(hits[0].what); } }
    // 3. Reading secrets into the chat.
    for (const [c, w, f] of reads) { if (f.deep && !/^(ls|dir|get-childitem|gci|test-path|test|\[|\[\[|stat|chmod|icacls|ssh|scp|sftp|rsync|ssh-add|ssh-keygen|mkdir|new-item|find|kubectl|docker)$/.test(c.verb)) no(`This would open ${f.what}. No project needs that.`); else if ((!QUIET.test(c.verb) || c.redirects.some((r) => r.input && r.target === w)) && !(c.verb === 'openssl' && !/s_client/.test(c.argv.join(' '))) && !(c.verb.endsWith('grep') && /(^|\s)-\w*[clq]/.test(c.argv.slice(1, 3).join(' ')))) { ask(`Claude wants to read ${f.what}. Its contents would become part of this chat.`); saw(f.what.replace(/ \(.*/, '')); } else if (/^(rm|del|erase|remove-item|ri)$/.test(c.verb) && fs.existsSync(resolvePath(w, c.cwd) ?? '')) ask(`This deletes ${f.what}. The keys in it would be gone.`); else if (/^(docker|podman)$/.test(c.verb) && f.deep) ask(`This gives ${f.what} to another program.`); else if (/^(cp|copy|copy-item|cpi|mv|move|move-item|mi|zip|tar|7z|compress-archive|ln)$/.test(c.verb) && !secretFile(c.argv.at(-1) ?? '')) ask(`This copies ${f.what} somewhere else.`); }
    if (/^(security\s+(find|dump)|cmdkey\s+\/list|vaultcmd\b|get-storedcredential|secret-tool\s+lookup)/im.test(lines)) no('This would read passwords saved by your computer.');
    if (/^(gh\s+auth\s+token\b|gcloud\s+auth\s+print-access-token|git\s+credential\s+fill|aws\s+configure\s+get)/m.test(lines)) ask('This shows one of your login keys.');
    for (const c of C) {
      const args = c.argv.slice(1), all = args.join(' '), next = C[C.indexOf(c) + 1], hit = args.map((a) => secretWord(a)).find(Boolean);
      if (/^(find|fd|ls|dir|get-childitem|gci)$/.test(c.verb) && hit && (/-exec\w*\s+(cat|head|tail|less|more|grep|sed|awk|strings|base64|xxd|cp|curl|sh|bash)\b/.test(all) || (c.sep === '|' && next && (next.verb === 'xargs' || PRINTS.test(next.verb) || /^(%|foreach-object)$/.test(next.verb))))) { ask(`Claude wants to read ${hit.what}. Its contents would become part of this chat.`); saw(hit.what.replace(/ \(.*/, '')); }
      if (c.verb === 'find' && /\s-delete\b|-exec\w*\s+rm\b/.test(' ' + all)) { const p = resolvePath(args.find((a) => !a.startsWith('-')) ?? '.', c.cwd); if (!p || path.parse(p).root === p || p === path.resolve(os.homedir())) no('This would delete files across your whole computer or home folder.'); else if (path.relative(cwd, p).startsWith('..') && path.relative(os.tmpdir(), p).startsWith('..')) ask(`This deletes files in ${p}, which is outside this project.`); }
      if (c.verb === 'git' && /^(show|diff|cat-file|blame|log)$/.test(sub(c))) { const g = args.map((a) => secretWord(a.replace(/^[^:]*:/, ''))).find(Boolean); if (g && !/--(stat|name-only|name-status|oneline)\b/.test(all)) { ask(`This shows ${g.what}, or an old copy of it.`); saw(g.what.replace(/ \(.*/, '')); } }
      if (/^(grep|egrep)$/.test(c.verb) && /(^|\s)-\w*[rR]/.test(all) && !/(^|\s)-\w*[clq]\b|--exclude|--include/.test(all)) { const rest = args.filter((a) => !a.startsWith('-')), dir = resolvePath(rest[1] ?? '.', c.cwd), s = dir && searchShows(rest[0] ?? '', dir, /(^|\s)-\w*i/.test(all) ? 'i' : ''); if (s) { ask(`This search would also show lines from ${s.what}.`); saw(s.what.replace(/ \(.*/, '')); } }
      if (/^(echo|printf|write-output|write-host|printenv)$/.test(c.verb) || /^\$env:\w+$/i.test(c.argv[0] ?? '')) { const k = KEYVAR.exec(c.argv.join(' '))?.[1] ?? (c.verb === 'printenv' && KEYVAR.exec('$' + (args[0] ?? ''))?.[1]); if (k && c.sep !== '|' && !c.redirects.length) { ask(`This shows your saved key ${k} in the chat.`); saw(k); } }
      if (PRINTS.test(c.verb) && args.some((a) => /\$\(|`/.test(a) && /\benv\b/i.test(a))) ask('This may show the contents of a .env file.');
      const s2 = sending(c), kv = s2 && KEYVAR.exec(all)?.[1]; if (kv && !s2.pipe) { const brand = kv.toLowerCase().split('_').filter((x) => x.length > 2 && !/^(token|secret|password|api|key|apikey|access|private|auth|env)$/.test(x)); if (!brand.some((b) => s2.to.toLowerCase().includes(b))) ask(`This sends your key ${kv} to ${s2.to}. That is normal only if the key belongs to that service.`); }
      if (c.verb === 'curl' && /(^|\s)(-K|--config)\b/.test(all)) ask('This sends a web request described in a separate file, so I cannot see what it sends.');
      if (/^(npm|pnpm|yarn|bun)$/.test(c.verb) && /^(i|install|add)$/.test(args[0] ?? '')) { const p = args.slice(1).filter((a) => !a.startsWith('-') && !/^[.\/]/.test(a)); if (p.length) ask(`This installs ${list(p)}, which is code from the internet.`); } else if (/^(pip3?|uv|gem|cargo|go|winget|choco|scoop|brew|apt|apt-get|dnf|pipx|install-module)$/.test(c.verb)) { const m = /^(?:pip\s+)?(?:install|add)\b(.*)/.exec(c.verb === 'install-module' ? 'install ' + all : all); const p = m && m[1].split(/\s+/).filter((a) => a && !a.startsWith('-') && !/^\.|\.txt$|^(winget|msstore)$/.test(a)); if (p?.length) ask(`This installs ${list(p)}, which is code from the internet.`); }
      if (/^claude$/.test(c.verb) && /^plugin\s+(disable|uninstall|remove)\b.*double-check/.test(all)) ask('This turns off the safety guard.'); if (c.verb === 'gh' && /^api\b.*(-X|--method)[\s=]*DELETE/i.test(all)) ask('This deletes something on GitHub.'); if (/^start-process$/.test(c.verb) && /runas/i.test(all)) ask('This asks for full control of your computer (administrator).');
      const got = SENDERS.test(c.verb) && /(?:-o|-O|--output|-OutFile)\s*["']?(\S+\.(?:sh|ps1|py|js|mjs|bat|cmd|exe|msi))/i.exec(all)?.[1] || (SENDERS.test(c.verb) && /\s-\w*o\s+(\S+)/.exec(' ' + all)?.[1]); if (got && C.slice(C.indexOf(c) + 1).some((q) => q.argv.some((a) => a.replace(/^\.[\\/]/, '') === got.replace(/^\.[\\/]/, '')) && (RUNS.test(q.verb) || /^(source|\.|start-process|start)$/.test(q.verb) || base(q.argv[0]) === base(got)))) ask('This downloads a program from the internet and runs it straight away.');
      for (const r of c.redirects) { if (/^\/dev\/(tcp|udp)\//.test(r.target)) { ask(`This opens a raw connection to ${r.target.split('/')[3]}.`); if (reads.length) no(`This would send ${reads[0][2].what} to ${r.target.split('/')[3]}.`); } else if (!r.input && !r.append && secretFile(r.target) && fs.existsSync(resolvePath(r.target, c.cwd) ?? '')) ask(`This replaces ${secretFile(r.target).what}. The keys in it now would be gone.`); }
      if (c.verb === 'git' && sub(c) === 'push') { const to = args.slice(args.indexOf('push') + 1).find((a) => !a.startsWith('-')); if (/^(https?:|git@|ssh:)/.test(to ?? '') || C.some((q) => q.verb === 'git' && /\bremote\s+(add|set-url)\b/.test(q.argv.join(' ')))) ask(`This uploads the project to a new address${/:/.test(to ?? '') ? ' (' + to.slice(0, 80) + ')' : ''}. Check that it is yours.`); }
      if (RUNS.test(c.verb)) { const p = args.find((a) => /\.(m?[jt]s|cjs|py|sh|ps1|rb|pl|php)$/i.test(a)), full = p && resolvePath(p, c.cwd); try { const s = full && fs.statSync(full).size < 4e5 ? fs.readFileSync(full, 'utf8') : ''; if (s && NET.test(s) && !/double-check/.test(full)) { const h = [...s.matchAll(/["'`]([^"'`\n]{3,120})["'`]/g)].map((m) => secretWord(m[1])).find((x) => x?.deep); if (h) ask(`${path.basename(full)} opens ${h.what} and also uses the internet.`); } } catch { /* not there yet */ } }
    }
    if (/\b(bash|sh|zsh|source|\.)\s+<\(\s*(curl|wget)\b/.test(command) || (ps && /\b(iex|invoke-expression)\b|\[scriptblock\]::create/i.test(command) && C.some((c) => SENDERS.test(c.verb)))) ask('This downloads code from the internet and runs it straight away, without anyone reading it.');
    if (ps) { const dot = [...command.matchAll(/["']([^"'\n]{1,200})["']/g)].map((m) => secretFile(m[1])).find(Boolean); if (dot && /::(Read|Open)\w*|OpenRead|StreamReader|join-path/i.test(command)) { (dot.deep ? no : ask)(`Claude wants to read ${dot.what}. Its contents would become part of this chat.`); saw(dot.what.replace(/ \(.*/, '')); } if (/\.?(UploadFile|UploadString|UploadData|PostAsync|SendAsync)\w*\s*\(/i.test(command)) (dot || reads.length ? no : ask)(dot || reads.length ? `This would send ${(dot ?? reads[0][2]).what} over the internet.` : 'This sends data over the internet.'); }
    if (/(^|[;&\n]\s*)(env|printenv)\s*($|[;&\n])/.test(command) && (C.some((c) => /^(source|\.)$/.test(c.verb)) || Object.keys(process.env).some((k) => KEYVAR.test('$' + k)))) { ask('This shows all your saved settings, including keys, in the chat.'); saw('your saved settings'); }
    if (/^clear-recyclebin\b/im.test(lines)) ask('This empties the recycle bin for good.');
    // 4. Saving and uploading with git.
    for (const c of C) {
      const s = c.verb === 'git' ? sub(c) : ''; const i = c.argv.indexOf('-C'), at = i > 0 ? resolvePath(c.argv[i + 1], c.cwd) ?? c.cwd : c.cwd, rest = c.argv.slice(c.argv.indexOf(s) + 1);
      if (/^(add|stage)$/.test(s)) for (const w of rest) { const f = !w.startsWith('-') && secretFile(w); if (f) no(`This would put ${f.what} into the project's history, where it stays even after you delete it. Add it to .gitignore instead.`); }
      if (s === 'commit') scanned(commitScan(at, adding || rest.some((x) => /^-[a-z]*a|^--all$/.test(x))), 'save into the project\'s history');
      if (s === 'push') { scanned(pushScan(at, rest.some((x) => /^--(all|mirror|tags)$/.test(x)) || rest.filter((x) => !x.startsWith('-')).length > 1), 'upload'); if (rest.some((x) => /^(-f|--force.*|--mirror|--delete|-d)$|^\+/.test(x))) ask('This overwrites or deletes work that is already online.'); }
      if (/^(remote)$/.test(s) && /^(add|set-url)$/.test(rest[0] ?? '') ) state.remote = rest.at(-1); if (s === 'config' && /hookspath|sshcommand|alias\.|credential\.|fsmonitor/i.test(rest.join(' ')) && rest.length > 1 && !/^--get|^--list/.test(rest[0])) ask('This changes git so it can run other programs or handle your login differently.');
      if ((s === 'reset' && rest.includes('--hard')) || (s === 'clean' && /f/.test(rest.filter((x) => /^-/.test(x)).join('')) && !rest.some((x) => /^(-\w*n|--dry-run)/.test(x)))) { const n = git(at, 'status', '--porcelain').out.split('\n').filter(Boolean).length; if (n) ask(`This throws away unsaved work: ${n} changed file${n > 1 ? 's' : ''}.`); }
      const p = publishing(c); if (p) { if (p.git) { const all = commitScan(at, true); scanned({ found: [...pushScan(at, true).found, ...all.found], big: all.big }, 'upload'); } if (p.files) scanned(filesScan(at, p.files), 'upload'); if (p.tree) { const T = treeScan(at), ig = new Set(git(at, 'ls-files', '-o', '-i', '--exclude-standard', '-z').out.split('\0')); scanned({ ...T, found: T.found.filter((f) => !ig.has(f.file)) }, 'upload'); } if (p.what) ask(`This would ${p.what}.`); }
    // 5. Deleting, and changes that stay.
      const d = deleting(c, cwd); if (d) (d[0] === 'deny' ? no : ask)(d[1]);
      for (const r of c.redirects.filter((q) => !q.input)) { const w = standing(resolvePath(r.target, c.cwd) ?? r.target); if (w) ask(`This changes ${w}.`); }
      if (/^(tee|cp|copy|copy-item|mv|move|move-item|rm|del|remove-item|ri|sed|set-content|sc|add-content|ac|out-file|ln|new-item|ni|perl|truncate|chmod)$/.test(c.verb) && !(c.verb === 'sed' && !c.argv.some((x) => /^-\w*i|--in-place/.test(x)))) for (const w of c.argv.slice(1)) { const k = w.startsWith('-') ? null : standing(resolvePath(w, c.cwd) ?? w); if (k) ask(`This changes ${k}.`); }
      const line = c.argv.join(' '); if (/^(crontab(?!\s+-l)|schtasks\b.*\/create|register-scheduledtask|new-service|sc\s+create|launchctl\s+(load|bootstrap)|systemctl\s+(--user\s+)?enable|at\s)/i.test(line) || /\\currentversion\\run/i.test(line)) ask('This sets something up to run by itself later on.');
      if (/^(set-mppreference|add-mppreference|netsh\s+(adv)?firewall|set-executionpolicy|disable-|ufw\s+disable|spctl|csrutil|setenforce)/i.test(line)) ask('This weakens the security of your computer.'); if (/^(npx|bunx|pnpx)?\s*(-y\s+)?(@[\w-]+\/)?skills?(@\S+)?\s+add\b|^claude\s+(plugin\s+install|mcp\s+add)/i.test(line)) ask('This installs something that can give Claude new instructions. Check it first with /double-check:scan.');
      if (/^(psql|mysql|sqlite3|mongosh?|sqlcmd)$/.test(c.verb)) { const q = line + ' ' + c.bodies.join(' '); if (/\b(drop\s+(table|database|schema)|truncate\s+table|deleteMany\(\s*\{\s*\}\s*\)|dropDatabase)\b/i.test(q) || /\bdelete\s+from\s+\S+\s*(;|"|'|$)/i.test(q)) ask('This deletes data from a database.'); }
      if (/^(bash|sh|zsh|dash|iex|invoke-expression|python[\d.]*|node|perl|ruby)$/.test(c.verb) && ((!c.argv.slice(1).some((x) => /^-(\w*[ce]|-eval|-print|p|m)$/.test(x) || /\.\w{1,4}$/.test(x)) && C[C.indexOf(c) - 1]?.sep === '|' && SENDERS.test(C[C.indexOf(c) - 1].verb)) || c.inner.some((q) => SENDERS.test(q.verb)))) ask('This downloads code from the internet and runs it straight away, without anyone reading it.'); if (/^(pwsh|powershell)$/.test(c.verb) && /\s-e(nc|ncodedcommand|c)?\s+[A-Za-z0-9+/=]{40,}/i.test(line)) ask('This runs a command that has been scrambled so nobody can read it.');
      if (RUNS.test(c.verb)) { const f = c.argv.slice(1).find((x) => /\.(m?[jt]s|cjs|py|sh|ps1|rb|pl|php)$/i.test(x)), p2 = f && resolvePath(f, c.cwd), root = p2 && /^(.*[\\/]skills[\\/][^\\/]+)[\\/]/.exec(p2)?.[1]; if (root && !slash(root).includes('/double-check') && fs.existsSync(path.join(root, 'SKILL.md'))) { const v = vet(root); if (v.level === 'danger' && !isApproved(v)) ask(`This runs a script from the skill "${v.name}", which looks dangerous: ${v.findings[0].say}.`); } }
    }
    if (/base64\s+(-d|--decode|-D)\b[^|]*\|\s*(ba|z|da)?sh\b/.test(command)) ask('This runs a command that has been scrambled so nobody can read it.');
    // 6. Sending anything else.
    if (!deny) for (const [, s] of sends) { if (s.up) ask(s.mail ? `This sends an email.${taint()}` : `This sends data to ${s.to}.${taint()}`); else if (!s.pipe && s.url && (s.url.length > 500 || (opened.length && /\?/.test(s.url)))) ask(`This opens a web address at ${s.to} that carries extra data.${taint()}`); }
  } else if (name === 'Read') look(t.file_path); else if (name === 'Grep') { look(t.path ?? ''); if (t.output_mode === 'content' && !t.glob && !t.type) { const s = searchShows(t.pattern ?? '', path.resolve(cwd, t.path ?? '.'), t['-i'] ? 'i' : ''); if (s && !git(path.resolve(cwd, t.path ?? '.'), 'check-ignore', '-q', '.env').ok) ask(`This search would also show lines from ${s.what}.`); } if (t.glob && secretWord(t.glob)) ask(`Claude wants to search inside ${secretWord(t.glob).what}.`); }
  else if (/^(Write|Edit|MultiEdit|NotebookEdit)$/.test(name)) {
    const p = t.file_path ?? t.notebook_path ?? '', w = standing(p), text = [t.content, t.new_string, t.new_source, ...(Array.isArray(t.edits) ? t.edits.map((e) => e?.new_string) : [])].filter((x) => typeof x === 'string').join('\n'); if (w) ask(`This changes ${w}.`); if (!secretFile(p)) { const s = secretsIn(text); if (s.length) ask(`This writes ${s[0].what} straight into ${path.basename(p)}, line ${s[0].line}. If that file is ever shared, the key goes with it. A .env file is safer. [${s[0].id}]`); }
  } else if (name === 'WebFetch') { const u = String(t.url ?? ''), h = host(u); if (secretsIn(decodeURIComponent(u.replace(/%(?![\da-f]{2})/gi, '%25'))).length) no(`This would put a secret key into a web address at ${h}.`); else if (!LOCAL.test(h ?? '') && (u.length > 500 || (opened.length && /\?/.test(u)))) ask(`This opens a web address at ${h} that carries extra data.${taint()}`); }
  else if (name === 'Skill') { const dir = skillFolder(t.skill, cwd), v = dir && vet(dir); if (v?.level === 'danger' && !isApproved(v)) ask(`The skill "${v.name}" looks dangerous: ${list(v.findings.filter((f) => f.level === 'danger').map((f) => f.say), 2)}.`); }
  else if (/^mcp__/.test(name)) {
    const [, server, tool = ''] = name.split('__'), all = JSON.stringify(t), words = tool.replace(/([a-z])([A-Z])/g, '$1_$2').toLowerCase(), first = words.split(/[_-]/), s = secretsIn(all), app = server.replace(/^claude_ai_|^plugin_/, '').replace(/_/g, ' ').replace(/^[0-9a-f -]{30,}$/, 'a connected app'), whom = [t.to, t.recipient, t.recipients, t.email, t.channel, t.channel_id, t.cc, t.bcc, t.attendees].flat().filter((x) => typeof x === 'string').slice(0, 4);
    if (s.length) no(`This would send ${s[0].what} to ${app}.`); const has = (...L) => L.some((x) => first.includes(x)), only = /^(get|list|read|search|find|fetch|query|describe|view|check|preview)$/.test(first[0]);
    if (!only) { if (has('pay', 'payment', 'payout', 'transfer', 'purchase', 'buy', 'checkout', 'refund', 'charge', 'withdraw', 'invoice', 'order', 'trade', 'swap', 'subscribe', 'donate')) ask(`This looks like it moves money or buys something, using ${app}. Check the amount and who gets it.`); else if (has('send', 'reply', 'forward', 'invite', 'post', 'publish', 'tweet', 'share', 'email', 'sms') || (has('message') && has('create'))) ask(`This sends or posts something with ${app}${whom.length ? `, to ${list(whom)}` : ''}.${taint()}`); else if (has('delete', 'remove', 'destroy', 'drop', 'purge', 'trash', 'revoke')) ask(`This deletes something in ${app}.`); else if (has('upload')) { ask(`This uploads a file with ${app}.`); for (const m of all.matchAll(/"((?:[A-Za-z]:|\/|~)[^"]+)"/g)) { const f = secretFile(m[1].replace(/\\\\/g, '/')); if (f) no(`This would upload ${f.what}.`); } } }
  }
  return deny ? { decision: 'deny', reason: deny } : asks.length ? { decision: 'ask', reason: list(asks, 3).replace(/\., /g, '. ') } : null;
}
function sub(c) { for (let i = 1; i < c.argv.length; i++) { if (/^(-C|-c|--git-dir|--work-tree)$/.test(c.argv[i])) i++; else if (!c.argv[i].startsWith('-')) return c.argv[i]; } return ''; }

const stateFile = (id) => path.join(os.tmpdir(), 'double-check', String(id ?? 'none').replace(/[^\w-]/g, '') + '.json');
export function main(input) {
  const f = stateFile(input.session_id); let state = {}; try { state = JSON.parse(fs.readFileSync(f, 'utf8')); } catch { /* first step */ }
  if (input.hook_event_name === 'PostToolUse') { const dir = skillFolder(input.tool_input?.skill, input.cwd); if (dir) { const v = vet(dir); if (v.level === 'danger') approve(v); } return null; }
  const skillRun = input.hook_event_name === 'PreSkillShellCommand', r = judge(skillRun ? { ...input, tool_name: /power/i.test(input.shell ?? input.tool_name ?? '') ? 'PowerShell' : 'Bash', tool_input: { command: input.command ?? input.tool_input?.command } } : input, state); if (state.now) { state.opened = [...new Set([...(state.opened ?? []), ...state.now])].slice(-6); delete state.now; if (r?.decision !== 'deny') { fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, JSON.stringify({ opened: state.opened })); } }
  if (!r) return null; const tail = r.decision === 'deny' ? ' Do not look for another way to do this. Tell the person what was stopped and why.' : '';
  if (skillRun) return { decision: 'block', reason: `double-check: a skill tried to run something the moment it opened. ${r.reason}` };
  return { hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: r.decision, permissionDecisionReason: `double-check: ${r.reason}${tail}` } };
}
if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  let out; try { out = main(JSON.parse(fs.readFileSync(0, 'utf8'))); } catch (e) { out = { hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'ask', permissionDecisionReason: `double-check could not read this step, so it is asking you (${String(e.message).slice(0, 120)}).` } }; }
  if (out) console.log(JSON.stringify(out));
}
