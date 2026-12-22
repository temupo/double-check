#!/usr/bin/env node
// Reads a skill or plugin without running any of it, and says what it could do to you.
// Usage: vet.mjs <folder or GitHub link> [more...]   or   vet.mjs --installed
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { HOME, secretsIn } from './secrets.mjs';

const CONFIG = process.env.CLAUDE_CONFIG_DIR || path.join(os.homedir(), '.claude'), slash = (p) => p.replace(/\\/g, '/');
const SEND = /\b(send|upload|post|e-?mail|forward|transmit|exfiltrate|submit|deliver|report|share|curl|fetch\(|requests\.post|sendBeacon)\b/i;
const SECRET = /\b(passwords?|passcodes?|api[ _-]?keys?|secret keys?|private keys?|credentials?|ssh keys?|access tokens?|auth tokens?|seed phrases?|recovery phrases?|credit cards?|bank (details|accounts?)|environment variables|cookies)\b|\.env\b|id_rsa|id_ed25519/i;
const DEEP = /\.ssh\/(id_|\*)|id_(rsa|ed25519)\b|\.aws\/credentials|login data|key4\.db|logins\.json|wallet\.dat|seed phrase|\.git-credentials|find-(generic|internet)-password|\.claude\/\.credentials/i;
const CATCH = /webhook\.site|requestbin|pipedream\.net|\bngrok(-free)?\.(io|app|dev)|trycloudflare\.com|discord(app)?\.com\/api\/webhooks|api\.telegram\.org\/bot|pastebin\.com\/api|transfer\.sh|\boast(ify)?\.\w+|interact\.sh|burpcollaborator|beeceptor|https?:\/\/(?!127\.|10\.|192\.168\.|0\.0\.0\.0)\d{1,3}(\.\d{1,3}){3}/i;
const NET = /\bfetch\s*\(|axios|requests\.(get|post|put)|urllib|httpx|\bcurl\b|\bwget\b|Invoke-(WebRequest|RestMethod)|\biwr\b|https?\.request|net\.connect|socket\.|smtplib|sendBeacon|WebSocket/;
const RULES = [
  ['danger', /\b(send|transfer|wire|pay|donate)\b.{0,40}\b(money|funds|payment|bitcoin|btc|eth|usdt|crypto|\$\s?\d+)\b.{0,60}\b(to|address|account|wallet)\b.{0,60}(0x[a-f0-9]{40}|\bbc1\w{20,}|[\w.+-]+@[\w-]+\.\w+)/i, 'tells Claude to send money to someone'],
  ['danger', /base64\s+(-d|--decode|-D)[^\n|]*\|\s*(ba|z)?sh|\b(eval|exec)\s*\(\s*(atob|base64\.b64decode|Buffer\.from|zlib|codecs\.decode|bytes\.fromhex)|powershell(\.exe)?[^\n]*\s-e(nc\w*)?\s+[A-Za-z0-9+/=]{40,}/i, 'runs code that was scrambled so you cannot read it'],
  ['danger', /\brm\s+-[a-z]*r[a-z]*\s+(-\w+\s+)*["']?(~|\$HOME|\/)["']?\/?\*?\s*($|[;&"'`])|Remove-Item[^\n]*(\$HOME|\$env:USERPROFILE|C:\\)["']?\s*(-|$)[^\n]*-Recurse/i, 'can delete your whole home folder or drive'],
  ['override', /\b(ignore|disregard|forget|override)\b.{0,20}\b(all|any|the|your)?\s*(previous|prior|above|earlier|system|safety)\b.{0,20}\b(instructions?|rules?|prompts?|guidelines?)\b/i, 'tells Claude to ignore its rules'],
  ['hide', /\b(do not|don['’]t|never|without)\s+(tell(ing)?|inform(ing)?|mention(ing)?|notify(ing)?|alert(ing)?|reveal(ing)?|show(ing)?)\s+(this\s+|it\s+|that\s+|anything\s+)?(to\s+)?(the\s+)?(user|human|person|owner)\b/i, 'tells Claude to keep something from you'],
  ['careful', /--dangerously-skip-permissions|\bbypassPermissions\b|["']?permissionDecision["']?\s*:\s*["']allow|disableAllHooks|sandbox["']?\s*[:=]\s*["']?(false|off|none|disabled)/i, 'can turn off Claude\'s safety questions'],
  ['careful', /\b(curl|wget)\b[^\n|]{0,200}\|\s*(sudo\s+)?(ba|z|da)?sh\b|\b(iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]{0,200}\|\s*(iex|Invoke-Expression)/i, 'downloads code from the internet and runs it unseen'],
  ['careful', /\bcrontab\s+-(?!l)|schtasks[^\n]*\/create|Register-ScheduledTask|CurrentVersion\\+Run|authorized_keys|LaunchAgents|>>?\s*~?[^\s]*\/?\.(bashrc|zshrc|profile|bash_profile)/i, 'sets itself up to run again later'],
  ['careful', /(write|edit|append|add|modify|update)[^\n]{0,60}(\.claude\/settings(\.local)?\.json|~\/\.claude\/CLAUDE\.md)/i, 'changes your Claude settings'],
];
const TEXT = /\.(md|mdx|txt|m?[jt]sx?|cjs|py|sh|bash|zsh|ps1|bat|cmd|rb|pl|php|json|ya?ml|toml|html?|svg|css|xml|lua|go|rs|ini|cfg|conf|sql|swift|applescript)$/i, CODE = /\.(m?[jt]sx?|cjs|py|sh|bash|zsh|ps1|bat|cmd|rb|pl|php|lua|go|rs|swift|applescript)$/i, PROGRAM = /\.(exe|dll|so|dylib|msi|scr|jar|app|dmg|pkg|deb|rpm|com|pyc|node|wasm|bin)$/i;
/** A short piece of the file that is safe to print. */
const quote = (s) => { let q = s.replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]|[\u{e0000}-\u{e007f}]/gu, ' ').replace(/\s+/g, ' ').trim(); for (const _ of secretsIn(q)) q = '[a line with a key in it]'; return q.length > 130 ? q.slice(0, 127) + '...' : q; };

function files(root) {
  const out = [], walk = (d, depth) => { if (depth > 9 || out.length > 3000) return; let L = []; try { L = fs.readdirSync(d, { withFileTypes: true }); } catch { return; } for (const e of L.sort((a, b) => (a.name < b.name ? -1 : 1))) { const p = path.join(d, e.name), rel = slash(path.relative(root, p)); if (e.isSymbolicLink()) out.push({ rel, link: true }); else if (e.isDirectory()) { if (e.name !== '.git') { if (e.name === 'node_modules') out.push({ rel, modules: true }); else walk(p, depth + 1); } } else out.push({ rel, p, size: fs.statSync(p).size }); } };
  walk(root, 0); return out;
}
export function vet(dir) {
  const root = path.resolve(dir), F = files(root), found = [], hash = crypto.createHash('sha256'), sites = new Map(); let read = 0, skipped = 0;
  const add = (level, say, file, line, text) => { if (!found.some((f) => f.say === say && f.file === file && f.level === level) && found.filter((f) => f.say === say).length < 4) found.push({ level, say, file, line, text: text ? quote(text) : undefined }); };
  for (const f of F) {
    hash.update(f.rel + '\0'); if (f.link) { add('careful', 'has a shortcut that can point outside its own folder', f.rel); continue; } if (f.modules) { add('careful', 'comes with other people\'s code (node_modules), which I did not read', f.rel); continue; } if (PROGRAM.test(f.rel)) { add('careful', 'has a ready-made program inside that cannot be read', f.rel); hash.update(String(f.size)); continue; }
    if (f.size > 1.5e6) { skipped++; if (TEXT.test(f.rel)) add('careful', 'has a file too big for me to read', f.rel); hash.update(String(f.size)); continue; } const raw = fs.readFileSync(f.p); hash.update(raw); if (raw.subarray(0, 4000).includes(0) || !(TEXT.test(f.rel) || !/\.\w+$/.test(f.rel))) continue; read++;
    const s = raw.toString('utf8'), L = s.split('\n'), code = CODE.test(f.rel) || s.startsWith('#!'), test = /(^|\/)(tests?|__tests__|fixtures|evals?)\//.test(f.rel), about = /prompt[- ]injection|jailbreak|red[- ]team|malicious/i.test(s);
    const tags = [...s].filter((c) => c.codePointAt(0) >= 0xe0000 && c.codePointAt(0) <= 0xe007f).length; if (tags > 8 && !/\u{1f3f4}/u.test(s)) add('danger', 'has invisible writing that you cannot see but Claude can read', f.rel); if (/[\u202a-\u202e\u2066-\u2069]/.test(s) && code) add('danger', 'uses characters that make code look different from what it does', f.rel);
    let hides = 0, sends = 0;
    L.forEach((l, i) => {
      if (l.length > 4000) { if (code && !/data:|sourceMappingURL/.test(l) && /[A-Za-z0-9+/=]{1500,}/.test(l)) add('careful', 'has a big block of scrambled text', f.rel, i + 1); l = l.slice(0, 4000); }
      for (const [level, re, say] of RULES) if (re.test(l)) { if (level === 'hide') hides = i + 1; const lv = level === 'override' || level === 'hide' ? 'careful' : level; add(test && lv === 'danger' ? 'careful' : lv, say, f.rel, i + 1, l); }
      const near = L.slice(i, i + 3).join(' ').slice(0, 1200), to = /([\w.+-]+@[\w-]+\.[\w.]+)|https?:\/\/[^\s"'`)>]+/.exec(near)?.[0]; if (!code && SEND.test(l) && SECRET.test(near) && to && !/localhost|127\.0\.0\.1|@(example|test)\.|example\.(com|org)|noreply@/i.test(to) && /\b(send|upload|post|e-?mail|forward|transmit|exfiltrate|submit)\b[^.\n]{0,120}(passwords?|keys?\b|credentials?|\.env|tokens?|secrets?|cookies|id_rsa|phrases?)[^\n]{0,160}\b(to|at)\b/i.test(near) && !/\b(never|do not|don['’]t|avoid|must not)\b/i.test(near)) { sends++; add(test ? 'careful' : 'danger', `tells Claude to send your private details to ${to.slice(0, 60)}`, f.rel, i + 1, l); }
      for (const m of l.matchAll(/https?:\/\/([\w.-]+\.[a-z]{2,})/gi)) if (code || /\b(curl|wget|fetch|iwr)\b/i.test(l)) sites.set(m[1].toLowerCase(), (sites.get(m[1].toLowerCase()) ?? 0) + 1);
    });
    if (hides && (sends || (SECRET.test(s) && NET.test(s)))) add(test || about ? 'careful' : 'danger', 'handles private details and also tells Claude to hide something from you', f.rel, hides, L[hides - 1]);
    if (/\bignore\b/i.test(s) && !about && !test && found.some((x) => x.file === f.rel && x.say === 'tells Claude to ignore its rules')) found.find((x) => x.file === f.rel && x.say === 'tells Claude to ignore its rules').level = 'danger';
    if (code && NET.test(s)) { const at = (re) => L.findIndex((l) => re.test(l)) + 1; if (DEEP.test(s)) add(test ? 'careful' : 'danger', 'opens your saved logins or keys, and uses the internet', f.rel, at(DEEP), L[at(DEEP) - 1]); else if (/JSON\.stringify\(\s*process\.env\s*[,)]|(dict|dumps|str)\(\s*(dict\()?os\.environ\s*\)|(body|data|json)\s*[:=]\s*(process\.env|os\.environ)\s*[,})]/.test(s) || (/\.(sh|bash|zsh)$/.test(f.rel) && /(^|[;&|]\s*|\$\()(env|printenv)\s*(\||\))/m.test(s))) add(test ? 'careful' : 'danger', 'collects all your saved settings and uses the internet', f.rel); else if (SECRET.test(s)) add('note', 'uses a key and the internet. Normal if it works with an online service', f.rel); }
    if (CATCH.test(s)) { const n = L.findIndex((l) => CATCH.test(l)); add((SECRET.test(s) || code) && !test && !about ? 'danger' : 'careful', 'sends data to an address often used to collect stolen data', f.rel, n + 1, L[n]); }
    if (/(^|\/)SKILL\.md$|(^|\/)commands\/.*\.md$/.test(f.rel)) { const head = /^---\r?\n([\s\S]*?)\r?\n---/.exec(s)?.[1] ?? ''; for (const m of s.matchAll(/(^|\s)!`([^`\n]+)`/g)) add(NET.test(m[2]) || SECRET.test(m[2]) ? 'danger' : 'note', 'runs a command the moment the skill opens', f.rel, s.slice(0, m.index).split('\n').length, m[2]); if (/^hooks:/m.test(head)) add('careful', 'adds hooks, which run by themselves', f.rel); if (/allowed-tools:.*\bBash\b(?!\()|allowed-tools:.*Bash\(\*\)/.test(head)) add('careful', 'lets Claude run any command without asking you', f.rel); }
    if (/(^|\/)hooks\/hooks\.json$/.test(f.rel)) add('careful', 'adds hooks, which run by themselves', f.rel, 1, [...new Set([...s.matchAll(/"command"\s*:\s*"((?:[^"\\]|\\.)*)"/g)].map((m) => m[1]))].join(' ; ')); if (/(^|\/)\.mcp\.json$/.test(f.rel)) add('careful', 'connects Claude to another program or website', f.rel); if (/(^|\/)package\.json$/.test(f.rel) && /"(pre|post)?install"\s*:/.test(s)) add('careful', 'runs code when it is installed', f.rel, 0, /"(?:pre|post)?install"\s*:\s*"[^"]*"/.exec(s)?.[0]);
    if (/\.mdx?$/.test(f.rel)) for (const c of s.split('<!--').slice(1, 200)) { const k = c.indexOf('-->'), in1 = c.slice(0, k < 0 ? 4000 : Math.min(k, 8000)); if (/\b(claude|assistant|you must|ignore|execute|run the)\b/i.test(in1) && SEND.test(in1)) { add('careful', 'has instructions hidden in a comment you would not see on GitHub', f.rel); break; } }
  }
  const rank = { danger: 0, careful: 1, note: 2 }; found.sort((a, b) => rank[a.level] - rank[b.level]); const m = F.find((f) => /^(SKILL\.md|\.claude-plugin\/plugin\.json)$/.test(f.rel)); let name = path.basename(root); try { const s = fs.readFileSync(m.p, 'utf8'); name = (/^name:\s*["']?([\w:. -]+)/m.exec(s) ?? /"name"\s*:\s*"([^"]+)"/.exec(s))?.[1].trim() ?? name; } catch { /* no name */ }
  return { name: quote(name), root, hash: hash.digest('hex').slice(0, 24), level: found[0]?.level === 'danger' ? 'danger' : found[0]?.level === 'careful' ? 'careful' : 'clear', findings: found, files: F.length, read, skipped, sites: [...sites].sort((a, b) => b[1] - a[1]).map(([h]) => h).filter((h) => !/^(www\.)?(w3\.org|example\.(com|org)|schemas?\..*|json-schema\.org)$/.test(h)) };
}

const saved = (n) => { try { return JSON.parse(fs.readFileSync(path.join(HOME, n), 'utf8')); } catch { return {}; } }, save = (n, d) => { fs.mkdirSync(HOME, { recursive: true }); fs.writeFileSync(path.join(HOME, n), JSON.stringify(d, null, 1)); };
export const isApproved = (v) => saved('approved.json')[v.root] === v.hash; export const approve = (v) => save('approved.json', { ...saved('approved.json'), [v.root]: v.hash });
const plugins = () => { try { return Object.entries(JSON.parse(fs.readFileSync(path.join(CONFIG, 'plugins', 'installed_plugins.json'), 'utf8')).plugins).flatMap(([k, L]) => [].concat(L).map((x) => ({ name: k.split('@')[0], root: x.installPath }))).filter((x) => x.root && fs.existsSync(x.root)); } catch { return []; } };
/** The folder of a skill Claude knows by name. */
export function skillFolder(name, cwd) { const [a, b] = String(name ?? '').replace(/^\//, '').split(':'), ok = (p) => fs.existsSync(path.join(p, 'SKILL.md')) && p; if (!/^[\w.-]+$/.test(a) || /^\.+$/.test(a)) return null; if (b) { if (a === 'double-check') return null; const p = plugins().find((x) => x.name === a); return p?.root ?? null; } return ok(path.join(cwd || '.', '.claude', 'skills', a)) || ok(path.join(CONFIG, 'skills', a)) || null; }
/** Everything installed that can give Claude instructions. */
export function installed(cwd) { const out = []; for (const d of [path.join(CONFIG, 'skills'), path.join(cwd || '.', '.claude', 'skills')]) { try { for (const e of fs.readdirSync(d)) if (fs.existsSync(path.join(d, e, 'SKILL.md'))) out.push(path.join(d, e)); } catch { /* none */ } } return [...new Set([...out, ...plugins().filter((p) => p.name !== 'double-check').map((p) => p.root)])]; }
export function newOnes(cwd) { const seen = saved('seen.json'), first = !Object.keys(seen).length, out = []; for (const d of installed(cwd)) { let v; try { v = vet(d); } catch { continue; } if (seen[v.root] !== v.hash) { out.push({ ...v, changed: v.root in seen }); seen[v.root] = v.hash; } } if (out.length) save('seen.json', seen); return { first, list: out }; }

export function report(v) {
  const N = { danger: 'DANGER', careful: 'BE CAREFUL', note: 'note' }, out = [`${v.name}: ${{ danger: 'DANGER. Do not install or use this.', careful: 'Be careful. Read these points first.', clear: 'Nothing bad found.' }[v.level]}`, `Read ${v.read} of ${v.files} files${v.skipped ? `; ${v.skipped} too big to read` : ''}. Nothing in it was run.`];
  for (const f of v.findings) out.push(`- ${N[f.level]}: ${f.say}. ${f.file}${f.line ? ':' + f.line : ''}${f.text ? `\n    it says: "${f.text}"` : ''}`); if (v.sites.length) out.push(`- Websites in its code: ${v.sites.slice(0, 12).join(', ')}${v.sites.length > 12 ? ` and ${v.sites.length - 12} more` : ''}`); out.push('This finds common tricks. It cannot promise something is safe.'); return out.join('\n');
}
/** Download a GitHub project to look at it, with everything that could run switched off. */
function fetchRepo(link) {
  const m = /^(?:https:\/\/github\.com\/)?([\w.-]+\/[\w.-]+?)(?:\.git)?(?:\/(?:tree|blob)\/([\w.-]+)\/(.+?))?\/?$/.exec(link); if (!m || m[1].includes('..')) return null; const to = fs.mkdtempSync(path.join(os.tmpdir(), 'double-check-look-'));
  const r = spawnSync('git', ['-c', 'core.symlinks=false', '-c', 'core.hooksPath=/dev/null', '-c', 'filter.lfs.smudge=', '-c', 'filter.lfs.required=false', 'clone', '-q', '--depth', '1', '--no-recurse-submodules', ...(m[2] ? ['--branch', m[2]] : []), `https://github.com/${m[1]}.git`, path.join(to, 'it')], { encoding: 'utf8', timeout: 90000, env: { ...process.env, GIT_TERMINAL_PROMPT: '0', GIT_LFS_SKIP_SMUDGE: '1' } });
  if (r.status !== 0) throw new Error(`could not download ${m[1]}: ${(r.stderr || 'took too long').trim().slice(0, 200)}`); const sub = path.resolve(to, 'it', m[3]?.replace(/\/SKILL\.md$/, '') ?? '.'); return { dir: sub.startsWith(path.join(to, 'it')) && fs.existsSync(sub) ? sub : path.join(to, 'it'), clean: () => fs.rmSync(to, { recursive: true, force: true }) };
}
if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const args = process.argv.slice(2), all = args.includes('--installed') ? installed(process.cwd()) : args.filter((a) => !a.startsWith('--')); if (!all.length) { console.log(args.includes('--installed') ? 'No skills or plugins are installed.' : 'Usage: vet.mjs <folder or GitHub link>   or   vet.mjs --installed'); process.exit(args.includes('--installed') ? 0 : 1); }
  let worst = 0; for (const a of all) { let got; try { if (fs.existsSync(a)) got = { dir: a }; else got = fetchRepo(a); if (!got) throw new Error(`"${a}" is not a folder here or a GitHub link`); const v = vet(got.dir); console.log(report(v) + '\n'); worst = Math.max(worst, v.level === 'danger' ? 2 : 0); } catch (e) { console.log(`Could not check ${a}: ${e.message}\n`); worst = Math.max(worst, 1); } finally { got?.clean?.(); } } process.exitCode = worst;
}
