// Reads what git is about to save or upload, and looks for secrets in it.
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { allowed, print, secretFile, secretsIn as plainSecrets } from './secrets.mjs';

const MB = 1024 * 1024;
const memo = new Map(), once = (k, f) => { if (!memo.has(k)) memo.set(k, f()); return memo.get(k); };
/** The person's own git shortcuts, read once per folder. */
export const aliasOf = (cwd, name) => once('a' + cwd, () => Object.fromEntries(git(cwd, 'config', '--get-regexp', '^alias\\.').out.split('\n').map((l) => /^alias\.(\S+) ([\s\S]*)$/.exec(l)).filter(Boolean).map((m) => [m[1].toLowerCase(), m[2]])))[name.toLowerCase()];
/** The person said this file is fine, by adding its code to allow.txt. */
export const allowedFile = (f) => allowed().has(print('file ' + f.replace(/\\/g, '/').replace(/^\.\//, '')));
/** Settings inside a repo can make git run programs. These switch that off. */
export const git = (cwd, ...args) => { const r = spawnSync('git', ['-c', 'core.fsmonitor=false', '-c', 'core.hooksPath=/dev/null', '-c', 'core.quotePath=false', ...args], { cwd, encoding: 'utf8', maxBuffer: 60 * MB, timeout: 12000, windowsHide: true, env: { ...process.env, GIT_OPTIONAL_LOCKS: '0', GIT_TERMINAL_PROMPT: '0' } }); return { ok: r.status === 0, out: r.stdout ?? '', big: r.error?.code === 'ENOBUFS' || r.error?.code === 'ETIMEDOUT' }; };
/** The passwords and keys in this project's own .env files, so they are recognized wherever they turn up. */
export const privateValues = (dir) => once('v' + dir, () => {
  const out = new Set(); let d = dir; for (let up = 0; up < 4 && d; up++) { let L = []; try { L = fs.readdirSync(d); } catch { /* no such folder */ }
    for (const n of L.filter((x) => /^\.(env|dev\.vars)(\.|$)/i.test(x) && secretFile(x)).slice(0, 8)) { let t = ''; try { const p = path.join(d, n); if (fs.statSync(p).size < 2e5) t = textOf(fs.readFileSync(p)) ?? ''; } catch { /* unreadable */ } for (const m of t.matchAll(/^[ \t]{0,20}(?:export[ \t]+)?\w{0,80}?(?:KEY|SECRET|TOKEN|PASS(?:WORD|WD)?|PWD|_PAT|CREDENTIALS?)\w{0,40}[ \t]{0,9}=[ \t]{0,9}["']?([^\s"'#]{8,4000})/gim)) if (!/^(https?:\/\/(localhost|127)|\/|\.\/|[a-z]:\\|true$|false$|your|change|example|xxx|test|password|secret|<|\$)/i.test(m[1]) && !/^[a-z]+$/.test(m[1]) && !allowed().has(print(m[1]))) out.add(m[1]); }
    if (L.includes('.git')) break; const next = path.dirname(d); if (next === d) break; d = next; }
  return [...out].slice(0, 200);
});
let values = []; const secretsIn = (t) => plainSecrets(t, values);
/** Files whose name sounds private but which are often plain settings: what is inside decides. */
const SOFT = /^(\.npmrc|\.envrc|\.env\.(test|ci|vault|defaults?|development|staging|production)|.*\.tfvars|appsettings\.\w+\.json|credentials\.json|secrets?\.ya?ml)$/i;
export const harmless = (file, text) => { const b = file.split(/[\\/]/).pop(); if (!SOFT.test(b) && !/(^|[\\/])(tests?|fixtures?|testdata|__tests__)[\\/]/i.test(file)) return false; if (typeof text !== 'string') return false; if (!SOFT.test(b)) return plainSecrets(text).length === 0 && !/PRIVATE KEY-----\s*[A-Za-z0-9+/=\s]{400}/.test(text) && !/^\.env$/.test(b); return plainSecrets(text).length === 0 && !/^[^#\n]*(pass|secret|token|key|pwd|credential)\w*["']?\s*[:=]\s*["']?(?!["'\s$]|true|false|encrypted:|test|dummy|fake|example)[^\s"']{6,}/im.test(text); };
const SAFE = ['--no-ext-diff', '--no-textconv', '--no-color', '-U0', '--no-renames'];

/** The text of a file, also when Windows saved it as UTF-16. Null for pictures and programs. */
export function textOf(b) {
  if (b[0] === 0xff && b[1] === 0xfe) return b.subarray(2).toString('utf16le'); if (b[0] === 0xfe && b[1] === 0xff) return Buffer.from(b.subarray(2, 2 + ((b.length - 2) & ~1))).swap16().toString('utf16le');
  const head = b.subarray(0, 4000); if (!head.includes(0)) return b.toString('utf8'); let odd = 0, even = 0; for (let i = 0; i < head.length; i++) if (!head[i]) i % 2 ? odd++ : even++; return odd > head.length * 0.35 && !even ? b.toString('utf16le') : null;
}
/** Files git shows no text for (UTF-16, marked "-diff", or empty) still count. List: [commit, file, hasText]. */
function unseen(cwd, list, where) {
  const found = []; let n = 0; for (const [commit, file, seen] of list) { const f = secretFile(file); if (f) { found.push({ what: f.what, file, line: 0, commit, where, whole: true }); continue; } if (seen || n >= 40 || /\.(png|jpe?g|gif|webp|ico|pdf|woff2?|ttf|otf|mp[34]|wav|ogg|zip|gz|jar|exe|dll|glb|psd|avif|mov)$/i.test(file)) continue; n++; const r = spawnSync('git', ['cat-file', 'blob', `${commit}:${file}`], { cwd, maxBuffer: 3 * MB, timeout: 8000, windowsHide: true }), t = r.status === 0 && textOf(r.stdout); if (t) for (const s of secretsIn(t)) found.push({ ...s, file, commit, where }); }
  return found;
}
const counts = (out) => { let commit = ''; const L = []; for (const l of out.split(/\0|\n/)) { const m = /^commit:(\w+)$/.exec(l), q = /^(\d+|-)\t(\d+|-)\t([\s\S]+)$/.exec(l); if (m) commit = m[1]; else if (q) L.push([commit, q[3], q[1] !== '-']); } return L; };
const named = (root, commit) => (L) => L.filter((x) => { if (!x.whole) return true; x.id = print('file ' + x.file); if (allowed().has(x.id)) return false; let t = null; if (commit === null) { try { t = textOf(fs.readFileSync(path.resolve(root, x.file))); } catch { /* gone */ } } else { const r = spawnSync('git', ['cat-file', 'blob', `${x.commit || commit}:${x.file}`], { cwd: root, maxBuffer: 3 * MB, timeout: 8000, windowsHide: true }); if (r.status === 0) t = textOf(r.stdout); else { try { t = textOf(fs.readFileSync(path.resolve(root, x.file))); } catch { /* gone */ } } } return !harmless(x.file, t); });
const merge = (a, b) => a.concat(b.filter((x) => !x.whole || !a.some((y) => y.whole && y.file === x.file)));
function fromDiff(text, where) {
  const found = []; let file = '', line = 0, commit = '', buf = [], start = 0, left = 0;
  const flush = () => { if (buf.length) for (const s of secretsIn(buf.join('\n'))) found.push({ ...s, file, line: start + s.line - 1, commit, where }); buf = []; };
  for (const l of text.split('\n')) {
    // inside a change, every line is content, even one that looks like a heading
    if (left > 0 && /^[-+\\]/.test(l)) { if (l[0] !== '\\') left--; if (l[0] === '+') buf.push(l.slice(1)); continue; } left = 0;
    if (l.startsWith('commit:')) { flush(); commit = l.slice(7); } else if (l.startsWith('+++ ')) { flush(); file = l.slice(4).replace(/^b\//, '').replace(/^"|"$/g, '').trim(); if (file !== '/dev/null') { const f = secretFile(file); if (f) found.push({ what: f.what, file, line: 0, commit, where, whole: true }); } } else if (l.startsWith('@@')) { flush(); const h = /^@@+ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))?/.exec(l); line = +(h?.[2] ?? 1); start = line; left = h ? +(h[1] ?? 1) + +(h[3] ?? 1) : 0; } else if (l.startsWith('+')) buf.push(l.slice(1));
  }
  flush(); return found;
}
function fromFiles(cwd, files, where) {
  const found = []; let total = 0;
  for (const f of files) { const s = secretFile(f); if (s) { found.push({ what: s.what, file: f, line: 0, where, whole: true }); continue; } try { const p = path.resolve(cwd, f), st = fs.statSync(p); if (!st.isFile() || st.size > 2 * MB || (total += st.size) > 60 * MB) continue; const b = textOf(fs.readFileSync(p)); if (b) for (const x of secretsIn(b)) found.push({ ...x, file: f, where }); } catch { /* gone or unreadable */ } }
  return found;
}
/** Within one step the same folder is only read once. */
export const commitScan = (cwd, all) => once('c' + Boolean(all) + cwd, () => commitScan1(cwd, all)); export const pushScan = (cwd, all) => once('p' + Boolean(all) + cwd, () => pushScan1(cwd, all)); export const forget = () => memo.clear();
/** What a commit would save. With `all`, also changes that are about to be added. */
function commitScan1(cwd, all) {
  const root = git(cwd, 'rev-parse', '--show-toplevel').out.trim(); if (!root) return all ? treeScan(cwd) : { found: [] }; values = privateValues(root);
  const has = git(cwd, 'rev-parse', '-q', '--verify', 'HEAD').ok, d = all && has ? git(cwd, 'diff', ...SAFE, 'HEAD') : git(cwd, 'diff', '--cached', ...SAFE); let found = fromDiff(d.out, 'commit'); found = merge(found, unseen(root, counts(git(root, 'diff', '--cached', '--no-renames', '--no-ext-diff', '--no-textconv', '--numstat', '--diff-filter=d', '-z').out), 'commit'));
  if (all && has) found = merge(found, fromFiles(root, git(root, 'diff', '--name-only', '--no-renames', '--diff-filter=d', '-z', 'HEAD').out.split('\0').filter((f) => f && !/\.(png|jpe?g|gif|webp|ico|pdf|zip|jar|exe|dll)$/i.test(f)).filter((f) => { try { return fs.readFileSync(path.join(root, f)).subarray(0, 4000).includes(0) || secretFile(f); } catch { return false; } }), 'commit'));
  if (all) found = found.concat(fromFiles(root, git(root, 'ls-files', '-o', ...(has ? [] : ['-c']), '--exclude-standard', '-z').out.split('\0').filter(Boolean), 'commit'));
  return { found: named(root, '')(found), big: d.big };
}
/** What a push would upload: every commit no server has yet, so a secret deleted later still counts. */
function pushScan1(cwd, all) { values = privateValues(cwd); const d = git(cwd, 'log', '-p', '-m', ...SAFE, '--format=commit:%h', ...(all ? ['--branches', '--tags'] : ['HEAD']), '--not', '--remotes'), n = git(cwd, 'log', '-m', '--no-renames', '--no-ext-diff', '--no-textconv', '--numstat', '--diff-filter=d', '--format=commit:%h', ...(all ? ['--branches', '--tags'] : ['HEAD']), '--not', '--remotes'); const root = git(cwd, 'rev-parse', '--show-toplevel').out.trim() || cwd; return { found: named(root, 'HEAD')(merge(fromDiff(d.out, 'push'), unseen(root, counts(n.out), 'push'))), big: d.big || n.big }; }
/** Every file in a folder, for uploads that do not go through git. */
export function treeScan(dir) { const files = [], walk = (d, depth) => { if (depth > 8 || files.length > 4000) return; let L = []; try { L = fs.readdirSync(path.join(dir, d), { withFileTypes: true }); } catch { return; } for (const e of L) { const p = d ? d + '/' + e.name : e.name; if (e.isDirectory()) { if (!/^(node_modules|\.git|\.venv|venv|__pycache__)$/.test(e.name)) walk(p, depth + 1); } else if (e.isFile()) files.push(p); } }; walk('', 0); values = privateValues(dir); return { found: named(dir, null)(fromFiles(dir, files, 'upload')), big: files.length > 4000 }; }
export const filesScan = (cwd, files) => (values = privateValues(cwd), { found: fromFiles(cwd, files, 'upload') });
