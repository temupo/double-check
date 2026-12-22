// Reads what git is about to save or upload, and looks for secrets in it.
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { secretFile, secretsIn } from './secrets.mjs';

const MB = 1024 * 1024;
/** Settings inside a repo can make git run programs. These switch that off. */
export const git = (cwd, ...args) => { const r = spawnSync('git', ['-c', 'core.fsmonitor=false', '-c', 'core.hooksPath=/dev/null', '-c', 'core.quotePath=false', ...args], { cwd, encoding: 'utf8', maxBuffer: 60 * MB, timeout: 12000, windowsHide: true, env: { ...process.env, GIT_OPTIONAL_LOCKS: '0', GIT_TERMINAL_PROMPT: '0' } }); return { ok: r.status === 0, out: r.stdout ?? '', big: r.error?.code === 'ENOBUFS' || r.error?.code === 'ETIMEDOUT' }; };
const SAFE = ['--no-ext-diff', '--no-textconv', '--no-color', '-U0', '--no-renames'];

function fromDiff(text, where) {
  const found = []; let file = '', line = 0, commit = '', buf = [], start = 0;
  const flush = () => { if (buf.length) for (const s of secretsIn(buf.join('\n'))) found.push({ ...s, file, line: start + s.line - 1, commit, where }); buf = []; };
  for (const l of text.split('\n')) {
    if (l.startsWith('commit:')) { flush(); commit = l.slice(7); } else if (l.startsWith('+++ ')) { flush(); file = l.slice(4).replace(/^b\//, '').replace(/^"|"$/g, '').trim(); if (file !== '/dev/null') { const f = secretFile(file); if (f) found.push({ what: f.what, file, line: 0, commit, where, whole: true }); } } else if (l.startsWith('@@')) { flush(); line = +(/\+(\d+)/.exec(l)?.[1] ?? 1); start = line; } else if (l.startsWith('+')) buf.push(l.slice(1));
  }
  flush(); return found;
}
function fromFiles(cwd, files, where) {
  const found = []; let total = 0;
  for (const f of files) { const s = secretFile(f); if (s) { found.push({ what: s.what, file: f, line: 0, where, whole: true }); continue; } try { const p = path.resolve(cwd, f), st = fs.statSync(p); if (!st.isFile() || st.size > 2 * MB || (total += st.size) > 60 * MB) continue; const b = fs.readFileSync(p); if (!b.subarray(0, 4000).includes(0)) for (const x of secretsIn(b.toString('utf8'))) found.push({ ...x, file: f, where }); } catch { /* gone or unreadable */ } }
  return found;
}
const memo = new Map(), once = (k, f) => { if (!memo.has(k)) memo.set(k, f()); return memo.get(k); };
/** Within one step the same folder is only read once. */
export const commitScan = (cwd, all) => once('c' + Boolean(all) + cwd, () => commitScan1(cwd, all)); export const pushScan = (cwd, all) => once('p' + Boolean(all) + cwd, () => pushScan1(cwd, all)); export const forget = () => memo.clear();
/** What a commit would save. With `all`, also changes that are about to be added. */
function commitScan1(cwd, all) {
  const root = git(cwd, 'rev-parse', '--show-toplevel').out.trim(); if (!root) return all ? treeScan(cwd) : { found: [] };
  const has = git(cwd, 'rev-parse', '-q', '--verify', 'HEAD').ok, d = all && has ? git(cwd, 'diff', ...SAFE, 'HEAD') : git(cwd, 'diff', '--cached', ...SAFE); let found = fromDiff(d.out, 'commit');
  if (all) found = found.concat(fromFiles(root, git(root, 'ls-files', '-o', ...(has ? [] : ['-c']), '--exclude-standard', '-z').out.split('\0').filter(Boolean), 'commit'));
  return { found, big: d.big };
}
/** What a push would upload: every commit no server has yet, so a secret deleted later still counts. */
function pushScan1(cwd, all) { const d = git(cwd, 'log', '-p', '-m', ...SAFE, '--format=commit:%h', ...(all ? ['--branches', '--tags'] : ['HEAD']), '--not', '--remotes'); return { found: fromDiff(d.out, 'push'), big: d.big }; }
/** Every file in a folder, for uploads that do not go through git. */
export function treeScan(dir) { const files = [], walk = (d, depth) => { if (depth > 8 || files.length > 4000) return; let L = []; try { L = fs.readdirSync(path.join(dir, d), { withFileTypes: true }); } catch { return; } for (const e of L) { const p = d ? d + '/' + e.name : e.name; if (e.isDirectory()) { if (!/^(node_modules|\.git|\.venv|venv|__pycache__)$/.test(e.name)) walk(p, depth + 1); } else if (e.isFile()) files.push(p); } }; walk('', 0); return { found: fromFiles(dir, files, 'upload'), big: files.length > 4000 }; }
export const filesScan = (cwd, files) => ({ found: fromFiles(cwd, files, 'upload') });
