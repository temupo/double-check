// Knows what a secret looks like: file names that hold them, and the text itself.
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const HOME = path.join(process.env.CLAUDE_CONFIG_DIR || path.join(os.homedir(), '.claude'), 'double-check');
const slash = (p) => String(p).replace(/\\/g, '/');

/** Why a file is private, in plain words, or null. `deep` marks ones no project needs. */
export function secretFile(p) {
  const s = slash(p).replace(/\/+$/, ''), b = s.split('/').pop().toLowerCase();
  if (/\.(example|sample|template|dist|defaults?|schema)$/.test(b) || /\.pub$/.test(b)) return null;
  if (/^\.env(rc|\..+)?$/.test(b) || /^[\w-]+\.env$/.test(b)) return { what: `${b} (usually holds passwords and API keys)` };
  if (/(^|\/)\.ssh(\/|$)/.test(s) && !/^(known_hosts(\.old)?|config)$/.test(b)) return { what: 'your SSH keys', deep: true };
  if (/^id_(rsa|dsa|ecdsa|ed25519)$/.test(b)) return { what: `${b} (a private SSH key)`, deep: true };
  if (/(^|\/)(\.aws\/credentials|\.config\/gcloud|\.azure|\.kube\/config|\.docker\/config\.json|\.gnupg)(\/|$)/.test(s) || /application_default_credentials\.json$/.test(b)) return { what: 'your cloud login', deep: true };
  if (/^(\.netrc|_netrc|\.pgpass|\.git-credentials|\.credentials\.json)$/.test(b) || /\/(gh|github cli)\/hosts\.yml$/i.test(s)) return { what: `${b} (saved logins)`, deep: true };
  if (/\/(user data|firefox\/profiles|chrome|chromium|brave-browser|edge)\/.*(login data|cookies|web data|local state)/i.test(s) || /^(login data|logins\.json|key[34]\.db|cookies\.sqlite)$/.test(b)) return { what: 'the passwords and logins saved in your browser', deep: true };
  if (/^(wallet\.dat|.*seed[-_ ]?phrase.*)$/.test(b) || /\/(exodus|electrum\/wallets|metamask|atomic\/local storage)(\/|$)/i.test(s)) return { what: 'a crypto wallet', deep: true };
  if (/\/(keychains|microsoft\/credentials|microsoft\/protect)\//i.test(s) || s === '/etc/shadow' || /^([a-z]:)?\/proc\/[^/]+\/environ$/i.test(s)) return { what: 'passwords saved by your computer', deep: true };
  if (/\.(kdbx|p12|pfx|ppk|jks|keystore)$/.test(b) || (/\.(pem|key)$/.test(b) && !/(^|[-_.])(ca|cert|chain|fullchain|public|pub|cacert)([-_.]|\d|$)/.test(b))) return { what: `${b} (a private key)` };
  if (/^(secrets?|credentials?)(\.(json|ya?ml|toml|txt|ini))?$/.test(b) || /^(service[-_]?account|firebase-adminsdk).*\.json$/.test(b) || /\.(tfvars|tfstate)$/.test(b) || /^passwords?\.(txt|csv|json|xlsx?|md)$/.test(b)) return { what: `${b} (looks like saved secrets)` };
  return null;
}

/** The same question for a shell word, which may hold a wildcard such as ".e*". */
export function secretWord(w) {
  const bare = String(w).replace(/^[\w-]*[=:](?![\\/])/, '').replace(/^@/, '');
  const hit = secretFile(bare); if (hit) return hit;
  const b = slash(bare).split('/').pop();
  if (!/[*?[]/.test(b) || /[\^()+|$]/.test(w) || /^\*+$/.test(b) || b.length > 60) return null;
  let re; try { re = new RegExp('^' + b.replace(/[.+^${}()|\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$', 'i'); } catch { return null; }
  if (/^\*\.\w+$/.test(b) && !/\.(env|pem|key|kdbx|pfx|p12)$/.test(b)) return null;
  const like = ['.env', '.env.local', 'id_rsa', 'id_ed25519', '.netrc', 'server.key', 'passwords.kdbx'].find((n) => re.test(n));
  return like ? { what: `files like ${like}` } : null;
}

const KINDS = [
  ['an Anthropic API key', /\bsk-ant-[\w-]{20,}/g], ['an OpenAI API key', /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}/g], ['a GitHub token', /\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_\w{40,})/g],
  ['an AWS key', /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g], ['a live Stripe key', /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}/g], ['a Stripe webhook secret', /\bwhsec_[A-Za-z0-9]{24,}/g], ['a Google API key', /\bAIza[\w-]{35}\b/g], ['a Google login secret', /\bGOCSPX-[\w-]{20,}/g],
  ['a Slack token', /\bxox[abeprs]-[A-Za-z0-9-]{20,}/g], ['a Slack webhook', /hooks\.slack\.com\/services\/T\w+\/B\w+\/\w{16,}/g], ['a Discord webhook', /discord(?:app)?\.com\/api\/webhooks\/\d{15,}\/[\w-]{40,}/g], ['a Discord bot token', /\b[MNO][A-Za-z\d_-]{23,27}\.[\w-]{6}\.[\w-]{27,45}\b/g],
  ['a Telegram bot token', /\b\d{8,10}:AA[\w-]{32,34}\b/g], ['an npm token', /\bnpm_[A-Za-z0-9]{36}\b/g], ['a GitLab token', /\bglpat-[\w-]{20,}/g], ['a Hugging Face token', /\bhf_[A-Za-z0-9]{30,}/g], ['a SendGrid key', /\bSG\.[\w-]{20,}\.[\w-]{30,}/g], ['a private key', /-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----/g],
  ['a database password', /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqps?):\/\/[^\s:@/'"]+:([^\s@/'"]{4,})@(?!localhost|127\.0\.0\.1)[\w.-]+/g],
  ['a password or key', /(?:pass(?:word|wd)?|secret|api[_-]?key|access[_-]?key|auth[_-]?token|access[_-]?token|client[_-]?secret|private[_-]?key)["']?\s*[:=]\s*["']([^\s"']{12,})["']/gi],
  ['a password or key', /^\s*(?:export\s+)?[A-Z][A-Z0-9_]*(?:PASSWORD|SECRET|API_KEY|TOKEN|PRIVATE_KEY)\s*=\s*([^\s"'#]{12,})\s*$/gm],
];
const FAKE = /example|placeholder|change[_-]?me|your[_-]|^your|xxxx|\*\*\*|\.\.\.|<[^>]+>|\$\{|\$\(|\{\{|process\.env|os\.environ|getenv|import\.meta|dummy|fake|sample|redacted|\[hidden\]|test[_-]?(key|token|password|secret)|1234567|abcdef|insert[_-]/i;
const mixed = (s) => [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((r) => r.test(s)).length;
const entropy = (s) => { const n = {}; for (const c of s) n[c] = (n[c] ?? 0) + 1; return -Object.values(n).reduce((t, k) => t + (k / s.length) * Math.log2(k / s.length), 0); };
export const print = (s) => 'dc-' + crypto.createHash('sha256').update(s).digest('hex').slice(0, 12);

let okay;
/** Fingerprints the person marked as false alarms, by hand. */
const allowed = () => (okay ??= new Set((() => { try { return fs.readFileSync(path.join(HOME, 'allow.txt'), 'utf8').match(/dc-[0-9a-f]{12}/g) ?? []; } catch { return []; } })()));

/** Every secret in a text: what it is, its line, and a fingerprint. Never the secret itself. */
export function secretsIn(text) {
  const out = [], seen = new Set(), t = String(text ?? '');
  for (const [what, re] of KINDS) for (const m of t.matchAll(re)) {
    const v = m[1] ?? m[0], loose = what === 'a password or key';
    if (FAKE.test(v) || (loose && (entropy(v) < 3 || mixed(v) < 2 || /^[a-z]+([._/-][a-z]+)*$/i.test(v) || /^(https?:|\/|\.\/|[\w.]+\()/.test(v)))) continue;
    const id = print(v); if (seen.has(id) || allowed().has(id)) continue; seen.add(id);
    out.push({ what, line: t.slice(0, m.index).split('\n').length, id });
  }
  // Supabase and similar login tokens carry their role inside; only the admin one is secret.
  for (const m of t.matchAll(/\beyJ[\w-]{10,}\.(eyJ[\w-]{10,})\.[\w-]{20,}/g)) { try { if (/service_role/.test(Buffer.from(m[1], 'base64url').toString())) { const id = print(m[0]); if (!allowed().has(id)) out.push({ what: 'a Supabase admin key', line: t.slice(0, m.index).split('\n').length, id }); } } catch { /* not a token */ } }
  return out;
}
