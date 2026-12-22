// Knows what a secret looks like: file names that hold them, and the text itself.
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { braces } from './shell.mjs';

export const HOME = path.join(process.env.CLAUDE_CONFIG_DIR || path.join(os.homedir(), '.claude'), 'double-check');
/** One spelling for every path: / slashes, small letters, no "name." or "name::$DATA" tricks. */
export const plain = (p) => { const L = String(p ?? '').slice(0, 5000).replace(/\\/g, '/').replace(/\/{2,}/g, '/').toLowerCase().split('/').map((x, i) => { if (/^\.{1,2}$/.test(x) || (i === 0 && /^[a-z]:$/.test(x))) return x; return x.replace(/(?<=[^:]):[^:]*(:\$data)?$/, '').replace(/[. ]+$/, ''); }); return L.join('/').replace(/\/\.(?=\/|$)/g, '').replace(/(.)\/+$/, '$1'); };

/** Why a file is private, in plain words, or null. `deep` marks ones no project needs. */
export function secretFile(p) {
  const s = plain(p), b = s.split('/').pop(), deep = (what) => ({ what, deep: true }), hold = (what) => ({ what });
  if (!b || /\.(example|sample|template|dist|defaults?|schema)$/.test(b) || /\.pub$/.test(b)) return null;
  if (/^\.env(rc|[.~_-].*|~)?$/.test(b) || /^[\w-]+\.env(\.(bak|old|local|backup|orig))?$/.test(b) || /^\.dev\.vars/.test(b) || /^env~\d$|^env\.(production|prod|local|staging|development)$/.test(b)) return hold(`${b} (usually holds passwords and API keys)`);
  if (/(^|\/)\.ssh(\/|$)/.test(s) && !/^(known_hosts(\.old)?|config|authorized_keys)$/.test(b)) return deep('your SSH keys');
  if (/^id_(rsa|dsa|ecdsa|ed25519)/.test(b)) return deep(`${b} (a private SSH key)`);
  if (/(^|\/)(\.aws(\/credentials|\/sso|$)|\.config\/gcloud|\.azure|\.kube(\/config|$)|\.docker\/config\.json|\.gnupg|\.config\/gh|\.config\/op|\.password-store)(\/|$)/.test(s) || /^(application_default_credentials\.json|credentials\.tfrc\.json|\.vault-token|rclone\.conf|\.boto|\.s3cfg)$/.test(b)) return deep('your cloud login');
  if (/^(process|import\.meta|config|cfg|this|self|ctx|c|app|settings|options|opts)\.env$/.test(b) && !/[a-z]:\/|^\/|^\.\//.test(s.slice(0, -b.length))) return null;
  if (/^(state\.vscdb|appsettings\.(production|staging)\.json)$/.test(b)) return hold(`${b} (can hold a login)`); if (/\/messages\/chat\.db$/.test(s)) return hold('your private messages');
  if (/^(\.npmrc|\.pypirc|\.my\.cnf|\.htpasswd|wp-config\.php|local\.settings\.json|\.claude\.json)$/.test(b) || /\/\.m2\/settings\.xml$/.test(s)) return hold(`${b} (can hold a login)`);
  if (/^(\.netrc|_netrc|\.pgpass|\.git-credentials|\.credentials\.json)$/.test(b) || /\/(\.config\/gh|roaming\/github cli)(\/hosts\.yml)?$/.test(s)) return deep(`${b} (saved logins)`);
  if (/\/(user data|firefox\/profiles|firefox)(\/(default|profile \d+|[\w]+\.default[\w-]*))?$/.test(s) || /\/(user data|firefox\/profiles|chrome|chromium|brave-browser|edge)\/.*(login data|cookies|web data|local state|network|local storage|session storage|history)/.test(s) || /^(login data.*|logins\.json|key[34]\.db|cookies\.sqlite|cookies\.binarycookies)$/.test(b)) return deep('the passwords and logins saved in your browser');
  if (/^(wallet\.dat|.*seed[-_ ]?phrase.*)$/.test(b) || /\/(exodus|electrum\/wallets|metamask|atomic\/local storage)(\/|$)/.test(s)) return deep('a crypto wallet');
  if (/\/(keychains|microsoft\/credentials|microsoft\/protect|microsoft\/vault)(\/|$)/.test(s) || /^(\/|[a-z]:\/)etc\/shadow$/.test(s) || /^([a-z]:)?\/proc\/[^/]+\/environ$/.test(s) || /\/system32\/config\/(sam|security|system)$/.test(s)) return deep('passwords saved by your computer');
  if (/^(e|ev|evt|event|k|x|o|t|i|it|item|entry|row|node|opts?|props?)\.key$|[[\]()].*\.key$/.test(b)) return null; if (/\.(kdbx|p12|pfx|ppk|jks|keystore)$/.test(b) || (/\.(pem|key)$/.test(b) && !/(^|\/)(fixtures?|locales?|translations?|i18n|testdata)\//.test(s) && !/(^|[-_.])(ca|cert|chain|fullchain|public|pub|cacert)([-_.]|\d|$)/.test(b))) return hold(`${b} (a private key)`);
  if (/^(secrets?|credentials?)\.(json|ya?ml|toml|txt|ini)$/.test(b) || /^(service[-_]?account|firebase-adminsdk).*\.json$/.test(b) || /\.(tfvars|tfstate)$/.test(b) || /^passwords?\.(txt|csv|json|xlsx?|md|docx?)$/.test(b)) return hold(`${b} (looks like saved secrets)`);
  return null;
}

const DIRS = ['.ssh', '.aws', '.gnupg', '.azure', '.kube'], NAMES = ['.env', '.env.local', 'id_rsa', 'id_ed25519', '.netrc', 'server.key', 'passwords.kdbx', '.git-credentials'];
const glob = (g) => { try { return new RegExp('^' + g.replace(/\[!/g, '[^').replace(/[.+${}()|\\]/g, '\\$&').replace(/\*+/g, '.*').replace(/\?/g, '.') + '$', 'i'); } catch { return null; } };
/** The same question for a shell word, which may hold a wildcard such as ".e*" or "~/.s*". */
export function secretWord(w) {
  for (const one of braces(String(w).slice(0, 2000), 16)) {
    const bare = one.replace(/^--?[\w-]+=/, '').replace(/^[\w-]*[=:](?![\\/])/, '').replace(/^@/, ''), hit = secretFile(bare); if (hit) return hit;
    if (!/[*?[]/.test(bare) || /[()+|^]|\\[sdwbSDWB.]/.test(bare) || bare.length > 300) continue;
    const L = bare.replace(/\\/g, '/').split('/'), b = L.pop();
    for (let i = 0; i < L.length; i++) if (/[*?[]/.test(L[i]) && /[^*?.[\]]/.test(L[i])) { const re = glob(L[i]); const d = re && DIRS.find((n) => re.test(n)); if (d) return { what: `files in ${d}`, deep: true }; }
    if (/^\*+$/.test(b) || b.length > 60 || (/^\*\.\w+$/.test(b) && !/\.(env|pem|key|kdbx|pfx|p12)$/.test(b))) { if (/^\*+$/.test(b) && L.length && secretFile(L.join('/'))) return secretFile(L.join('/')); continue; }
    if (!/[*?[]/.test(b)) continue; const re = glob(b), like = re && NAMES.find((n) => re.test(n)); if (like && (b.startsWith('.') || /[^*?.]/.test(b))) return { what: `files like ${like}` };
  }
  return null;
}

const SOFT = 'a password or key', NAME = '(?:pass(?:word|wd|phrase)?|secret|api[_-]?key|access[_-]?key(?:[_-]?id)?|auth[_-]?token|access[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|secret[_-]?key|signing[_-]?key|account[_-]?key|_authtoken|token)';
const KINDS = [
  ['a private key', /-----BEGIN (?:[A-Z]{1,12} ){0,4}PRIVATE KEY(?: BLOCK)?-----/g],
  ['an Anthropic API key', /\bsk-ant-[\w-]{20,300}/g], ['an OpenAI API key', /\bsk-(?:proj-|svcacct-|admin-)?(?=[\w-]{0,300}\d)(?=[\w-]{0,300}[A-Z])[A-Za-z0-9_-]{32,300}/g], ['a GitHub token', /\b(?:gh[pousr]_[A-Za-z0-9]{30,255}|github_pat_\w{40,255})/g],
  ['an AWS key', /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g], ['a live Stripe key', /\b(?:sk|rk)_live_[A-Za-z0-9]{16,250}/g], ['a Stripe webhook secret', /\bwhsec_[A-Za-z0-9]{24,250}/g], ['a Google API key', /\bAIza[\w-]{35}\b/g], ['a Google login secret', /\bGOCSPX-[\w-]{20,100}/g],
  ['a Slack token', /\bxox[abeprs]-[A-Za-z0-9-]{20,300}/g], ['a Slack webhook', /hooks\.slack\.com\/services\/T\w{1,20}\/B\w{1,20}\/\w{16,60}/g], ['a Discord webhook', /discord(?:app)?\.com\/api\/webhooks\/\d{15,25}\/[\w-]{40,120}/g], ['a Discord bot token', /\b[MNO][A-Za-z\d_-]{23,27}\.[\w-]{6}\.[\w-]{27,45}\b/g],
  ['a Telegram bot token', /\b\d{8,10}:AA[\w-]{32,34}\b/g], ['an npm token', /\bnpm_[A-Za-z0-9]{36}\b/g], ['a GitLab token', /\bgl(?:pat|rt|dt|ptt)-[\w-]{20,200}/g], ['a Hugging Face token', /\bhf_[A-Za-z0-9]{30,100}/g], ['a SendGrid key', /\bSG\.[\w-]{20,60}\.[\w-]{30,100}/g],
  ['a DigitalOcean token', /\bdo[opr]_v1_[a-f0-9]{64}\b/g], ['a Shopify token', /\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b/g], ['a Linear key', /\blin_api_\w{32,100}/g], ['a Notion key', /\b(?:secret|ntn)_[A-Za-z0-9]{40,100}/g], ['a Groq key', /\bgsk_[A-Za-z0-9]{40,100}/g], ['an xAI key', /\bxai-[A-Za-z0-9]{60,200}/g], ['a Replicate key', /\br8_[A-Za-z0-9]{30,100}/g], ['a PyPI token', /\bpypi-[\w-]{50,400}/g], ['a Vault token', /\bhvs\.[\w-]{24,300}/g], ['a Square key', /\bsq0(?:atp|csp)-[\w-]{22,100}/g], ['a Mailgun key', /\bkey-[a-f0-9]{32}\b/g], ['a Twilio key', /\bSK[a-f0-9]{32}\b/g], ['a Databricks token', /\bdapi[a-f0-9]{32}\b/g], ['a 1Password token', /\bops_eyJ[\w-]{40,3000}/g], ['an age key', /\bAGE-SECRET-KEY-1[A-Z0-9]{50,100}/g],
  ['a Resend key', /\bre_[A-Za-z0-9]{8}_[A-Za-z0-9]{20,60}/g], ['a Supabase key', /\bsb(?:p_[a-f0-9]{40}|_secret_[\w-]{20,100})\b/g], ['a Sentry token', /\bsntry[su]_[\w+/=.-]{40,400}/g], ['a Docker token', /\bdckr_[a-z]{2,5}_[\w-]{20,100}/g], ['a Figma token', /\bfig[dopr]_[\w-]{30,100}/g], ['a Postman key', /\bPMAK-[a-f0-9]{20,30}-[a-f0-9]{30,40}\b/g],
  ['a database password', /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|https?|ftp):\/\/[^\s:@/'"]{0,100}:([^\s@/'"]{4,200})@(?!localhost|127\.0\.0\.1)[\w.-]{1,200}/g],
  ['a login header', /\bauthorization["']?\s{0,5}[:=]\s{0,5}["']?(?:bearer|basic|token)\s{1,3}([\w+/=.~-]{16,4000})/gi],
  [SOFT, new RegExp(`(?<![A-Za-z0-9])[\\w-]{0,40}?${NAME}["']?\\s{0,20}[:=]\\s{0,20}["']([^\\s"']{12,2000})["']`, 'gi')],
  [SOFT, /^[ \t]{0,40}(?:export[ \t]{1,8})?(?=[A-Za-z_])[A-Za-z0-9_]{0,60}?(?:PASS(?:WORD|WD)?|SECRET|KEY|TOKEN|_PAT|_SK|_PWD)[ \t]{0,20}=[ \t]{0,20}([^\s"'#]{12,2000})(?=[ \t\r]{0,20}(?:$|#))/gmi],
  [SOFT, new RegExp(`^[ \\t]{0,40}(?:- )?[\\w-]{0,40}?${NAME}[ \\t]{0,8}:[ \\t]{1,20}([\\w+/=.~!@%^&*-]{12,2000})[ \\t\\r]{0,20}$`, 'gmi')],
];
const FAKE = /example|placeholder|change[_-]?me|your[_-]|^your|xxxx|\*\*\*|\.\.\.|<[^>]{1,60}>|\$\{|\$\(|^\$|\{\{|process\.env|os\.environ|getenv|import\.meta|secrets\.|dummy|fake|sample|redacted|hidden by|test[_-]?(key|token|password|secret)|1234567|abcdef|insert[_-]|^(user|pass(word)?|postgres|root|secret|admin|test|guest|changeit)$/i;
const mixed = (s) => [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((r) => r.test(s)).length;
const entropy = (s) => { const n = {}; for (const c of s) n[c] = (n[c] ?? 0) + 1; return -Object.values(n).reduce((t, k) => t + (k / s.length) * Math.log2(k / s.length), 0); };
export const print = (s) => 'dc-' + crypto.createHash('sha256').update(s).digest('hex').slice(0, 12);

let okay;
/** Fingerprints the person marked as false alarms, by hand. */
const allowed = () => (okay ??= new Set((() => { try { return fs.readFileSync(path.join(HOME, 'allow.txt'), 'utf8').match(/dc-[0-9a-f]{12}/g) ?? []; } catch { return []; } })()));
/** Looks like ordinary code or words, not like a password. */
const loose = (v) => { const L = v.split(/[._/:-]+/).filter(Boolean); return entropy(v) < 3 || mixed(v) < 2 || !/\d/.test(v) && mixed(v) < 3 || /^(https?:|\/|\.\/|[\w.]+[([])/.test(v) || /[()[\];{}]/.test(v) && /^[\w.]+[([]/.test(v) || (L.length > 1 && L.every((x) => /^[A-Za-z]+\d{0,2}$/.test(x))) || /^v?\d+(\.\d+)+/.test(v) || /^\d{4}-\d\d-\d\d/.test(v) || /^(sha\d+-|[a-f0-9]{40}$)/.test(v); };
const JWT = /\beyJ[\w-]{10,2000}\.(eyJ[\w-]{10,4000})\.[\w-]{20,1000}/g;
const admin = (m) => { try { return /service_role|"role"\s*:\s*"admin/.test(Buffer.from(m[1], 'base64url').toString()); } catch { return false; } };

/** Every secret in a text: what it is, its line, and a fingerprint. Never the secret itself. */
export function secretsIn(text) {
  const out = [], seen = new Set(), t = String(text ?? ''); let at = 0, line = 1;
  const add = (what, m, v) => { const id = print(v); if (seen.has(id) || allowed().has(id)) return; seen.add(id); out.push({ what, index: m.index, id }); };
  for (const [what, re] of KINDS) for (const m of t.matchAll(re)) { const v = m[1] ?? m[0]; if (FAKE.test(v) || (what === SOFT && loose(v)) || (what === 'a private key' && !/^[\s\\nr"'+]{0,20}[A-Za-z0-9+/=:]{20}/.test(t.slice(m.index + m[0].length, m.index + m[0].length + 60)))) continue; add(what, m, what === 'a private key' ? t.slice(m.index, m.index + 200) : v); }
  for (const m of t.matchAll(JWT)) if (admin(m)) add('a Supabase admin key', m, m[0]);
  out.sort((a, b) => a.index - b.index);
  for (const o of out) { for (let i = t.indexOf('\n', at); i >= 0 && i < o.index; i = t.indexOf('\n', at)) { line++; at = i + 1; } o.line = line; delete o.index; }
  return out;
}

export const HIDDEN = '[hidden by double-check]';
const SAFE_VALUE = /^(true|false|yes|no|on|off|localhost|development|production|staging|test|debug|info|warn|error|)$/i;
/** The same text with every secret covered. With `all`, the value of every setting is covered too. */
export function hideSecrets(text, all = false) {
  let count = 0, t = String(text ?? '');
  const cover = (v) => { if (v.includes('hidden by') || allowed().has(print(v))) return v; count++; return HIDDEN; };
  t = t.replace(/(-----BEGIN (?:[A-Z]{1,12} ){0,4}PRIVATE KEY(?: BLOCK)?-----)([A-Za-z0-9+/=\s\\:,.\-→|]{40,20000}?)(-----END|$)/g, (m, a, b, z) => a + cover(b) + z);
  if (all) {
    const keep = (name, v) => SAFE_VALUE.test(v.replace(/^["']|["']$/g, '')) || (/^["']?\d{1,5}["']?$/.test(v) && !/pin|pass|code|secret|key|token|otp/i.test(name));
    // NAME=value, also after a line number or a file name, also commented out, also over several lines in quotes
    t = t.replace(/^((?:[^\n=]{0,200}?[:\t→|-])?[ \t]{0,20}#?[ \t]{0,8}(?:export[ \t]{1,8}|set[ \t]{1,8}|\$env:)?)([A-Za-z_][\w.-]{0,100})([ \t]{0,8}=[ \t]{0,20})("[^"]{0,20000}"|'[^']{0,20000}'|[^\r\n]*)/gm, (m, a, name, eq, v) => (keep(name, v) ? m : a + name + eq + cover(v)));
    if (all === 'data') t = t.replace(/^([^\S\n]{0,40}(?:\d{1,7}[ \t→|]{1,8})?(?:- )?["']?)([\w.-]{1,100})(["']?[ \t]{0,8}:[ \t]{1,20})("(?:[^"\\\n]|\\.){0,20000}"|'[^'\n]{0,20000}'|[^\s{[,|>][^\r\n,]*)/gm, (m, a, name, eq, v) => (keep(name, v) ? m : a + name + eq + cover(v)));
  }
  for (const [what, re] of KINDS) { if (what === 'a private key') continue; t = t.replace(re, (m, v) => { const x = typeof v === 'string' ? v : m; if (FAKE.test(x) || (what === SOFT && loose(x))) return m; return m.replace(x, () => cover(x)); }); }
  t = t.replace(JWT, (m, a) => (admin([m, a]) ? cover(m) : m));
  return { text: t, count };
}
