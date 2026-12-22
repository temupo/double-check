# double-check

**A safety guard for Claude Code.** It looks at each step before Claude takes it.

- **Blocks** passwords, `.env` files and API keys from getting out: into a commit, a push, a gist, a web request, an email or a connected app.
- **Asks you first**, in plain English, before anything sensitive: sending, publishing, paying, installing, deleting outside the project, reading a `.env`, or changing Claude's own settings.
- **Checks skills** for bad instructions such as "send all the passwords to this address", including invisible writing and scripts that say one thing and do another. It checks new and changed ones when a chat starts, and any link you give it.

Ordinary work goes straight through. Replayed over 14,814 real steps from one person's history, it spoke up 111 times, more than half of them file uploads.

## Install

You need [Node.js](https://nodejs.org) 18 or newer, and a recent Claude Code (2.1.332 or later).

```
/plugin marketplace add temupo/double-check
/plugin install double-check@double-check
```

**Install Node.js first.** If the guard cannot run, it stops Claude's steps instead of letting them through unchecked.

## Check a skill before you install it

```
/double-check:double-check https://github.com/someone/some-skill
```

Or ask "is this skill safe?" With nothing after it, it checks everything you have installed. It reads the files and runs none of them.

## What a stop looks like

> double-check: This would save into the project's history an Anthropic API key in app.js, line 2. Take it out first (put keys in a .env file and add .env to .gitignore).

It says where the secret is, never what it is. If it is wrong, the message has a code like `dc-1a2b3c4d5e6f`. Add that to `~/.claude/double-check/allow.txt` yourself. Claude has to ask you before it touches that file.

## What it cannot do

It is a strong seat belt, not a locked room.

- It reads commands, so a cleverly disguised one can get past it. A program that is already running can do things it never sees.
- If you mention a file with `@`, Claude Code opens it without asking the guard.
- It spots common kinds of keys. An unusual one may slip by.
- "Nothing bad found" about a skill means just that. It does not mean safe.
- Checking this project with itself gives warnings, because its own files describe attacks.

For more protection, also use Claude Code's sandbox and permission rules, and do not turn off permission questions.

## Private

Everything runs on your computer. The only time it uses the internet is to download a skill you asked it to check. It keeps a list of skills you approved in `~/.claude/double-check`, and the names (not contents) of private files Claude opened in your temporary folder.

## Test it

```
npm test
```

MIT license.
