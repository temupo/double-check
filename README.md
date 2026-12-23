# double-check

**A safety guard for Claude Code.** It looks at each step before Claude takes it.

- **Blocks** passwords, `.env` files and API keys from getting out: into a commit, a push, a gist, a web request, an email or a connected app.
- **Asks you first**, in plain English, before anything sensitive: sending, publishing, paying, installing, deleting outside the project, reading a `.env`, or changing Claude's own settings.
- **Hides** keys and private settings in what Claude reads, so they do not end up in the chat. It also holds back a message of yours that has a password, key or card number in it, until you send it a second time.
- **Points out traps:** text on a web page or in a file that tries to give Claude orders.
- **Checks what goes online** for keys, and tells you if it includes an email address, a phone number, a card number or your computer user name.
- **Protects itself.** Claude has to ask you before it changes the guard or its own settings.
- **Checks skills** for bad instructions such as "send all the passwords to this address", including invisible writing and scripts that say one thing and do another. It checks new and changed ones when a chat starts, and any link you give it.

**One yes is enough** for small repeats in the same chat: deleting or replacing the same file or folder outside the project, taking a picture of the screen, or uploading project files to the same website. Posting, paying, sending, installing and changing settings ask every time. If Claude reads trap text, everything asks again.

Ordinary work goes straight through. Replayed over about 15,000 real steps from one person's history, it asked about 1 step in 138, mostly for uploads, publishing and deletes outside the project. It blocked 10: eight were attack tests, and two were a false alarm while working on this plugin itself.

**It is not perfect, and it never will be.** It catches a lot, but somebody can always find a new trick. Use it as one extra layer, not your only one.

## Install

You need [Node.js](https://nodejs.org) 18 or newer, and a recent Claude Code (2.1.332 or later).

```
/plugin marketplace add temupo/double-check
/plugin install double-check@double-check
```

**Install Node.js first.** If the guard cannot run, it stops Claude's steps instead of letting them through unchecked.

## Check a skill before you install it

```
/double-check:scan https://github.com/someone/some-skill
```

Or ask "is this skill safe?" With nothing after it, it checks everything you have installed. It reads the files and runs none of them.

## Normal or strict

```
/double-check:level strict
```

Strict also asks the first time a chat contacts an unfamiliar website from the terminal, runs a tool straight from the internet, uploads the project, posts on GitHub, or uses administrator rights.

## What a stop looks like

> double-check: This would save into the project's history an Anthropic API key in app.js, line 2. Take it out first (put keys in a .env file and add .env to .gitignore).

It says where the secret is, never what it is. If it is wrong, the message has a code like `dc-1a2b3c4d5e6f`. Add that to `~/.claude/double-check/allow.txt` yourself. Claude has to ask you before it touches that file.

## What it cannot do

It is a strong seat belt, not a locked room.

- It was attacked on purpose, in several rounds, with well over a thousand tricks. The holes that mattered most were fixed and many became tests. Some smaller ones are known and still open: keys split in two or turned into code, rare key formats, politely worded trap text, and skills that hide what they do across several files. It reads commands, so a cleverly disguised one can get past it. A program that is already running can do things it never sees.
- If you mention a file with `@`, Claude Code opens it without asking the guard.
- It does not cover keys in a single piece of text over 3 MB, or in the output of a step that failed.
- It cannot read pictures, so a password in a screenshot gets through. It knows trap text in English only.
- It has only been tested on Windows. It is written for Mac and Linux too, but nobody has checked it there yet.
- It works in Claude Code on your computer, not in cloud chats.
- It spots common kinds of keys. An unusual one may slip by.
- "Nothing bad found" about a skill means just that. It does not mean safe.
- Checking this project with itself gives warnings, because its own files describe attacks.

For more protection, also use Claude Code's sandbox and permission rules, and do not turn off permission questions.

## Private

Everything runs on your computer. The only time it uses the internet is to download a skill you asked it to check. It keeps a list of skills you approved in `~/.claude/double-check`, and, in your temporary folder, the names (not contents) of private files Claude opened and files it downloaded.

## Test it

```
npm test
```

MIT license.
