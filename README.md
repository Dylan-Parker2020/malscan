# malscan

A lightweight malware scanner for macOS/Linux in pure Python (3.8+, no dependencies).

## How it detects

| Layer | What it does |
|---|---|
| **Hash signatures** | SHA-256 / MD5 lookup against a known-bad list (EICAR built in; add your own) |
| **Heuristic rules** | 26 rules for reverse shells, webshells, obfuscated `eval`/`exec`, PowerShell cradles, Office macro auto-exec, cryptominers, LaunchAgent/cron/Run-key persistence, keyloggers, credential/keychain theft, ransom notes, shadow-copy deletion, Gatekeeper/Defender tampering |
| **Startup items** | LaunchAgents/LaunchDaemons that run hidden or temp-folder programs, inline download scripts, or fake `com.apple` names (see Quick Scan) |
| **Zip archives** | Files inside `.zip` archives are scanned too (one level deep, first 500 files; encrypted entries are skipped) |
| **Structural checks** | Double extensions (`invoice.pdf.exe`), executables disguised as documents/images, right-to-left-override filenames, packed/high-entropy binaries, UPX, VBA macros, PDFs with auto-run JavaScript or `/Launch` |

Findings add up to a score from 0 to 100: **≥ 80 malicious**, **≥ 30 suspicious**, otherwise clean.

## Easiest way: the app window

```bash
python3 -m malscan gui
```

This opens malscan in your web browser. Pick folders (Downloads is pre-selected), click **Start scan**, and watch the progress bar, live file feed and results fill in. Click a result to see why it was flagged, then **Quarantine** it or **Show in Finder**. The **Quarantine** tab lets you restore or permanently delete quarantined files, and **Download report** saves a JSON report.

On a Mac you can also double-click **`Start malscan.command`** in the project folder. (The first time, right-click it and choose **Open**, because macOS blocks unsigned scripts.)

The window is served only to this computer (`127.0.0.1`) and every request needs a random code that's in the link malscan prints, so other websites can't control it. Keep the Terminal window open while you use it; press Ctrl+C there to stop.

## Quick Scan

Click **Quick Scan** in the window, or run:

```bash
python3 -m malscan quick
```

It checks only the places malware uses to start itself automatically, so it takes seconds: on a Mac, `~/Library/LaunchAgents`, `/Library/LaunchAgents`, `/Library/LaunchDaemons` and `/Library/StartupItems`, plus shell start-up files such as `~/.zshrc`. For each startup item it reads the settings file (XML or binary plist) and also scans the program it launches. It warns about items that:

- run a program from a temporary, shared or hidden folder
- run inline shell/Python code at login, especially code that downloads or decodes something
- call themselves `com.apple.…` but don't run an Apple program
- point at a program that no longer exists (a low-score leftover, often from removed software)

These checks also apply to any startup item a normal scan finds.

## AI explanations

### Copy for Claude (no setup)

On any flagged file, click **✦ Copy for Claude**. malscan copies a ready-made question with the file's details, its findings and an excerpt. Click **Open Claude**, paste into a new chat at claude.ai (⌘V) and press Enter. It uses your normal Claude account: no API key and no extra cost. From the command line, `python3 -m malscan ai prompt <file> | pbcopy` does the same.

### Explain with AI (optional, needs an API key)

To get the answer inside malscan instead, add an Anthropic API key from the Claude Console in the window's **Settings** tab, or run `python3 -m malscan ai set-key`. An **✦ Explain with AI** button then appears next to Copy for Claude, and `python3 -m malscan ai explain <file>` works too. The key is saved in `~/.malscan/config.json`, readable only by you. Setting the `ANTHROPIC_API_KEY` environment variable also works. Each explanation is one small request billed to your Anthropic account.

### What is shared

Nothing, until you ask about a specific file. Both ways share the same text: the file's name, type, size, findings and an excerpt of at most about 15 KB (the start of a script plus the parts that matched rules, or readable text pulled out of a program). The whole file is never included. The AI's answer is a second opinion only; malscan never quarantines or deletes anything based on it.

## Command line

```bash
python3 -m malscan scan ~/Downloads
```

```bash
python3 -m malscan scan ~/Downloads ~/Desktop --json report.json
```

```bash
python3 -m malscan scan ~/Downloads --quarantine
```

Useful flags: `--quarantine suspicious` (quarantine suspicious files as well), `-v` (list every file), `-q` (print only the summary), `--json -` (JSON to stdout), `--all-results`, `--max-size MB`, `--workers N`, `--signatures FILE`.

Exit codes: `0` clean, `1` suspicious found, `2` malicious found, so it works in scripts and CI.

### Quarantine

Quarantined files are moved to `~/.malscan/quarantine/`, XOR-obfuscated so they can't run, and made read-only.

```bash
python3 -m malscan quarantine list
```

```bash
python3 -m malscan quarantine restore <id> --dest ~/restored-file
```

```bash
python3 -m malscan quarantine delete <id>
```

### Custom signatures

```bash
python3 -m malscan hash add <sha256-or-md5> "Trojan.Example"
```

This writes to `~/.malscan/hashes.txt`. You can also edit `malscan/data/hashes.txt` or pass `--signatures FILE` (format: `<hash>  <name>` per line).

## Tests

```bash
python3 -m unittest discover -s tests -t .
```

Test samples (EICAR, reverse shell, webshell, miner, ransom note, disguised executables) are put together at runtime, so the repository itself scans clean.

## Limitations

This is a heuristic scanner, not a replacement for a real antivirus engine. It only looks one level into zip archives (not nested archives, `.tar`, `.rar` or `.dmg`), does not emulate code or receive signature updates. Treat a "suspicious" verdict as something to look at, not as proof.
