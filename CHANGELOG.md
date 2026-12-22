# Changelog

## 0.5.0 - 2026-12-22

- More allow rules are flagged as risky: wildcards on interpreters and runners (`Bash(python3:*)`, `Bash(bash -c:*)`, `Bash(npm run:*)`, `Bash(docker run:*)`, `Bash(git:*)`), anything with a wildcard after `sudo`, `rm`, `curl`, `ssh` and similar, and `mcp__server__*`. Wrappers and runners are judged by what they start (`Bash(env X=1 python3:*)`, `Bash(uv run python:*)`), and a rule that leaves doubt is flagged. Narrow rules such as `Bash(git status:*)` stay OK. Expect more risky items than before; the README explains what counts and why.
- New: prompt history (`history.jsonl`), file copies (`file-history`) and pastes (`paste-cache`) are listed next to the transcripts, scanned for secrets, and can be quarantined.
- New: project `.mcp.json` files are listed, and are risky when a server in them is approved or a secret is inside. `~/.claude/settings.local.json` is listed too.
- New: auto mode exceptions, sandbox exceptions, `enableAllProjectMcpServers`, plugins and commands Claude Code runs by itself (`apiKeyHelper`, `statusLine` and others) are shown and can be removed one by one.
- Secret scan: finds GitHub fine-grained, GitLab, npm and Google tokens and temporary AWS keys, also reads saved tool output, counts a value once even when two patterns match it, and ignores Cloudflare's public web analytics ID.
- `--restore` merges prompt history and folders that Claude Code has recreated since the run. Before, it skipped them.
- A `~/.claude.json` that is not valid JSON is now shown as a problem instead of as zero trusted projects.
- Names, commands and paths taken from project files can no longer send escape codes to your terminal, and one malformed file in a cloned repo can no longer stop the whole scan.
- CI runs the tests on Python 3.8 and the newest Python.

## 0.4.1 - 2026-12-22

- Fix: a `~/.claude/settings.json` or `~/.claude.json` that is not valid JSON (a trailing comma, a comment) is now left untouched. Before, applying a change replaced the whole file, and `--restore` did not bring the original back. The scan now flags an invalid global settings file instead of showing it as empty. If an older version already did this to you, `--restore` now tells you where the original text is.
- Fix: `--dry-run --restore DIR` now only lists what it would put back. Before, it really restored.
- Fix: when `settings.json` is a symlink (dotfiles repo), the file it points to is edited and the link is kept. Before, the link was replaced by a regular file and the target kept the revoked rules.
- Fix: if a config file can't be written, that is reported as `FAIL` and the rest of the run still applies and can be undone.

## 0.4.0 - 2026-10-10

- New: scheduled audits. `claude-revoke --schedule weekly` (or `daily`, `off`) enables a systemd user timer that runs `claude-revoke --notify`: the usual scan, a one-line summary in the journal, and a desktop notification when anything is stale or risky, once per change. Off by default, never changes anything.
- New: `--notify` flag (what the timer runs). Needs `notify-send` for the notification; the packages recommend `libnotify-bin`/`libnotify`.
- Packages and `install.sh` ship the timer and service units; `uninstall.sh` stops and removes them.

## 0.3.0 - 2026-10-10

- Packages: `.deb`, `.rpm` and Arch packages are built from one nfpm config, installed and smoke-tested on Debian, Fedora and Arch by CI, and attached to every GitHub release together with `SHA256SUMS`. The launcher entry from a package opens your desktop's default terminal.
- CI runs the test suite on every push and pull request.

## 0.2.0 - 2026-10-10

- Fix: rewriting `~/.claude.json` or `~/.claude/settings.json` no longer loosens their permissions (a `0600` file stayed `0600`, new files are created `0600`).
- Fix: the quarantine folder and the folders inside it are now owner-only (`0700`), since they hold transcripts and config backups.
- Fix: projects inside folders named `dev`, `run`, `sys` or `proc` are found again. Those names are now only skipped directly under `/`.
- Fix: the scan no longer walks `~/.cache`, `~/.local`, `~/snap` and other skipped folders at the top of your home, so it is faster.
- Fix: `--restore` now puts back only the entries that run removed, into the file as it is now, so anything Claude Code wrote after the run is kept. The full backup is still used when the file is missing or unreadable, and for 0.1.0 quarantine folders.
- Fix: the secret scan no longer reports identifiers and placeholders (`generateTokenForUser`, `your_password_here`, `AKIA...EXAMPLE`). Each distinct secret is counted once and shown with its file, line and a redacted preview.
- Fix: unexpected shapes in `~/.claude.json` or settings files (a list where an object is expected, non-string rules, `"hooks": "x"`) no longer crash the scan or the apply step.
- New: `--pause` waits for Enter before exiting, so a terminal opened from the launcher stays open long enough to read the undo command. The launcher entry now uses it: re-run `./install.sh` to update it.
- Tests: `python3 -m unittest discover -s tests` (standard library only).

## 0.1.0 - 2026-10-09

First release.

- Installer-style TUI with four categories: trusted projects, session transcripts, project settings files, global settings.
- Grouped checkboxes (STALE / RISKY / OK) with group-level ticking, search and view filters.
- Secret scan of transcripts.
- One-tick hardening with deny rules for keys and `.env` files.
- Quarantine instead of delete, JSON backups, `--restore`.
- `--report`, `--only`, `--dry-run`, `--roots`, `--accent`, `NO_COLOR`.
- Colors come only from the terminal theme palette.
- `install.sh` with a COSMIC launcher entry.
