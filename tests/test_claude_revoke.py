"""Tests for claude_revoke, run against a throwaway home folder.

    python3 -m unittest discover -s tests
"""
import contextlib
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "claude_revoke.py"
DESKTOP = ROOT / "packaging" / "claude-revoke.desktop.in"

sys.path.insert(0, str(ROOT))
import claude_revoke as cr  # noqa: E402

# Fake credentials for the secret scan tests, built from two halves so that
# secret scanners (including this repo's own gitleaks pre-commit hook) do not
# flag the test file itself.
GH = "ghp_" + "Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4zAb7d"     # GitHub-token-shaped, 36 random-looking chars
PW = "p4ssW0rd" + "-9Xk2qLm7Zt"                        # a real-looking password


def mode(p):
    return stat.S_IMODE(os.stat(p).st_mode)


class FakeHome(unittest.TestCase):
    """Points every path constant in claude_revoke at a temp home folder."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.home = Path(self._tmp.name)
        self._saved = {}
        paths = {
            "HOME": self.home,
            "CLAUDE_JSON": self.home / ".claude.json",
            "CLAUDE_DIR": self.home / ".claude",
            "SESSIONS_DIR": self.home / ".claude" / "projects",
            "GLOBAL_SETTINGS": self.home / ".claude" / "settings.json",
            "QUARANTINE_ROOT": self.home / ".claude-revoke-quarantine",
        }
        for name, value in paths.items():
            self._saved[name] = getattr(cr, name)
            setattr(cr, name, value)
        (self.home / ".claude" / "projects").mkdir(parents=True)

    def tearDown(self):
        for name, value in self._saved.items():
            setattr(cr, name, value)
        self._tmp.cleanup()

    def write(self, rel, data, perms=0o644):
        p = self.home / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(data))
        os.chmod(p, perms)
        return p

    def settings_keys(self):
        return [Path(i.key).relative_to(self.home).as_posix()
                for i in cr.scan_settings([self.home])]

    def latest_quarantine(self):
        return next(cr.QUARANTINE_ROOT.iterdir())

    def restore_latest(self):
        with contextlib.redirect_stdout(io.StringIO()):
            cr.restore(self.latest_quarantine())

    def transcripts(self, *lines, project="-x-app"):
        d = self.home / ".claude" / "projects" / project
        d.mkdir(parents=True, exist_ok=True)
        (d / "s.jsonl").write_text("\n".join(lines) + "\n")
        return d


class TestFilePermissions(FakeHome):
    def test_rewrite_keeps_private_file_private(self):
        p = self.write(".claude.json", {"projects": {}}, perms=0o600)
        cr.write_json_atomic(p, {"projects": {}})
        self.assertEqual(mode(p), 0o600)

    def test_new_file_is_private(self):
        p = self.home / "new.json"
        cr.write_json_atomic(p, {})
        self.assertEqual(mode(p), 0o600)

    def test_quarantine_folders_are_private(self):
        # every folder the tool creates: root, the run folder and backup/sessions/settings inside it
        self.write(".claude.json", {"projects": {"/gone/app": {}}}, perms=0o600)
        self.write("code/app/.claude/settings.local.json", {})
        sess = self.home / ".claude/projects/-gone-app"
        sess.mkdir()
        (sess / "a.jsonl").write_text("{}\n")
        cats = cr.scan_all([self.home], secret_scan=False)
        cr.apply_plan([i for c in cats for i in c.items if i.kind in ("trust", "session", "settings")])
        qdir = self.latest_quarantine()
        for d in (cr.QUARANTINE_ROOT, qdir, qdir / "backup", qdir / "sessions", qdir / "settings"):
            self.assertEqual(mode(d), 0o700, d)

    def test_existing_loose_quarantine_root_is_tightened(self):
        cr.QUARANTINE_ROOT.mkdir(mode=0o775)
        os.chmod(cr.QUARANTINE_ROOT, 0o775)
        self.write(".claude/settings.json", {"permissions": {"allow": ["Bash(*)"]}}, perms=0o600)
        cr.apply_plan([i for i in cr.scan_global({}) if i.kind == "gallow"])
        self.assertEqual(mode(cr.QUARANTINE_ROOT), 0o700)


class TestSettingsWalk(FakeHome):
    def test_finds_project_inside_folder_named_dev(self):
        self.write("projects/dev/app/.claude/settings.local.json", {})
        self.assertIn("projects/dev/app/.claude/settings.local.json", self.settings_keys())

    def test_finds_project_inside_folders_named_run_sys_proc(self):
        for name in ("run", "sys", "proc"):
            self.write(f"work/{name}/app/.claude/settings.json", {})
        found = self.settings_keys()
        for name in ("run", "sys", "proc"):
            self.assertIn(f"work/{name}/app/.claude/settings.json", found)

    def test_skips_cache_folders_at_top_of_home(self):
        # ~/.claude exists in setUp, which used to switch the skip list off for ~
        self.write(".cache/pkg/.claude/settings.json", {})
        self.write("node_modules/pkg/.claude/settings.json", {})
        self.assertEqual(self.settings_keys(), [])

    def test_skips_node_modules_deeper_down(self):
        self.write("code/app/node_modules/pkg/.claude/settings.json", {})
        self.write("code/app/.claude/settings.json", {})
        self.assertEqual(self.settings_keys(), ["code/app/.claude/settings.json"])

    def test_ignores_global_claude_dir(self):
        self.write(".claude/settings.json", {})
        self.assertEqual(self.settings_keys(), [])


class TestApplyAndRestore(FakeHome):
    def test_round_trip_restores_everything(self):
        cj = {"projects": {"/gone/app": {"allowedTools": ["Bash(*)"]}},
              "mcpServers": {"srv": {"command": "x"}}}
        gs = {"permissions": {"allow": ["Bash(*)"], "additionalDirectories": ["/gone"]}}
        self.write(".claude.json", cj, perms=0o600)
        self.write(".claude/settings.json", gs, perms=0o600)
        proj = self.write("code/app/.claude/settings.local.json", {"permissions": {"allow": ["Read"]}})
        sess = self.home / ".claude/projects/-gone-app"
        sess.mkdir()
        (sess / "a.jsonl").write_text("{}\n")

        cats = cr.scan_all([self.home], secret_scan=False)
        plan = [i for c in cats for i in c.items if i.kind != "harden"]
        self.assertEqual(sorted({i.kind for i in plan}),
                         ["gallow", "gdir", "gmcp", "session", "settings", "trust"])
        cr.apply_plan(plan)

        self.assertEqual(cr.load_json(cr.CLAUDE_JSON), {"projects": {}, "mcpServers": {}})
        self.assertFalse(proj.exists())
        self.assertFalse(sess.exists())

        self.restore_latest()

        self.assertEqual(cr.load_json(cr.CLAUDE_JSON), cj)
        self.assertEqual(cr.load_json(cr.GLOBAL_SETTINGS), gs)
        self.assertEqual(mode(cr.CLAUDE_JSON), 0o600)
        self.assertTrue(proj.is_file())
        self.assertTrue((sess / "a.jsonl").is_file())

    def test_harden_adds_deny_rules_and_keeps_existing(self):
        self.write(".claude/settings.json", {"permissions": {"deny": ["Read(x)"]}}, perms=0o600)
        cr.apply_plan([i for i in cr.scan_global({}) if i.kind == "harden"])
        deny = cr.load_json(cr.GLOBAL_SETTINGS)["permissions"]["deny"]
        self.assertEqual(deny, ["Read(x)"] + cr.DENY_RULES)
        self.assertEqual(mode(cr.GLOBAL_SETTINGS), 0o600)


class TestRestoreKeepsNewerChanges(FakeHome):
    """--restore puts back only what the run removed, so anything Claude Code
    wrote to the file after the run survives."""

    def test_restore_keeps_projects_trusted_after_the_run(self):
        cj = {"projects": {"/gone/a": {"allowedTools": ["Bash(*)"]}, "/kept/b": {}}}
        self.write(".claude.json", cj, perms=0o600)
        plan = [i for i in cr.scan_trust(cj["projects"], set()) if i.key == "/gone/a"]
        cr.apply_plan(plan)
        # Claude Code runs again: trusts a new folder and bumps a counter
        data = cr.load_json(cr.CLAUDE_JSON)
        data["projects"]["/new/c"] = {"hasTrustDialogAccepted": True}
        data["numStartups"] = 42
        cr.write_json_atomic(cr.CLAUDE_JSON, data)

        self.restore_latest()
        data = cr.load_json(cr.CLAUDE_JSON)
        self.assertEqual(set(data["projects"]), {"/gone/a", "/kept/b", "/new/c"})
        self.assertEqual(data["projects"]["/gone/a"], {"allowedTools": ["Bash(*)"]})
        self.assertEqual(data["numStartups"], 42)

    def test_restore_undoes_global_edits_but_keeps_newer_rules(self):
        gs = {"permissions": {"allow": ["Bash(*)", "Read"], "additionalDirectories": ["/gone"],
                              "defaultMode": "bypassPermissions"},
              "hooks": {"Stop": []}}
        self.write(".claude/settings.json", gs, perms=0o600)
        plan = [i for i in cr.scan_global({}) if i.key != "Read"]
        self.assertEqual(sorted(i.kind for i in plan), ["gallow", "gdir", "ghooks", "gmode", "harden"])
        cr.apply_plan(plan)
        data = cr.load_json(cr.GLOBAL_SETTINGS)
        self.assertEqual(data["permissions"]["allow"], ["Read"])
        self.assertNotIn("hooks", data)
        # the user adds an allow rule and a deny rule of their own after the run
        data["permissions"]["allow"].append("Edit")
        data["permissions"]["deny"].append("Read(/secret)")
        cr.write_json_atomic(cr.GLOBAL_SETTINGS, data)

        self.restore_latest()
        data = cr.load_json(cr.GLOBAL_SETTINGS)
        p = data["permissions"]
        self.assertEqual(sorted(p["allow"]), ["Bash(*)", "Edit", "Read"])
        self.assertEqual(p["additionalDirectories"], ["/gone"])
        self.assertEqual(p["defaultMode"], "bypassPermissions")
        self.assertEqual(p["deny"], ["Read(/secret)"])
        self.assertEqual(data["hooks"], {"Stop": []})

    def test_restore_falls_back_to_backup_when_file_is_gone(self):
        cj = {"projects": {"/gone/a": {}}}
        self.write(".claude.json", cj, perms=0o600)
        cr.apply_plan(cr.scan_trust(cj["projects"], set()))
        cr.CLAUDE_JSON.unlink()
        self.restore_latest()
        self.assertEqual(cr.load_json(cr.CLAUDE_JSON), cj)

    def test_restore_handles_manifest_from_0_1_0(self):
        # 0.1.0 manifests only have "moves" and "backups": the backup is copied back whole
        cj = {"projects": {"/gone/a": {}}}
        self.write(".claude.json", cj, perms=0o600)
        cr.apply_plan(cr.scan_trust(cj["projects"], set()))
        qdir = self.latest_quarantine()
        m = cr.load_json(qdir / "manifest.json")
        m.pop("edits", None)
        cr.write_json_atomic(qdir / "manifest.json", m)
        self.restore_latest()
        self.assertEqual(cr.load_json(cr.CLAUDE_JSON), cj)


class TestSecretScan(FakeHome):
    def test_ignores_identifiers_and_placeholders(self):
        d = self.transcripts(
            '{"t":"token = generateTokenForUser(user)"}',
            '{"t":"\\"password\\": \\"your_password_here\\""}',
            '{"t":"api_key=process_env_API_KEY_VALUE"}',
            '{"t":"secret: xxxxxxxxxxxxxxxxxxxx"}',
            '{"t":"AKIAIOSFODNN7EXAMPLE"}',
        )
        self.assertEqual(cr.scan_secrets(d), [])

    def test_reports_kind_file_line_and_redacted_value(self):
        d = self.transcripts('{"t":"hello"}', '{"t":"nothing"}', '{"t":"export GH=' + GH + '"}')
        hits = cr.scan_secrets(d)
        self.assertEqual(len(hits), 1)
        h = hits[0]
        self.assertEqual((h.kind, h.file, h.line), ("GitHub token", "s.jsonl", 3))
        self.assertNotIn(GH, h.redacted)
        self.assertTrue(h.redacted.startswith("ghp_"), h.redacted)

    def test_counts_each_distinct_secret_once(self):
        d = self.transcripts('{"t":"' + GH + '"}', '{"t":"again ' + GH + '"}')
        self.assertEqual(len(cr.scan_secrets(d)), 1)

    def test_still_finds_real_looking_assignment(self):
        d = self.transcripts('{"t":"DB_PASSWORD=' + PW + '"}')
        hits = cr.scan_secrets(d)
        self.assertEqual([h.kind for h in hits], ["secret assignment"])
        self.assertNotIn(PW, hits[0].redacted)

    def test_session_item_shows_where_the_secret_is(self):
        self.transcripts('{"t":"hello"}', '{"t":"' + GH + '"}')
        items = cr.scan_sessions({}, secret_scan=True)
        self.assertEqual(len(items), 1)
        it = items[0]
        self.assertTrue(it.risky)
        self.assertIn("SECRETS:1", it.badge)
        self.assertTrue(any("s.jsonl:2" in line for line in it.detail), it.detail)
        self.assertFalse(any(GH in line for line in it.detail))


class TestOddJson(FakeHome):
    """Unexpected shapes in the JSON files must never crash the scan or apply."""

    def test_claude_json_that_is_a_list(self):
        self.write(".claude.json", [1, 2])
        self.assertEqual(len(cr.scan_all([self.home], secret_scan=False)), 4)

    def test_projects_that_is_a_list(self):
        self.write(".claude.json", {"projects": [1]})
        cats = cr.scan_all([self.home], secret_scan=False)
        self.assertEqual(cats[0].items, [])

    def test_odd_project_entries(self):
        self.write(".claude.json", {
            "projects": {"/a": {"allowedTools": "Bash", "mcpServers": [1]}, "/b": None, "/c": 7},
            "mcpServers": [1]})
        cats = cr.scan_all([self.home], secret_scan=False)
        self.assertEqual(sorted(i.key for i in cats[0].items), ["/a", "/b", "/c"])

    def test_odd_global_settings(self):
        self.write(".claude/settings.json", {
            "permissions": {"allow": ["Bash(*)", 5, None], "additionalDirectories": "x",
                            "deny": None, "defaultMode": 3},
            "hooks": "nope"})
        items = cr.scan_global({"mcpServers": {"ok": {"args": "x"}, "bad": [1]}})
        self.assertEqual([i.key for i in items if i.kind == "gallow"], ["Bash(*)"])
        self.assertIn("ghooks", [i.kind for i in items])
        self.assertEqual(sorted(i.key for i in items if i.kind == "gmcp"), ["bad", "ok"])

    def test_global_settings_that_is_a_list(self):
        self.write(".claude/settings.json", [1])
        self.assertEqual([i.kind for i in cr.scan_global({})], ["harden"])

    def test_analyze_settings_odd_shapes(self):
        risks, n = cr.analyze_settings({"permissions": [1], "mcpServers": [1], "hooks": [1]})
        self.assertEqual(n, 0)
        self.assertTrue(risks)

    def test_apply_survives_odd_permissions(self):
        self.write(".claude/settings.json", {"permissions": [1]}, perms=0o600)
        cr.apply_plan([i for i in cr.scan_global({}) if i.kind == "harden"])
        self.assertEqual(cr.load_json(cr.GLOBAL_SETTINGS)["permissions"]["deny"], cr.DENY_RULES)

    def test_apply_survives_odd_claude_json(self):
        self.write(".claude.json", {"projects": [1], "mcpServers": "x"}, perms=0o600)
        log = cr.apply_plan([cr.Item("trust", "/a", "/a")])
        self.assertTrue(any(line.startswith("SKIP") for line in log), log)


class TestInvalidJson(FakeHome):
    """A config file that does not parse must be left alone, never rewritten from scratch."""
    BROKEN = '{"model": "opus", "permissions": {"deny": ["Read(/secret)"],}}'   # trailing comma

    def write_raw(self, rel, text):
        p = self.home / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        return p

    def harden(self):
        return [i for i in cr.scan_global({}) if i.kind == "harden"]

    def test_harden_leaves_invalid_settings_alone(self):
        p = self.write_raw(".claude/settings.json", self.BROKEN)
        log = cr.apply_plan(self.harden())
        self.assertEqual(p.read_text(), self.BROKEN)
        self.assertTrue(any(l.startswith("FAIL") and str(p) in l for l in log), log)
        self.assertFalse(any(l.startswith("OK") for l in log), log)
        self.restore_latest()
        self.assertEqual(p.read_text(), self.BROKEN)

    def test_scan_flags_invalid_settings(self):
        self.write_raw(".claude/settings.json", self.BROKEN)
        it, = self.harden()
        self.assertTrue(it.risky)
        self.assertIn("INVALID JSON", it.badge)

    def test_claude_json_broken_after_the_scan_is_left_alone(self):
        p = self.write_raw(".claude.json", '{"projects": {"/gone/a"')
        gone = self.write("app/.claude/settings.json", {})
        log = cr.apply_plan([cr.Item("trust", "/gone/a", "/gone/a"), cr.settings_item(gone)])
        self.assertEqual(p.read_text(), '{"projects": {"/gone/a"')
        self.assertTrue(any(l.startswith("FAIL") for l in log), log)
        self.assertFalse(gone.exists(), "the rest of the plan should still be applied")

    def test_harden_still_works_on_missing_or_empty_settings(self):
        for text in (None, "", "\n"):
            with self.subTest(text=text):
                if text is not None:
                    self.write_raw(".claude/settings.json", text)
                it, = self.harden()
                self.assertFalse(it.risky)
                cr.apply_plan([it])
                self.assertEqual(cr.load_json(cr.GLOBAL_SETTINGS)["permissions"]["deny"], cr.DENY_RULES)

    def test_restore_points_to_original_wiped_by_an_older_version(self):
        # up to 0.4.0, harden replaced an invalid file; only the backup has the original
        self.write(".claude/settings.json", {"permissions": {"deny": ["Read(x)"]}})
        q = self.home / ".claude-revoke-quarantine" / "old"
        copy = self.write_raw(".claude-revoke-quarantine/old/backup/settings.json", self.BROKEN)
        cr.write_json_atomic(q / "manifest.json", {
            "moves": [], "backups": [{"original": str(cr.GLOBAL_SETTINGS), "copy": str(copy)}],
            "edits": [{"file": str(cr.GLOBAL_SETTINGS), "path": ["permissions", "deny"], "remove": ["Read(x)"]}]})
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cr.restore(q)
        self.assertIn("NOTE", out.getvalue())
        self.assertIn(str(copy), out.getvalue())


class TestSymlinkedConfig(FakeHome):
    """Dotfiles setups symlink settings.json: edit the target, keep the link."""

    def link_settings(self, data):
        target = self.write("dotfiles/claude/settings.json", data, perms=0o600)
        cr.GLOBAL_SETTINGS.symlink_to(os.path.relpath(target, cr.GLOBAL_SETTINGS.parent))
        return target

    def allow_rules(self):
        return [i for i in cr.scan_global({}) if i.kind == "gallow"]

    def test_apply_and_restore_edit_the_target(self):
        data = {"permissions": {"allow": ["Bash(*)"]}}
        target = self.link_settings(data)
        cr.apply_plan(self.allow_rules())
        self.assertTrue(cr.GLOBAL_SETTINGS.is_symlink())
        self.assertEqual(json.loads(target.read_text())["permissions"]["allow"], [])
        self.assertEqual(mode(target), 0o600)
        self.restore_latest()
        self.assertTrue(cr.GLOBAL_SETTINGS.is_symlink())
        self.assertEqual(json.loads(target.read_text()), data)

    @unittest.skipIf(os.geteuid() == 0, "root can write to read-only folders")
    def test_read_only_target_fails_cleanly_and_keeps_the_rest_undoable(self):
        target = self.link_settings({"permissions": {"allow": ["Bash(*)"]}})
        before = target.read_text()
        cj = {"projects": {"/gone/a": {"allowedTools": ["Edit"]}}}
        self.write(".claude.json", cj, perms=0o600)
        os.chmod(target.parent, 0o500)
        try:
            log = cr.apply_plan(cr.scan_trust(cj["projects"], set()) + self.allow_rules())
        finally:
            os.chmod(target.parent, 0o700)
        self.assertTrue(any(l.startswith("FAIL") for l in log), log)
        self.assertFalse(any("removed allow rule" in l for l in log), log)
        self.assertEqual(target.read_text(), before)
        self.assertEqual(cr.load_json(cr.CLAUDE_JSON)["projects"], {})
        self.restore_latest()
        self.assertEqual(cr.load_json(cr.CLAUDE_JSON), cj)


class TestRestoreDryRun(FakeHome):
    def snapshot(self):
        return {p.relative_to(self.home).as_posix(): p.read_bytes()
                for p in self.home.rglob("*") if p.is_file()}

    def test_dry_run_restore_changes_nothing(self):
        cj = {"projects": {"/gone/a": {"allowedTools": ["Edit"]}}}
        self.write(".claude.json", cj, perms=0o600)
        moved = self.write("app/.claude/settings.json", {})
        self.write(".claude/settings.json", {"permissions": {"allow": ["Bash(*)"]}})
        cr.apply_plan(cr.scan_trust(cj["projects"], set()) + [cr.settings_item(moved)]
                      + [i for i in cr.scan_global({}) if i.kind == "gallow"])
        cr.GLOBAL_SETTINGS.unlink()     # this one would come back from the full backup
        before = self.snapshot()
        env = dict(os.environ, CLAUDE_REVOKE_HOME=str(self.home), PYTHONDONTWRITEBYTECODE="1")
        cmd = [sys.executable, str(SCRIPT), "--restore", str(self.latest_quarantine())]
        r = subprocess.run(cmd + ["--dry-run"], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.snapshot(), before)
        for p in (moved, cr.CLAUDE_JSON, cr.GLOBAL_SETTINGS):
            self.assertIn(str(p), r.stdout)
        self.assertNotIn("OK ", r.stdout)
        subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=60, check=True)
        self.assertEqual(cr.load_json(cr.CLAUDE_JSON), cj)
        self.assertTrue(moved.exists())


class TestBroadRules(unittest.TestCase):
    BROAD = [
        "Bash", "Bash(*)", "Bash(:*)", "Bash(* --version)", "Monitor", "PowerShell(*)",
        # runs any code
        "Bash(python3:*)", "Bash(python3 *)", "Bash(python*)", "Bash(py*)", "Bash(python3.12 -c:*)",
        "Bash(bash -c:*)", "Bash(node -e *)", "Bash(.venv/bin/python:*)", "Bash(npx:*)", "Bash(npm run:*)",
        "Bash(npm:*)", "Bash(docker run --rm:*)", "Bash(docker:*)", "Bash(uv run *)", "Bash(git * main)",
        "Bash(git -C:*)", "Bash(timeout 60:*)", "Bash(timeout 60 python3:*)", "Bash(FOO=1 bash:*)",
        "Bash($HOME/bin/*)",
        # root, deleting, network
        "Bash(sudo:*)", "Bash(sudo apt install:*)", "Bash(rm -rf:*)", "Bash(rm:*)", "Bash(curl:*)",
        "Bash(curl -X POST:*)", "Bash(ssh:*)",
        "Bash(rm build/*)", "Bash(curl https://api.example.com/*)", "Bash(ssh myhost:*)",   # * also matches more arguments
        # an option's value is not the script, subcommand or program
        "Bash(python3 -W ignore:*)", "Bash(python3 -m pdb:*)", "Bash(python3 -m:*)", "Bash(python3 - *)",
        "Bash(bash -h -c:*)", "Bash(bash -lc *)", "Bash(git -C /repo:*)", "Bash(git -c a.b=c:*)", "Bash(git*)",
        "Bash(npm --prefix x run:*)", "Bash(docker compose -f a.yml:*)", "Bash(docker --context x:*)",
        "Bash(python3 scripts/*)", "Bash(npm r*)", "Bash(docker compose e*)", "Bash(bun run:*)", "Bash(deno eval:*)",
        # wrappers and runners are judged by what they start
        "Bash(env FOO=1 python3:*)", "Bash(env -u A bash:*)", "Bash(timeout -s KILL 60 bash:*)", "Bash(time*)",
        "Bash(nice -n 5:*)", "Bash(xargs -n 1 sh:*)", "Bash(xargs rm:*)", "Bash(uv run python:*)", "Bash(npx tsx:*)",
        "Bash(npx -p pkg:*)", "Bash(npx -y:*)", "Bash(docker exec web:*)", "Bash(docker exec -it web bash:*)",
        "Bash(docker run ubuntu:*)", "Bash(mise exec node@20 -- node:*)", "Bash(direnv exec .:*)", "Bash(poetry run:*)",
        # whole MCP server, whole disk, any site
        "mcp__github", "mcp__github__*", "Read(//**)", "WebFetch(domain:*)",
    ]
    NARROW = [
        "Bash(ls:*)", "Bash(ls*)", "Bash(git status:*)", "Bash(git log *)", "Bash(npm test)", "Bash(npm run build:*)",
        "Bash(npm install:*)", "Bash(python3 scripts/check.py:*)", "Bash(python3 -m pytest:*)",
        "Bash(python3 --version:*)", "Bash(sudo apt update)", "Bash(rm -rf node_modules)",
        "Bash(curl https://api.example.com/health)", "Bash(docker ps:*)", "Bash(docker compose -f a.yml up:*)",
        "Bash(git -C /repo status:*)", "Bash(git log*)", "Bash(env CI=1 npm test:*)", "Bash(timeout -s KILL 60 ls:*)",
        "Bash(timeout 60 npm test:*)", "Bash(xargs -n 1 grep:*)", "Bash(uv run pytest:*)", "Bash(npx prettier:*)",
        "Bash(npx -y eslint:*)", "Bash(docker exec -it web pytest:*)", "Bash(docker run --rm img ls:*)",
        "Bash(python3 -u scripts/check.py:*)", "Bash(bash scripts/build.sh:*)", "Bash(npm run test*)",
        "Bash(uv sync:*)", "Bash(bun run build:*)", "Bash(node --version:*)", "Bash(poetry run pytest:*)", "Bash(command -v:*)", "Bash(find:*)",
        "Bash(grep:*)", "Bash(cargo build:*)", "mcp__github__get_issue", "mcp__github__get_*",
        "Read(~/code/**)", "WebFetch(domain:example.com)", "WebSearch", "Bash()", "Bash(", "",
    ]

    def test_broad(self):
        self.assertEqual([r for r in self.BROAD if not cr.is_broad(r)], [])

    def test_narrow(self):
        self.assertEqual([r for r in self.NARROW if cr.is_broad(r)], [])


class TestMoreSecretKinds(FakeHome):
    BODY = "aB3dE5fG7hJ9kL1mN2pQ4rS6tU8vW0xYz5cD7eF9gH1jK3mN5pR7sT9vX2zA4bC6"
    TOKENS = {
        "GitHub token": "github" + "_pat_" + BODY[:22] + "_" + BODY[:59],
        "Google API key": "AI" + "za" + BODY[:35],
        "GitLab token": "gl" + "pat-" + BODY[:20],
        "npm token": "np" + "m_" + BODY[:36],
        "AWS key": "AS" + "IA" + "Q3EGH7KLMN5PRSTU",
    }

    def test_finds_each_kind_once(self):
        for kind, tok in self.TOKENS.items():
            # after an escaped newline, in quotes, and as KEY=value (which must not count twice)
            for text in (f"a\n{tok}\nb", f'"{tok}"', f"TOKEN={tok}"):
                with self.subTest(kind=kind, text=text[:12]):
                    d = self.transcripts(json.dumps({"t": text}))
                    hits = cr.scan_secrets(d)
                    self.assertEqual([h.kind for h in hits], [kind])
                    self.assertNotIn(tok, hits[0].redacted)

    def test_ignores_lookalikes_inside_longer_text(self):
        # e.g. base64 image data, which transcripts are full of
        d = self.transcripts(*[json.dumps({"t": "Zm9v" + t + "Zm9v"}) for k, t in self.TOKENS.items()
                               if k in ("Google API key", "AWS key", "npm token")])
        self.assertEqual(cr.scan_secrets(d), [])

    def test_cloudflare_beacon_id_is_public(self):
        site = "95" + "41c07de2ab4f6890b1e3d5a7c9f024"
        tag = "<script data-cf-beacon='{\"version\": \"2024.11.0\", \"token\": \"" + site + "\"}'></script>"
        d = self.transcripts(json.dumps({"t": tag}), json.dumps({"t": "beacon token: " + site}))
        self.assertEqual(cr.scan_secrets(d), [])
        d = self.transcripts(json.dumps({"t": tag + " password=" + PW}))
        self.assertEqual(len(cr.scan_secrets(d)), 1, "only the beacon ID itself is skipped")

    def test_scans_saved_tool_output_too(self):
        d = self.transcripts('{"t":"hello"}')
        out = d / "sess" / "tool-results" / "out.txt"
        out.parent.mkdir(parents=True)
        out.write_text("line\nGH " + GH + "\n")
        self.assertEqual([(h.file, h.line) for h in cr.scan_secrets(d)], [("sess/tool-results/out.txt", 2)])


class TestStoredData(FakeHome):
    """Prompt history, file copies and pastes that Claude Code keeps outside the transcripts."""

    def setUp(self):
        super().setUp()
        self.history = cr.CLAUDE_DIR / "history.jsonl"
        self.history.write_text('{"display":"old ' + GH + '"}\n')
        self.history.chmod(0o600)
        self.fh = cr.CLAUDE_DIR / "file-history" / "s1"
        self.fh.mkdir(parents=True)
        (self.fh / "a@v1").write_text("clean\n")

    def stores(self, **kw):
        return {Path(i.key).name: i for i in cr.scan_sessions({}, kw.get("secret_scan", True)) if i.kind == "store"}

    def test_lists_what_exists(self):
        got = self.stores()
        self.assertEqual(sorted(got), ["file-history", "history.jsonl"])
        self.assertTrue(got["history.jsonl"].risky)
        self.assertIn("SECRETS:1", got["history.jsonl"].badge)
        self.assertFalse(got["file-history"].risky)
        self.assertFalse(any(i.selected or i.stale for i in got.values()))
        self.assertFalse(any(GH in line for line in got["history.jsonl"].detail))
        self.assertFalse(self.stores(secret_scan=False)["history.jsonl"].risky)

    def test_summary_says_with_secrets(self):
        cats = cr.scan_all([self.home])
        self.assertEqual(cr.summarize(cats), "Session transcripts: 1 with secrets")

    def test_restore_joins_history_written_since(self):
        old = self.history.read_text()
        cr.apply_plan(list(self.stores().values()))
        self.assertFalse(self.history.exists())
        self.history.write_text('{"display":"new"}\n')
        self.history.chmod(0o600)
        with contextlib.redirect_stdout(io.StringIO()):
            cr.restore(self.latest_quarantine(), dry_run=True)
        self.assertEqual(self.history.read_text(), '{"display":"new"}\n')
        self.restore_latest()
        self.assertEqual(self.history.read_text(), old + '{"display":"new"}\n')
        self.assertEqual(mode(self.history), 0o600)
        self.restore_latest()       # a second restore must not duplicate anything
        self.assertEqual(self.history.read_text(), old + '{"display":"new"}\n')

    def test_restore_merges_folders_without_overwriting(self):
        cr.apply_plan(list(self.stores().values()))
        self.fh.mkdir(parents=True)
        (self.fh / "a@v1").write_text("newer\n")
        q = next((self.latest_quarantine() / "stored").glob("*file-history"))
        (q / "s1" / "b@v1").write_text("b\n")
        (q / "s2").mkdir()
        (q / "s2" / "c@v1").write_text("c\n")
        self.restore_latest()
        self.assertEqual((self.fh / "a@v1").read_text(), "newer\n")
        self.assertEqual((self.fh / "b@v1").read_text(), "b\n")
        self.assertEqual((self.fh.parent / "s2" / "c@v1").read_text(), "c\n")
        self.assertEqual((q / "s1" / "a@v1").read_text(), "clean\n", "the clashing old copy stays in quarantine")


class TestMcpJson(FakeHome):
    def mcp_item(self, cj=None):
        items = [i for i in cr.scan_settings([self.home], cj) if i.key.endswith(".mcp.json")]
        return items[0] if items else None

    def servers(self, **extra):
        self.write("app/.mcp.json", {"mcpServers": {"db": {"command": "npx", "args": ["--key", GH], **extra},
                                                    "web": {"url": "https://x.example/mcp?k=" + PW}}})

    def test_unapproved_servers_are_listed_but_not_risky(self):
        self.write("app/.mcp.json", {"mcpServers": {"db": {"command": "npx"}}})
        it = self.mcp_item()
        self.assertFalse(it.risky)
        self.assertIn("mcp:1", it.badge)

    def test_approved_in_any_place_is_risky(self):
        self.write("app/.mcp.json", {"mcpServers": {"db": {"command": "npx"}}})
        proj = str(self.home / "app")
        one = {"enabledMcpjsonServers": ["db"]}
        self.assertTrue(self.mcp_item({"projects": {proj: one}}).risky)
        for rel in ("app/.claude/settings.local.json", ".claude/settings.json"):
            for data in (one, {"enableAllProjectMcpServers": True}):
                with self.subTest(rel=rel, data=data):
                    p = self.write(rel, data)
                    self.assertTrue(self.mcp_item().risky)
                    p.write_text(json.dumps({**data, "disabledMcpjsonServers": ["db"]}))
                    self.assertFalse(self.mcp_item().risky)
                    p.unlink()

    def test_secrets_inside_are_risky_and_never_printed(self):
        self.servers()
        it = self.mcp_item()
        self.assertTrue(it.risky)
        self.assertIn("SECRETS:", it.badge)
        text = "\n".join(it.detail)
        self.assertNotIn(GH, text)
        self.assertNotIn(PW, text)
        self.assertIn("x.example", text)

    def test_odd_and_empty_files(self):
        self.write("app/.mcp.json", {"mcpServers": {}})
        self.assertIsNone(self.mcp_item())
        self.write("app/.mcp.json", {"mcpServers": {"a": 1, "b": None}})
        self.assertIsNotNone(self.mcp_item())
        (self.home / "app/.mcp.json").write_text("{")
        self.assertTrue(self.mcp_item().risky)

    def test_control_characters_from_a_cloned_repo_are_not_printed(self):
        self.write("app/.mcp.json", {"mcpServers": {"x\x1b[2J": {"command": "\x1b]0;hi\x07"}}})
        self.assertNotRegex("\n".join(self.mcp_item().detail).replace("\n", ""), r"[\x00-\x1f]")

    def test_hostile_file_does_not_stop_the_audit(self):
        self.write("good/.mcp.json", {"mcpServers": {"db": {"command": "npx"}}})
        bad = self.write("bad/.mcp.json", {})
        for text in ("[" * 200000, '{"mcpServers":' * 100000, "\x00\xff", "9" * 10000):
            with self.subTest(text=text[:15]):
                bad.write_text(text)
                items = {Path(i.key).parent.name: i for i in cr.scan_settings([self.home])}
                self.assertEqual(sorted(items), ["bad", "good"])
                self.assertTrue(items["bad"].risky)

    def test_a_file_that_cannot_be_checked_is_reported(self):
        self.write("a/.mcp.json", {"mcpServers": {"db": {"command": "npx"}}})
        self.write("b/.claude/settings.json", {})
        real, cr.mcp_json_item = cr.mcp_json_item, lambda *a: 1 / 0
        try:
            items = {Path(i.key).name: i for i in cr.scan_settings([self.home])}
        finally:
            cr.mcp_json_item = real
        self.assertTrue(items[".mcp.json"].risky)
        self.assertIn("could not be checked", "\n".join(items[".mcp.json"].detail))
        self.assertIn("settings.json", items)

    def test_report_prints_names_that_are_not_valid_text(self):
        self.write("app/.claude/settings.json", {"enabledMcpjsonServers": ["a\ud800\u202eb"]})
        (self.home / "app/.mcp.json").write_text('{"mcpServers":{"a\\ud800\\u202eb":{"command":"x"}}}')
        env = dict(os.environ, CLAUDE_REVOKE_HOME=str(self.home), PYTHONDONTWRITEBYTECODE="1")
        r = subprocess.run([sys.executable, str(SCRIPT), "--report"], env=env, capture_output=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(b"MCP server a??b: x", r.stdout)

    def test_paths_with_escape_codes_are_cleaned_in_all_output(self):
        p = self.write("ev\x1b]0;x\x07il/.mcp.json", {"mcpServers": {"db": {"command": "npx"}}})
        log = cr.apply_plan([self.mcp_item()])
        self.assertFalse(p.exists())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cr.restore(self.latest_quarantine(), dry_run=True)
            cr.restore(self.latest_quarantine())
            cr.restore(self.latest_quarantine())
        self.assertTrue(p.exists())
        self.assertNotIn("\x1b", "".join(log) + out.getvalue())

    def test_round_trip(self):
        self.servers()
        p = self.home / "app/.mcp.json"
        before = p.read_text()
        cr.apply_plan([self.mcp_item()])
        self.assertFalse(p.exists())
        self.restore_latest()
        self.assertEqual(p.read_text(), before)


class TestMoreSettings(FakeHome):
    DATA = {
        "autoMode": {"allow": ["$defaults", "Deploying is fine"], "soft_deny": ["$defaults", "No terraform"]},
        "sandbox": {"enabled": True, "excludedCommands": ["docker *"],
                    "network": {"allowAllUnixSockets": True, "allowedDomains": ["github.com"]}},
        "enabledPlugins": {"on.x@m": True, "off@m": False},
        "statusLine": {"type": "command", "command": "~/bin/line.sh"},
        "apiKeyHelper": "/bin/key",
        "enableAllProjectMcpServers": True,
    }

    def items(self):
        return {".".join(i.path): i for i in cr.scan_global({}) if i.kind == "gkey"}

    def test_global_items(self):
        self.write(".claude/settings.json", self.DATA)
        got = self.items()
        self.assertEqual({k for k, i in got.items() if i.risky},
                         {"autoMode.allow", "sandbox.excludedCommands", "sandbox.network.allowAllUnixSockets",
                          "enableAllProjectMcpServers"})
        self.assertEqual({k for k, i in got.items() if not i.risky},
                         {"enabledPlugins.on.x@m", "statusLine", "apiKeyHelper"})
        self.assertFalse(any(i.selected for i in got.values()))

    def test_harmless_values_are_not_listed(self):
        self.write(".claude/settings.json", {
            "autoMode": {"allow": ["$defaults"]}, "enableAllProjectMcpServers": False, "statusLine": None,
            "sandbox": {"excludedCommands": [], "network": {"allowAllUnixSockets": False}}, "enabledPlugins": [1]})
        self.assertEqual(self.items(), {})

    def test_apply_and_restore(self):
        self.write(".claude/settings.json", self.DATA, perms=0o600)
        cr.apply_plan(list(self.items().values()))
        left = cr.load_json(cr.GLOBAL_SETTINGS)
        self.assertEqual(left["autoMode"], {"soft_deny": ["$defaults", "No terraform"]})
        self.assertEqual(left["sandbox"], {"enabled": True, "network": {"allowedDomains": ["github.com"]}})
        self.assertEqual(left["enabledPlugins"], {"off@m": False})
        self.assertNotIn("statusLine", left)
        self.restore_latest()
        self.assertEqual(cr.load_json(cr.GLOBAL_SETTINGS), self.DATA)

    def test_project_files_name_the_same_risks(self):
        risks = "\n".join(cr.analyze_settings(self.DATA)[0])
        for word in ("docker *", "allowAllUnixSockets", "on.x@m", "~/bin/line.sh", "/bin/key"):
            self.assertIn(word, risks)
        self.assertNotIn("off@m", risks)
        self.assertNotIn("Deploying", risks)    # Claude Code ignores autoMode in project files

    def test_local_settings_in_the_global_folder_are_listed(self):
        self.write(".claude/settings.json", {})
        self.write(".claude/settings.local.json", {"permissions": {"allow": ["Bash(*)"]}})
        self.assertEqual(self.settings_keys(), [".claude/settings.local.json"])
        it, = cr.scan_settings([self.home])
        self.assertTrue(it.risky)
        self.assertTrue(any("home folder" in d for d in it.detail), it.detail)


class TestInvalidClaudeJson(FakeHome):
    def test_scan_warns_and_apply_refuses(self):
        cr.CLAUDE_JSON.write_text("{oops")
        it, = cr.scan_all([self.home])[0].items
        self.assertTrue(it.risky)
        self.assertIn("INVALID JSON", it.badge)
        log = cr.apply_plan([it])
        self.assertTrue(any(l.startswith("FAIL") for l in log), log)
        self.assertEqual(cr.CLAUDE_JSON.read_text(), "{oops")


class TestPauseFlag(FakeHome):
    """--pause keeps a launcher-opened terminal window open until Enter is pressed."""

    def run_cli(self, *args):
        env = dict(os.environ, CLAUDE_REVOKE_HOME=str(self.home), PYTHONDONTWRITEBYTECODE="1")
        return subprocess.run([sys.executable, str(SCRIPT), *args], input="\n", env=env,
                              capture_output=True, text=True, timeout=60)

    def test_pause_waits_for_enter_after_report(self):
        r = self.run_cli("--report", "--no-secret-scan", "--pause")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Press Enter", r.stdout)

    def test_no_pause_by_default(self):
        r = self.run_cli("--report", "--no-secret-scan")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("Press Enter", r.stdout + r.stderr)

    def test_pause_also_waits_after_an_error(self):
        r = self.run_cli("--restore", str(self.home / "nope"), "--pause")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("No manifest.json", r.stderr)
        self.assertIn("Press Enter", r.stdout)

    def test_launcher_entry_uses_pause(self):
        exec_line = [l for l in DESKTOP.read_text().splitlines() if l.startswith("Exec=")][0]
        self.assertIn("--pause", exec_line)


class TestVersion(unittest.TestCase):
    def test_version_flag(self):
        r = subprocess.run([sys.executable, str(SCRIPT), "--version"],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), f"claude-revoke {cr.__version__}")

    def test_changelog_top_entry_matches_version(self):
        heads = [l for l in (ROOT / "CHANGELOG.md").read_text().splitlines() if l.startswith("## ")]
        released = f"## {cr.__version__} - "
        self.assertTrue(heads[0] == "## Unreleased" or heads[0].startswith(released), heads[0])
        self.assertTrue(any(h.startswith(released) for h in heads), heads)
        self.assertEqual(heads.count("## Unreleased"), 1 if heads[0] == "## Unreleased" else 0)


class TestSummarize(unittest.TestCase):
    def item(self, kind="trust", **kw):
        return cr.Item(kind, "/x", "/x", **kw)

    def test_nothing_to_report(self):
        cats = [cr.Category("Trusted projects", "", [self.item()]),
                cr.Category("Global settings", "", [])]
        self.assertIsNone(cr.summarize(cats))

    def test_counts_stale_and_risky_per_category(self):
        cats = [cr.Category("Trusted projects", "",
                            [self.item(stale=True), self.item(stale=True), self.item(risky=True)]),
                cr.Category("Session transcripts", "",
                            [self.item("session", risky=True, badge="1.2K  2026-10-10  SECRETS:3")]),
                cr.Category("Project settings files", "", [self.item("settings")])]
        self.assertEqual(cr.summarize(cats),
                         "Trusted projects: 2 stale, 1 risky; Session transcripts: 1 with secrets")

    def test_an_item_that_is_stale_and_risky_counts_once(self):
        cats = [cr.Category("Trusted projects", "", [self.item(stale=True, risky=True)])]
        self.assertEqual(cr.summarize(cats), "Trusted projects: 1 stale")


class TestNotifyFlag(FakeHome):
    """--notify is what the systemd timer runs: scan, one summary line, desktop notification."""

    def run_notify(self, with_notify_send=True):
        bindir = self.home / "bin"
        bindir.mkdir(exist_ok=True)
        log = self.home / "notify.log"
        if with_notify_send:
            stub = bindir / "notify-send"
            stub.write_text('#!/bin/sh\nprintf \'%s\\n\' "$@" >> "$NOTIFY_LOG"\n')
            stub.chmod(0o755)
        env = dict(os.environ, CLAUDE_REVOKE_HOME=str(self.home), PYTHONDONTWRITEBYTECODE="1",
                   PATH=str(bindir), NOTIFY_LOG=str(log),
                   XDG_STATE_HOME=str(self.home / ".local/state"))
        r = subprocess.run([sys.executable, str(SCRIPT), "--notify", "--no-secret-scan"], env=env,
                           capture_output=True, text=True, timeout=60)
        return r, (log.read_text() if log.exists() else "")

    def test_notifies_once_per_change(self):
        self.write(".claude.json", {"projects": {"/gone/app": {}}})
        _, first = self.run_notify()
        self.assertIn("1 stale", first)
        r, second = self.run_notify()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(second, first)                       # no new popup for the same situation
        self.assertIn("unchanged", r.stdout)
        self.assertTrue((self.home / ".local/state/claude-revoke/last-notified").is_file())
        self.write(".claude.json", {"projects": {"/gone/app": {}, "/gone/other": {}}})
        _, third = self.run_notify()
        self.assertIn("2 stale", third)

    def test_notifies_again_after_things_were_clean(self):
        self.write(".claude.json", {"projects": {"/gone/app": {}}})
        self.run_notify()
        cr.CLAUDE_JSON.unlink()
        self.run_notify()                                      # clean run, resets the memory
        self.write(".claude.json", {"projects": {"/gone/app": {}}})
        _, sent = self.run_notify()
        self.assertEqual(sent.count("--app-name=claude-revoke"), 2)

    def test_notifies_when_something_is_stale(self):
        self.write(".claude.json", {"projects": {"/gone/app": {}}})
        r, sent = self.run_notify()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Trusted projects: 1 stale", r.stdout)
        self.assertIn("--app-name=claude-revoke", sent)
        self.assertIn("Trusted projects: 1 stale", sent)
        self.assertIn("Run claude-revoke to review", sent)

    def test_quiet_when_nothing_found(self):
        r, sent = self.run_notify()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("nothing stale or risky", r.stdout)
        self.assertEqual(sent, "")

    def test_still_exits_zero_without_notify_send(self):
        self.write(".claude.json", {"projects": {"/gone/app": {}}})
        r, sent = self.run_notify(with_notify_send=False)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("libnotify", r.stderr)
        self.assertEqual(sent, "")


class TestScheduleFlag(FakeHome):
    """--schedule weekly|daily|off drives the systemd user timer through systemctl."""

    def run_schedule(self, choice, with_systemctl=True, fail=False, extra=(), config_home=None):
        bindir = self.home / "bin"
        bindir.mkdir(exist_ok=True)
        log = self.home / "systemctl.log"
        if with_systemctl:
            stub = bindir / "systemctl"
            stub.write_text('#!/bin/sh\necho "$*" >> "$SYSTEMCTL_LOG"\n[ -z "$SYSTEMCTL_FAIL" ] || exit 1\n')
            stub.chmod(0o755)
        env = dict(os.environ, CLAUDE_REVOKE_HOME=str(self.home), PYTHONDONTWRITEBYTECODE="1",
                   PATH=str(bindir), SYSTEMCTL_LOG=str(log), SYSTEMCTL_FAIL="1" if fail else "",
                   XDG_CONFIG_HOME=str(config_home or self.home / ".config"))
        r = subprocess.run([sys.executable, str(SCRIPT), *extra, "--schedule", choice], env=env,
                           capture_output=True, text=True, timeout=60)
        calls = log.read_text().splitlines() if log.exists() else []
        return r, calls

    def dropin(self, config_home=None):
        return (config_home or self.home / ".config") / "systemd/user/claude-revoke-audit.timer.d/schedule.conf"

    def test_respects_xdg_config_home(self):
        cfg = self.home / "cfg"
        r, _ = self.run_schedule("daily", config_home=cfg)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(self.dropin(cfg).is_file())
        self.assertFalse(self.dropin().exists())

    def test_enable_failure_leaves_nothing_behind_and_explains(self):
        r, calls = self.run_schedule("weekly", fail=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(self.dropin().exists())
        self.assertIn("systemd user session", r.stderr)
        self.assertEqual(calls, ["--user daemon-reload"])

    def test_off_failure_explains(self):
        r, _ = self.run_schedule("off", fail=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("systemd user session", r.stderr)

    def test_dry_run_changes_nothing(self):
        r, calls = self.run_schedule("daily", extra=("--dry-run",))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(self.dropin().exists())
        self.assertEqual(calls, [])
        self.assertIn("would", r.stdout)

    def test_mentions_that_scan_options_are_not_carried_over(self):
        r, _ = self.run_schedule("weekly", extra=("--no-secret-scan",))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("default options", r.stderr)

    def test_daily_writes_dropin_and_enables_timer(self):
        r, calls = self.run_schedule("daily")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.dropin().read_text(), "[Timer]\nOnCalendar=\nOnCalendar=daily\n")
        self.assertEqual(calls, ["--user daemon-reload", "--user enable --now claude-revoke-audit.timer"])
        self.assertIn("daily", r.stdout)

    def test_weekly_overrides_an_earlier_choice(self):
        self.run_schedule("daily")
        r, _ = self.run_schedule("weekly")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("OnCalendar=weekly", self.dropin().read_text())

    def test_off_disables_timer(self):
        r, calls = self.run_schedule("off")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(calls, ["--user disable --now claude-revoke-audit.timer"])
        self.assertIn("off", r.stdout)

    def test_rejects_other_values(self):
        r, calls = self.run_schedule("hourly")
        self.assertEqual(r.returncode, 2)
        self.assertEqual(calls, [])

    def test_fails_clearly_without_systemctl(self):
        r, calls = self.run_schedule("weekly", with_systemctl=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("systemctl", r.stderr)
        self.assertFalse(self.dropin().exists())


if __name__ == "__main__":
    unittest.main()
