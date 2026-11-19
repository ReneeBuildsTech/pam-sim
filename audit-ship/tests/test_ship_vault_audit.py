"""Fixture tests for ship_vault_audit.py.

Run from anywhere:
    python3 -m unittest discover -s audit-ship/tests -v

All data is synthetic. kubectl and aws are never called: every test injects a
fake runner. The real denylist is never read: the denylist path comes from a
temporary file through the PAM_AUDIT_SHIP_DENYLIST environment override.
"""

import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import ship_vault_audit as sva  # noqa: E402

FIX = os.path.join(HERE, "fixtures")
FAKE_ENTRY = "zz-fake-denied-entry-zz"


def fixture_lines(name):
    with open(os.path.join(FIX, name), encoding="utf-8") as fh:
        return fh.read().splitlines(keepends=True)


def fixture_text(name):
    return "".join(fixture_lines(name))


class Harness:
    """Temp dirs plus a fake runner standing in for kubectl and aws."""

    def __init__(self, testcase):
        self.tmp = tempfile.mkdtemp(prefix="audit-ship-test-")
        testcase.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.state_dir = os.path.join(self.tmp, "state")
        self.denylist = os.path.join(self.tmp, "denylist.txt")
        with open(self.denylist, "w", encoding="utf-8") as fh:
            fh.write("# fake denylist for tests\n\n%s\nanother-fake-word\n" % FAKE_ENTRY)
        self.pod_state = ("2031-03-14T09:00:00Z", 0)
        self.current = ""
        self.previous = None  # None means no previous container
        self.calls = []
        self.bucket = {}  # key -> bytes, what the fake "aws s3 cp" received
        self.fail_cp = False

    # -- fake runner -------------------------------------------------------
    def runner(self, cmd, timeout=300):
        self.calls.append(list(cmd))
        tool = cmd[0]
        if tool == "kubectl":
            if "get" in cmd:
                return sva.Result(0, "%s\t%d\n" % self.pod_state, "")
            if "logs" in cmd:
                if "--previous" in cmd:
                    if self.previous is None:
                        return sva.Result(1, "", "no previous container")
                    return sva.Result(0, self.previous, "")
                return sva.Result(0, self.current, "")
        if tool == "aws":
            if cmd[1:3] == ["glue", "get-table"]:
                return sva.Result(0, "s3://fake-bucket/\n", "")
            if cmd[1:3] == ["s3", "cp"]:
                if self.fail_cp:
                    return sva.Result(1, "", "simulated failure")
                src, dest = cmd[-2], cmd[-1]
                assert dest.startswith("s3://fake-bucket/")
                with open(src, "rb") as fh:
                    self.bucket[dest[len("s3://fake-bucket/"):]] = fh.read()
                return sva.Result(0, "", "")
        raise AssertionError("unexpected command: %r" % (cmd,))

    # -- helpers -----------------------------------------------------------
    def run(self, extra=None, go=True, denylist=None):
        env = {"PAM_AUDIT_SHIP_DENYLIST": denylist or self.denylist}
        if go:
            env["GO"] = "1"
        out, err = io.StringIO(), io.StringIO()
        argv = ["--state-dir", self.state_dir] + (extra or [])
        code = sva.main(argv, runner=self.runner, env=env, stdout=out, stderr=err)
        return code, out.getvalue(), err.getvalue()

    def tools_called(self):
        return [c[0] for c in self.calls]

    def aws_calls(self):
        return [c for c in self.calls if c[0] == "aws"]

    def checkpoint_path(self):
        return os.path.join(self.state_dir, "checkpoint.json")

    def staged_files(self):
        found = []
        for root, _d, files in os.walk(os.path.join(self.state_dir, "staging")):
            found += [os.path.join(root, f) for f in files]
        return found

    def shipped_ids(self):
        """Request ids of every event in the fake bucket, in key order."""
        ids = []
        for key in sorted(self.bucket):
            for line in self.bucket[key].decode().splitlines():
                ids.append(json.loads(line)["request"]["id"] if "request" in json.loads(line) else "auth-only")
        return ids

    def shipped_lines(self):
        lines = []
        for key in sorted(self.bucket):
            lines += self.bucket[key].decode().splitlines()
        return lines


class FilterTests(unittest.TestCase):
    def test_only_audit_lines_are_kept(self):
        events, stats = sva.filter_audit_lines(fixture_lines("current_full.txt"))
        self.assertEqual(stats["lines"], 12)
        self.assertEqual(stats["kept"], 6)
        self.assertEqual(stats["dropped_not_json"], 2)
        self.assertEqual(stats["dropped_malformed_json"], 1)
        self.assertEqual(stats["dropped_not_audit"], 3)
        self.assertEqual(len(events), 6)
        for ev in events:
            obj = json.loads(ev.line)
            self.assertIn(obj["type"], ("request", "response"))
            self.assertTrue("request" in obj or "auth" in obj)

    def test_time_parsing_handles_trimmed_zeros_and_offsets(self):
        a = sva.parse_time_ns("2031-03-15T00:00:03.25Z")
        b = sva.parse_time_ns("2031-03-15T00:00:03.250000000Z")
        c = sva.parse_time_ns("2031-03-15T01:00:03.25+01:00")
        self.assertEqual(a, b)
        self.assertEqual(a, c)
        self.assertIsNone(sva.parse_time_ns("not a time"))
        self.assertIsNone(sva.parse_time_ns(None))


class ClusterRunTests(unittest.TestCase):
    def test_dry_run_stages_but_touches_nothing_else(self):
        h = Harness(self)
        h.current = fixture_text("current_full.txt")
        code, out, _err = h.run(go=False)
        self.assertEqual(code, 0)
        self.assertEqual(h.aws_calls(), [])
        self.assertFalse(os.path.exists(h.checkpoint_path()))
        self.assertEqual(len(h.staged_files()), 2)
        self.assertIn("s3://<bucket>/source=pam-sim/year=2031/month=03/day=14/", out)
        self.assertNotIn("fake-bucket", out)

    def test_two_utc_days_make_separate_deterministic_objects(self):
        h = Harness(self)
        h.current = fixture_text("current_full.txt")
        code, _o, _e = h.run()
        self.assertEqual(code, 0)
        keys = sorted(h.bucket)
        self.assertEqual(len(keys), 2)
        self.assertTrue(keys[0].startswith("source=pam-sim/year=2031/month=03/day=14/vault-audit-20310314T235958.100000000Z-20310314T235958.200000000Z"))
        self.assertTrue(keys[1].startswith("source=pam-sim/year=2031/month=03/day=15/vault-audit-20310315T000001.500000000Z-20310315T000003.250000000Z"))
        self.assertEqual(h.staged_files(), [])  # cleaned after a successful upload

    def test_checkpoint_prevents_duplicates_across_two_runs(self):
        h = Harness(self)
        h.current = fixture_text("current_full.txt")
        self.assertEqual(h.run()[0], 0)
        first = dict(h.bucket)
        uploads_after_first = len(h.aws_calls())
        self.assertEqual(h.run()[0], 0)
        self.assertEqual(h.bucket, first)
        self.assertEqual(len(h.aws_calls()), uploads_after_first)  # no new aws calls
        self.assertEqual(len(h.shipped_lines()), 6)
        self.assertEqual(len(set(h.shipped_lines())), 6)

    def test_tie_on_checkpoint_timestamp_neither_dropped_nor_duplicated(self):
        h = Harness(self)
        lines = fixture_lines("current_full.txt")
        tie_a = next(i for i, l in enumerate(lines) if "fake-app-tie-a" in l)
        tie_b = next(i for i, l in enumerate(lines) if "fake-app-tie-b" in l)
        self.assertEqual(tie_b, tie_a + 1)
        t_a = json.loads(lines[tie_a])["time"]
        t_b = json.loads(lines[tie_b])["time"]
        self.assertEqual(t_a, t_b)
        # Run 1 sees the log only up to and including tie A.
        h.current = "".join(lines[: tie_a + 1])
        self.assertEqual(h.run()[0], 0)
        self.assertEqual(len(h.shipped_lines()), 4)
        # Run 2 sees tie B and the final event as well.
        h.current = "".join(lines)
        self.assertEqual(h.run()[0], 0)
        shipped = h.shipped_lines()
        self.assertEqual(len(shipped), 6)
        self.assertEqual(len(set(shipped)), 6)  # no duplicates
        self.assertTrue(any("fake-app-tie-a" in l for l in shipped))
        self.assertTrue(any("fake-app-tie-b" in l for l in shipped))  # not dropped
        with open(h.checkpoint_path()) as fh:
            cp = json.load(fh)
        self.assertEqual(cp["last_event_time"], "2031-03-15T00:00:03.250000000Z")
        self.assertEqual(len(cp["tie_hashes"]), 1)

    def test_tie_hash_set_grows_when_checkpoint_time_repeats(self):
        h = Harness(self)
        lines = fixture_lines("current_full.txt")
        tie_a = next(i for i, l in enumerate(lines) if "fake-app-tie-a" in l)
        h.current = "".join(lines[: tie_a + 1])
        h.run()
        with open(h.checkpoint_path()) as fh:
            self.assertEqual(len(json.load(fh)["tie_hashes"]), 1)
        h.current = "".join(lines[: tie_a + 2])  # adds tie B at the same time
        h.run()
        with open(h.checkpoint_path()) as fh:
            self.assertEqual(len(json.load(fh)["tie_hashes"]), 2)
        h.run()  # nothing new now
        self.assertEqual(len(h.shipped_lines()), 5)

    def test_restart_reads_previous_then_current_without_gaps_or_duplicates(self):
        h = Harness(self)
        prev_lines = fixture_lines("restart_previous.txt")
        # Before the restart: container S1 had logged only the first two events.
        h.pod_state = ("2031-04-01T07:00:00Z", 0)
        h.current = "".join(prev_lines[:3])  # server line + 2 audit events
        self.assertEqual(h.run()[0], 0)
        self.assertEqual(h.shipped_ids(), ["fake-restart-001", "fake-restart-002"])
        self.assertNotIn("--previous", [a for c in h.calls for a in c])
        # Restart: the old container's full log is now "previous".
        h.pod_state = ("2031-04-01T09:00:00Z", 1)
        h.previous = fixture_text("restart_previous.txt")
        h.current = fixture_text("restart_current.txt")
        h.calls.clear()
        self.assertEqual(h.run()[0], 0)
        log_calls = [c for c in h.calls if c[0] == "kubectl" and "logs" in c]
        self.assertEqual(len(log_calls), 2)
        self.assertIn("--previous", log_calls[0])  # previous first
        self.assertNotIn("--previous", log_calls[1])  # then current
        self.assertEqual(h.shipped_ids(), ["fake-restart-%03d" % i for i in range(1, 7)])
        self.assertEqual(len(set(h.shipped_lines())), 6)
        # Same pod state again: no --previous read, nothing new.
        h.calls.clear()
        self.assertEqual(h.run()[0], 0)
        self.assertFalse(any("--previous" in c for c in h.calls))
        self.assertEqual(len(h.shipped_lines()), 6)

    def test_restart_with_no_new_events_still_records_pod_state(self):
        h = Harness(self)
        h.pod_state = ("2031-04-01T07:00:00Z", 0)
        h.current = fixture_text("restart_previous.txt")
        h.run()
        h.pod_state = ("2031-04-01T09:00:00Z", 1)
        h.previous = fixture_text("restart_previous.txt")
        h.current = "2031-04-01T09:00:00.000Z [INFO]  core: fake new container start\n"
        before = dict(h.bucket)
        self.assertEqual(h.run()[0], 0)
        self.assertEqual(h.bucket, before)
        with open(h.checkpoint_path()) as fh:
            cp = json.load(fh)
        self.assertEqual((cp["started_at"], cp["restart_count"]), h.pod_state)

    def test_no_new_events_writes_nothing(self):
        h = Harness(self)
        h.current = "2031-03-14T10:00:00.000Z [INFO]  core: only server noise\n" \
                    '{"@level":"info","@message":"json server line"}\n'
        code, _o, _e = h.run()
        self.assertEqual(code, 0)
        self.assertEqual(h.staged_files(), [])
        self.assertEqual(h.aws_calls(), [])
        self.assertEqual(h.bucket, {})
        self.assertFalse(os.path.exists(h.checkpoint_path()))
        # Also after a real shipment: a rerun on the same log writes nothing.
        h.current = fixture_text("current_full.txt")
        h.run()
        h.calls.clear()
        self.assertEqual(h.run()[0], 0)
        self.assertEqual(h.staged_files(), [])
        self.assertEqual(h.aws_calls(), [])

    def test_failed_upload_leaves_checkpoint_untouched_and_exits_nonzero(self):
        h = Harness(self)
        h.current = fixture_text("current_full.txt")
        h.fail_cp = True
        code, _o, _e = h.run()
        self.assertNotEqual(code, 0)
        self.assertFalse(os.path.exists(h.checkpoint_path()))
        h.fail_cp = False
        self.assertEqual(h.run()[0], 0)  # retry ships everything exactly once
        self.assertEqual(len(h.shipped_lines()), 6)

    def test_logs_never_contain_event_payloads(self):
        h = Harness(self)
        h.current = fixture_text("current_full.txt")
        _c, out, err = h.run()
        for text in (out, err):
            self.assertNotIn("fake-req-", text)
            self.assertNotIn("fake-user", text)


class DenylistTests(unittest.TestCase):
    def planted_log(self):
        text = fixture_text("current_full.txt")
        return text.replace("secret/data/fake-app-tie-b",
                            "secret/data/" + FAKE_ENTRY.upper())  # case differs on purpose

    def test_denylist_hit_blocks_upload_and_reports_numbers_only(self):
        h = Harness(self)
        h.current = self.planted_log()
        code, out, err = h.run()
        self.assertEqual(code, sva.EXIT_DENYLIST)
        self.assertNotEqual(code, 0)
        self.assertEqual(h.aws_calls(), [])
        self.assertEqual(h.bucket, {})
        self.assertFalse(os.path.exists(h.checkpoint_path()))
        self.assertIn("entry 3: 1", out)  # entry number = physical line in the file
        for text in (out, err):
            self.assertNotIn(FAKE_ENTRY, text.lower())

    def test_denylist_hit_also_fails_a_dry_run(self):
        h = Harness(self)
        h.current = self.planted_log()
        code, _o, _e = h.run(go=False)
        self.assertEqual(code, sva.EXIT_DENYLIST)

    def test_clean_data_passes_the_scan(self):
        h = Harness(self)
        h.current = fixture_text("current_full.txt")
        code, out, _e = h.run()
        self.assertEqual(code, 0)
        self.assertIn("denylist hits: none", out)

    def test_missing_denylist_refuses(self):
        h = Harness(self)
        h.current = fixture_text("current_full.txt")
        code, _o, _e = h.run(denylist=os.path.join(h.tmp, "does-not-exist.txt"))
        self.assertNotEqual(code, 0)
        self.assertEqual(h.aws_calls(), [])

    def test_twelve_digit_sequences_are_counted(self):
        h = Harness(self)
        twelve = "7" * 12  # built at run time; no 12-digit literal in the file
        h.current = fixture_text("current_full.txt").replace(
            "fake-req-003", "fake-req-" + twelve, 1)
        code, out, _e = h.run(go=False)
        self.assertEqual(code, 0)
        self.assertIn("12-digit sequences in staged files: 1", out)
        self.assertNotIn(twelve, out)


class FileModeTests(unittest.TestCase):
    def test_file_mode_does_not_use_kubectl_or_checkpoint(self):
        h = Harness(self)
        src = os.path.join(h.tmp, "source.txt")
        shutil.copy(os.path.join(FIX, "current_full.txt"), src)
        with open(src, "rb") as fh:
            before = fh.read()
        code, out, _e = h.run(extra=["--source", "file", src])
        self.assertEqual(code, 0)
        self.assertNotIn("kubectl", h.tools_called())
        self.assertFalse(os.path.exists(h.checkpoint_path()))
        self.assertEqual(len(h.bucket), 2)
        with open(src, "rb") as fh:
            self.assertEqual(fh.read(), before)  # source untouched
        # Rerun is idempotent: same keys, same bytes.
        first = dict(h.bucket)
        h.run(extra=["--source", "file", src])
        self.assertEqual(h.bucket, first)

    def test_bad_source_arguments_fail(self):
        h = Harness(self)
        with contextlib.redirect_stderr(io.StringIO()):  # argparse usage text
            self.assertNotEqual(h.run(extra=["--source", "file"])[0], 0)
            self.assertNotEqual(h.run(extra=["--source", "bogus"])[0], 0)
        self.assertEqual(h.calls, [])


class KubectlFailureTests(unittest.TestCase):
    """kubectl failures carry the first stderr line, masked and truncated."""

    STDOUT_MARKER = "stdout-marker-must-not-appear"

    def failing(self, h, which, stderr, stdout=None):
        """Wrap the harness runner so one kind of kubectl call fails."""
        stdout = self.STDOUT_MARKER if stdout is None else stdout

        def runner(cmd, timeout=300):
            h.calls.append(list(cmd))
            if cmd[0] == "kubectl":
                is_get = "get" in cmd
                is_prev = "logs" in cmd and "--previous" in cmd
                is_cur = "logs" in cmd and "--previous" not in cmd
                if (which == "get" and is_get) or (which == "previous" and is_prev) \
                        or (which == "current" and is_cur):
                    return sva.Result(1, stdout, stderr)
            return h.runner_ok(cmd, timeout)

        h.runner_ok = h.runner
        h.runner = runner
        return runner

    def run_failing(self, which, stderr, stdout=None):
        h = Harness(self)
        h.current = fixture_text("current_full.txt")
        h.previous = fixture_text("restart_previous.txt")
        h.pod_state = ("2031-04-01T09:00:00Z", 1)  # restartCount 1 so --previous is read
        self.failing(h, which, stderr, stdout)
        code, out, err = h.run()
        return h, code, out, err

    def message_for(self, which, stderr, stdout=None):
        """The ShipError text raised by the failing call, without main()."""
        h = Harness(self)
        h.current = fixture_text("current_full.txt")
        h.previous = fixture_text("restart_previous.txt")
        h.pod_state = ("2031-04-01T09:00:00Z", 1)
        runner = self.failing(h, which, stderr, stdout)
        args = sva.parse_args(["--state-dir", h.state_dir])
        out = sva.Out(io.StringIO(), io.StringIO())
        with self.assertRaises(sva.ShipError) as cm:
            sva.collect_cluster(args, runner, None, out)
        return str(cm.exception)

    def test_only_the_first_stderr_line_is_included(self):
        stderr = "first line of the failure\nsecond-line-token\nthird-line-token\n"
        for which in ("get", "previous", "current"):
            msg = self.message_for(which, stderr)
            self.assertIn("(rc=1): first line of the failure", msg, which)
            self.assertNotIn("second-line-token", msg)
            self.assertNotIn("third-line-token", msg)
            self.assertNotIn("\n", msg)

    def test_same_through_main_and_exit_code_is_unchanged(self):
        for which in ("get", "previous", "current"):
            _h, code, _out, err = self.run_failing(which, "oops one\noops two\n")
            self.assertEqual(code, sva.EXIT_FAIL)
            self.assertIn("(rc=1): oops one", err)
            self.assertNotIn("oops two", err)

    def test_message_shapes_keep_the_existing_text(self):
        self.assertTrue(self.message_for("get", "x").startswith("kubectl get pod failed (rc=1)"))
        self.assertTrue(self.message_for("previous", "x").startswith("kubectl logs (previous) failed (rc=1)"))
        self.assertTrue(self.message_for("current", "x").startswith("kubectl logs (current) failed (rc=1)"))

    def test_empty_stderr_leaves_the_message_unchanged(self):
        self.assertEqual(self.message_for("get", ""), "kubectl get pod failed (rc=1)")
        self.assertEqual(self.message_for("current", "\n  \n"), "kubectl logs (current) failed (rc=1)")

    def test_stderr_hint_is_truncated_to_200_characters(self):
        for which in ("get", "previous", "current"):
            msg = self.message_for(which, "A" * 500 + "\nsecond line\n")
            hint = msg.split("(rc=1): ", 1)[1]
            self.assertEqual(hint, "A" * 200, which)
        exactly = self.message_for("get", "B" * 200)
        self.assertEqual(exactly.split("(rc=1): ", 1)[1], "B" * 200)
        short = self.message_for("get", "C" * 199)
        self.assertEqual(short.split("(rc=1): ", 1)[1], "C" * 199)

    def test_home_path_and_12_digit_values_are_masked(self):
        home = os.path.expanduser("~")
        twelve = "6" * 12
        stderr = "open %s/.kube/config: denied for id %s\n" % (home, twelve)
        for which in ("get", "previous", "current"):
            msg = self.message_for(which, stderr)
            self.assertNotIn(home, msg)
            self.assertNotIn(twelve, msg)
            self.assertIn("~/.kube/config", msg)
            self.assertIn("<12-digit>", msg)

    def test_masking_happens_before_truncation(self):
        # A 12-digit value straddling the cut must not leave a partial value behind.
        twelve = "7" * 12
        line = "z" * 195 + twelve
        hint = sva.stderr_hint(line)
        self.assertLessEqual(len(hint) - 2, 200)
        self.assertNotIn("7" * 5, hint)

    def test_stdout_of_a_failing_call_never_appears(self):
        for which in ("get", "previous", "current"):
            msg = self.message_for(which, "stderr only line\n")
            self.assertNotIn(self.STDOUT_MARKER, msg)
            h, code, out, err = self.run_failing(which, "stderr only line\n")
            self.assertEqual(code, sva.EXIT_FAIL)
            for text in (out, err):
                self.assertNotIn(self.STDOUT_MARKER, text)
            # and nothing was uploaded or checkpointed on failure
            self.assertEqual(h.aws_calls(), [])
            self.assertFalse(os.path.exists(h.checkpoint_path()))

    def test_stdout_is_not_used_even_when_stderr_is_empty(self):
        msg = self.message_for("get", "", stdout=self.STDOUT_MARKER)
        self.assertNotIn(self.STDOUT_MARKER, msg)


if __name__ == "__main__":
    unittest.main()
