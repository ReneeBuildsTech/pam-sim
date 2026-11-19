"""Tests for the alert rules (alert_rules.py) and their wiring in ship_vault_audit.py.

Run from anywhere:
    python3 -m unittest discover -s audit-ship/tests -v

All data is synthetic: documentation IP ranges and invented names. aws and
kubectl are never called; a fake runner stands in for both, including
"aws sns publish". Nothing here reads the real denylist or any real state.
"""

import contextlib
import io
import json
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import alert_rules as ar  # noqa: E402
import ship_vault_audit as sva  # noqa: E402
from test_ship_vault_audit import Harness, fixture_text  # noqa: E402

ALERT_FIX = os.path.join(HERE, "fixtures", "alerts")
ARN = "arn:aws:sns:us-east-1:" + "0" * 12 + ":fake-alert-topic"
NOW = 1_900_000_000  # fixed clock for the runs below
DENIED = "1 error occurred:\n\t* permission denied\n\n"
BACKEND_HASH = "hmac-sha256:" + "0" * 64   # clearly fake stand-in for Vault's hashed backend error


def alert_fixture(name):
    with open(os.path.join(ALERT_FIX, name), encoding="utf-8") as fh:
        return fh.read()


def parsed(text):
    events, _stats = sva.filter_audit_lines(text.splitlines())
    return [(e.time_ns, json.loads(e.line)) for e in events]


def params(**env):
    p, warnings = ar.load_params(env)
    assert not warnings, warnings
    return p


def hits_for(text, **env):
    return ar.apply_escalation(ar.evaluate(parsed(text), params(**env)), params(**env))


def audit_line(rid, t, op, path, policies=("default",), kind="request", error=None, backend_error=None):
    obj = {
        "time": t, "type": kind,
        "auth": {"accessor": "hmac-sha256:fakeaccessor-x", "client_token": "hmac-sha256:faketoken-x",
                 "display_name": "fake-user-z", "entity_id": "fake-entity-x", "policies": list(policies)},
        "request": {"id": rid, "operation": op, "path": path, "remote_address": "203.0.113.99"},
    }
    if error:
        obj["error"] = error
    if backend_error:  # the shape of a backend failure: only response.data.error, hashed
        obj["response"] = {"data": {"error": backend_error}}
    return json.dumps(obj, separators=(",", ":")) + "\n"


class AlertHarness(Harness):
    """The shipper harness plus a fake `aws sns publish` and a fixed clock."""

    def __init__(self, testcase):
        super().__init__(testcase)
        self.sns = []          # (subject, body) per publish
        self.fail_sns = False
        self.fail_get = False  # make "kubectl get pod" fail
        self.msg_files = []
        self.msg_file_modes = []
        self.now = NOW

    def runner(self, cmd, timeout=300):
        if cmd[0] == "aws" and cmd[1:3] == ["sns", "publish"]:
            self.calls.append(list(cmd))
            if self.fail_sns:
                return sva.Result(1, "", "simulated sns failure for " + cmd[cmd.index("--topic-arn") + 1])
            ref = cmd[cmd.index("--message") + 1]
            assert ref.startswith("file://"), "the body must go by file://"
            path = ref[len("file://"):]
            self.msg_file_modes.append(os.stat(path).st_mode & 0o777)   # seen while it exists
            self.msg_files.append(path)
            with open(path, encoding="utf-8") as fh:
                self.sns.append((cmd[cmd.index("--subject") + 1], fh.read()))
            return sva.Result(0, "fake-message-id\n", "")
        if cmd[0] == "kubectl" and "get" in cmd and self.fail_get:
            self.calls.append(list(cmd))
            return sva.Result(1, "", "simulated kubectl failure")
        return super().runner(cmd, timeout)

    def run(self, extra=None, go=True, denylist=None, arn=ARN, env_extra=None):
        env = {"PAM_AUDIT_SHIP_DENYLIST": denylist or self.denylist}
        if go:
            env["GO"] = "1"
        if arn:
            env["PAM_SIM_ALERT_TOPIC_ARN"] = arn
        env.update(env_extra or {})
        out, err = io.StringIO(), io.StringIO()
        argv = ["--state-dir", self.state_dir] + (extra or [])
        code = sva.main(argv, runner=self.runner, env=env, stdout=out, stderr=err,
                        clock=lambda: self.now)
        return code, out.getvalue(), err.getvalue()

    def alerts_path(self):
        return os.path.join(self.state_dir, "alerts.json")

    def alerts(self):
        with open(self.alerts_path(), encoding="utf-8") as fh:
            return json.load(fh)

    def write_alerts(self, state):
        os.makedirs(self.state_dir, exist_ok=True)
        with open(self.alerts_path(), "w", encoding="utf-8") as fh:
            json.dump(state, fh)

    def sns_calls(self):
        return [c for c in self.calls if c[:3] == ["aws", "sns", "publish"]]


# --------------------------------------------------------------------------
# Rule table, predicates and fixtures
# --------------------------------------------------------------------------

class TableConsistencyTests(unittest.TestCase):
    def test_every_rule_id_has_a_predicate_and_fixtures(self):
        ids = [r.id for r in ar.RULES]
        self.assertEqual(len(ids), len(set(ids)), "duplicate rule id")
        self.assertEqual(set(ids), set(ar.PREDICATES), "table and predicates differ")
        for rid in ids:
            self.assertTrue(callable(ar.PREDICATES[rid]))
            for kind in ("positive", "negative"):
                path = os.path.join(ALERT_FIX, "%s.%s.jsonl" % (rid, kind))
                self.assertTrue(os.path.isfile(path), "missing fixture " + os.path.basename(path))

    def test_every_fixture_belongs_to_a_rule(self):
        known = {"%s.%s.jsonl" % (r.id, k) for r in ar.RULES for k in ("positive", "negative")}
        known.add("grouping.jsonl")
        self.assertEqual(set(os.listdir(ALERT_FIX)), known)

    def test_table_entries_are_well_formed(self):
        for r in ar.RULES:
            self.assertIn(r.severity, ar.SEVERITY_RANK)
            self.assertTrue(r.paths and all(isinstance(p, str) and p for p in r.paths))
            self.assertTrue(r.ops is None or set(r.ops) <= set(ar.WRITE_OPS) | {"read", "list"})
            self.assertIn(r.lines, ("request", "response", "any"))

    def test_table_severities_match_the_approved_rules(self):
        want = {"denied-request": "MEDIUM", "root-token-use": "CRITICAL", "policy-change": "HIGH",
                "auth-failure": "MEDIUM", "rotation-wrong-identity": "HIGH",
                "rotation-extra-run": "MEDIUM", "audit-or-seal-change": "CRITICAL",
                "credential-read": "MEDIUM"}
        self.assertEqual({r.id: r.severity for r in ar.RULES}, want)

    def test_alert_rules_imports_without_boto3_or_the_shipper(self):
        code = ("import sys; sys.path.insert(0, %r); import alert_rules; "
                "assert 'boto3' not in sys.modules and 'ship_vault_audit' not in sys.modules" % os.path.dirname(HERE))
        res = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True)
        self.assertEqual(res.returncode, 0, res.stderr.decode())


class EventErrorTests(unittest.TestCase):
    def test_core_error_is_top_level_plain_text(self):
        self.assertEqual(ar.event_error({"error": DENIED, "response": {"mount_type": "kv"}}),
                         ("core", "1 error occurred: * permission denied"))

    def test_backend_error_is_response_data_error_and_its_text_is_never_returned(self):
        kind, text = ar.event_error({"type": "response", "response": {"data": {"error": BACKEND_HASH}}})
        self.assertEqual((kind, text), ("backend", ""))
        self.assertNotIn("hmac", repr((kind, text)))

    def test_backend_error_counts_with_any_value(self):
        for value in ("", None, 0, BACKEND_HASH):
            with self.subTest(value=value):
                self.assertEqual(ar.event_error({"response": {"data": {"error": value}}})[0], "backend")

    def test_no_error_anywhere_is_none(self):
        for obj in ({}, {"type": "response"}, {"response": {"mount_type": "kv"}},
                    {"response": {"data": {"other": 1}}}, {"response": {"auth": {"policies": ["default"]}}},
                    {"error": ""}, {"error": None}):
            with self.subTest(obj=obj):
                self.assertEqual(ar.event_error(obj), (None, ""))

    def test_odd_shapes_do_not_raise(self):
        for obj in ({"response": None}, {"response": "text"}, {"response": {"data": None}},
                    {"response": {"data": "text"}}, {"response": {"data": ["error"]}}):
            with self.subTest(obj=obj):
                self.assertEqual(ar.event_error(obj), (None, ""))

    def test_core_wins_when_both_are_present(self):
        # a denied read carries the plain text on top and a hashed copy under response.data
        obj = {"error": DENIED, "response": {"data": {"error": BACKEND_HASH}}}
        self.assertEqual(ar.event_error(obj)[0], "core")
        self.assertIn("permission denied", ar.event_error(obj)[1])

    def test_normalize_keeps_error_text_core_only(self):
        backend = ar.normalize(json.loads(audit_line("n-1", "2031-06-01T10:00:00.000000000Z", "update",
                                                     "auth/kubernetes/login", kind="response",
                                                     backend_error=BACKEND_HASH)), 1)
        self.assertEqual((backend["error_kind"], backend["error"]), ("backend", ""))
        core = ar.normalize(json.loads(alert_line_denied_login()), 1)
        self.assertEqual(core["error_kind"], "core")
        self.assertIn("permission denied", core["error"])


class RuleFixtureTests(unittest.TestCase):
    def test_positive_fixtures_hit_and_negative_fixtures_do_not(self):
        for rule in ar.RULES:
            with self.subTest(rule=rule.id, case="positive"):
                text = alert_fixture("%s.positive.jsonl" % rule.id)
                want = {obj["request"]["id"] for _t, obj in parsed(text) if obj["request"]["id"].startswith("pos-")}
                got = {h["request_id"] for h in hits_for(text) if h["rule"] == rule.id}
                self.assertTrue(want)
                self.assertEqual(got, want)
            with self.subTest(rule=rule.id, case="negative"):
                text = alert_fixture("%s.negative.jsonl" % rule.id)
                self.assertEqual([h for h in hits_for(text) if h["rule"] == rule.id], [])

    def test_r1_is_not_raised_for_login_paths_which_belong_to_r4(self):
        text = alert_line_denied_login()
        rules = {h["rule"] for h in hits_for(text)}
        self.assertEqual(rules, {"auth-failure"})

    def test_auth_failure_fires_on_both_error_shapes(self):
        text = alert_fixture("auth-failure.positive.jsonl")
        got = {h["request_id"] for h in hits_for(text) if h["rule"] == "auth-failure"}
        self.assertEqual(got, {"pos-af-1", "pos-af-2", "pos-af-3"})
        kinds = {obj["request"]["id"]: ar.event_error(obj)[0] for _t, obj in parsed(text) if obj["type"] == "response"}
        self.assertEqual(kinds, {"pos-af-1": "core", "pos-af-2": "core", "pos-af-3": "backend"})

    def test_backend_shaped_failed_login_matches_the_real_event_shape(self):
        events = [obj for _t, obj in parsed(alert_fixture("auth-failure.positive.jsonl"))
                  if obj["request"]["id"] == "pos-af-3"]
        request, response = events
        self.assertEqual((request["type"], response["type"]), ("request", "response"))
        self.assertEqual(sorted(response), ["auth", "request", "response", "time", "type"])
        self.assertNotIn("error", request)
        self.assertNotIn("error", response)
        self.assertEqual(response["response"]["data"]["error"], BACKEND_HASH)

    def test_auth_failure_does_not_fire_on_a_successful_login(self):
        text = alert_fixture("auth-failure.negative.jsonl")
        success = [obj for _t, obj in parsed(text) if obj["request"]["id"] == "neg-af-4"]
        self.assertTrue(success[-1]["response"]["auth"])           # the fixture really is a success
        self.assertEqual(ar.event_error(success[-1]), (None, ""))
        self.assertNotIn("neg-af-4", {h["request_id"] for h in hits_for(text)})

    def test_auth_failure_ignores_a_backend_error_off_the_login_path_and_on_request_lines(self):
        text = audit_line("b-1", "2031-06-01T10:00:00.000000000Z", "read", "secret/data/fake-app",
                          kind="response", backend_error=BACKEND_HASH)
        text += audit_line("b-2", "2031-06-01T10:00:01.000000000Z", "update", "auth/kubernetes/login",
                           kind="request", backend_error=BACKEND_HASH)
        self.assertEqual([h for h in hits_for(text) if h["rule"] == "auth-failure"], [])

    def test_denied_request_does_not_fire_on_a_failed_login_of_either_shape(self):
        for name in ("auth-failure.positive.jsonl",):
            rules = {h["rule"] for h in hits_for(alert_fixture(name))}
            self.assertEqual(rules, {"auth-failure"})
        both = (audit_line("lg-1", "2031-06-01T10:00:00.000000000Z", "update", "auth/approle/login",
                           policies=(), kind="response", error=DENIED, backend_error=BACKEND_HASH))
        self.assertEqual({h["rule"] for h in hits_for(both)}, {"auth-failure"})

    def test_denied_request_still_fires_on_a_denied_read_that_also_carries_a_hashed_copy(self):
        text = audit_line("dr-x", "2031-06-01T10:00:00.000000000Z", "read", "sys/policies/acl/default",
                          policies=(), kind="response", error=DENIED, backend_error=BACKEND_HASH)
        self.assertEqual({h["rule"] for h in hits_for(text)}, {"denied-request"})

    def test_denied_request_ignores_a_backend_error(self):
        # hashed text cannot say "permission denied", so it must not raise denied-request
        text = audit_line("dr-y", "2031-06-01T10:00:00.000000000Z", "read", "secret/data/fake-app",
                          kind="response", backend_error=BACKEND_HASH)
        self.assertEqual(hits_for(text), [])

    def test_policy_change_outcome_for_a_backend_error_is_unknown(self):
        write = lambda rid, **kw: audit_line(rid, "2031-06-01T10:00:00.000000000Z", "update",
                                             "sys/policies/acl/fake-policy", kind="response", **kw)
        text = write("po-1", backend_error=BACKEND_HASH) + write("po-2", error=DENIED, backend_error=BACKEND_HASH)
        by_id = {h["request_id"]: h for h in hits_for(text) if h["rule"] == "policy-change"}
        self.assertEqual(by_id["po-1"]["outcome"], "unknown")   # not applied: the hashed error cannot be read
        self.assertEqual(by_id["po-1"]["error"], "")            # and its hash never becomes message text
        self.assertEqual(by_id["po-2"]["outcome"], "denied")    # a core error takes precedence

    def test_policy_change_outcome_is_applied_denied_or_unknown(self):
        by_id = {h["request_id"]: h for h in hits_for(alert_fixture("policy-change.positive.jsonl"))
                 if h["rule"] == "policy-change"}
        self.assertEqual(by_id["pos-pc-1"]["outcome"], "applied")
        self.assertEqual(by_id["pos-pc-2"]["outcome"], "denied")
        self.assertEqual(by_id["pos-pc-3"]["outcome"], "unknown")  # response not in the batch
        self.assertEqual(by_id["pos-pc-6"]["outcome"], "unknown")  # other error: not confirmed applied

    def test_auth_failure_escalates_at_the_threshold(self):
        def failures(n):
            return "".join(
                audit_line("af-%d" % i, "2031-06-01T10:00:%02d.000000000Z" % i, "update", "auth/approle/login",
                           policies=(), kind="response", error="invalid secret id")
                for i in range(n))
        self.assertEqual({h["severity"] for h in hits_for(failures(4))}, {"MEDIUM"})
        self.assertEqual({h["severity"] for h in hits_for(failures(5))}, {"HIGH"})
        self.assertEqual({h["severity"] for h in hits_for(failures(2), PAM_SIM_ALERT_AUTHFAIL_HIGH_AT="2")}, {"HIGH"})

    def test_auth_failure_threshold_counts_both_shapes_together(self):
        def mixed(n_core, n_backend):
            lines = []
            for i in range(n_core):
                lines.append(audit_line("c-%d" % i, "2031-06-01T10:00:%02d.000000000Z" % i, "update",
                                        "auth/approle/login", policies=(), kind="response", error="invalid secret id"))
            for i in range(n_backend):
                lines.append(audit_line("b-%d" % i, "2031-06-01T10:01:%02d.000000000Z" % i, "update",
                                        "auth/kubernetes/login", policies=(), kind="response",
                                        backend_error=BACKEND_HASH))
            return "".join(lines)
        self.assertEqual({h["severity"] for h in hits_for(mixed(2, 2))}, {"MEDIUM"})   # 4 in all
        self.assertEqual({h["severity"] for h in hits_for(mixed(2, 3))}, {"HIGH"})     # 5 in all
        self.assertEqual({h["severity"] for h in hits_for(mixed(0, 5))}, {"HIGH"})
        self.assertEqual({h["severity"] for h in hits_for(mixed(5, 0))}, {"HIGH"})

    def test_rotation_policy_and_zone_come_from_the_environment(self):
        # 23:30 and 01:30 New York time (EDT): two different local days, one UTC day
        text = rotation_writes("2031-05-11T03:30:00Z", "2031-05-11T05:30:00Z")
        self.assertEqual(extra_ids(text), [])
        self.assertEqual(extra_ids(text, PAM_SIM_ALERT_ROTATION_TZ="UTC"), ["w-2"])
        self.assertEqual(extra_ids(text, PAM_SIM_ALERT_ROTATION_TZ="Asia/Tokyo"), ["w-2"])
        renamed = hits_for(text, PAM_SIM_ALERT_ROTATION_POLICY="other-rotation")
        self.assertEqual({h["rule"] for h in renamed}, {"rotation-wrong-identity"})
        self.assertEqual(len(renamed), 2)

    def test_bad_parameter_values_fall_back_to_defaults(self):
        p, warnings = ar.load_params({"PAM_SIM_ALERT_AUTHFAIL_HIGH_AT": "many",
                                      "PAM_SIM_ALERT_ROTATION_TZ": "Mars/Olympus_Mons"})
        self.assertEqual(len(warnings), 2)
        self.assertEqual(p.authfail_high_at, 5)
        self.assertEqual(str(p.tz), "America/New_York")

    def test_defaults_and_no_window_parameters(self):
        p, warnings = ar.load_params({})
        self.assertEqual(warnings, [])
        self.assertEqual((p.authfail_high_at, p.rotation_policy, str(p.tz)), (5, "cpm-rotation", "America/New_York"))
        self.assertEqual(ar.Params._fields, ("authfail_high_at", "rotation_policy", "tz"))
        self.assertFalse([k for k in ar.DEFAULTS if k.endswith(("_START", "_END", "_START_UTC", "_END_UTC"))])

    def test_without_zone_data_the_rule_is_off_and_state_is_untouched(self):
        p = ar.Params(5, "cpm-rotation", None)
        state = {}
        text = alert_fixture("rotation-extra-run.positive.jsonl")
        self.assertEqual([h for h in ar.evaluate(parsed(text), p, state) if h["rule"] == "rotation-extra-run"], [])
        self.assertEqual(state, {})

    def test_the_first_write_of_a_day_is_not_an_alert_even_in_the_fixture(self):
        hit_ids = {h["request_id"] for h in hits_for(alert_fixture("rotation-extra-run.positive.jsonl"))
                   if h["rule"] == "rotation-extra-run"}
        self.assertEqual(hit_ids, {"pos-rx-2", "pos-rx-3"})


def rotation_writes(*stamps, op="update", policies=("cpm-rotation",)):
    """One rotation-identity write per timestamp, ids w-1, w-2, ... in the order given."""
    return "".join(
        audit_line("w-%d" % i, stamp, op, "pam/data/linux/svc-deploy", policies=policies)
        for i, stamp in enumerate(stamps, 1))


def extra_ids(text, rotation_state=None, **env):
    p = params(**env)
    return sorted(h["request_id"] for h in ar.evaluate(parsed(text), p, rotation_state)
                  if h["rule"] == "rotation-extra-run")


class ExtraRunTests(unittest.TestCase):
    """rotation-extra-run: a second rotation write on one local (New York) day alerts."""

    def test_first_write_of_the_day_never_alerts_at_any_hour(self):
        for stamp in ("2031-05-10T21:00:00Z",      # 17:00 EDT
                      "2031-05-10T04:00:00Z",      # 00:00:00 EDT
                      "2031-05-11T03:59:59Z",      # 23:59:59 EDT
                      "2031-01-15T08:00:00Z",      # 03:00 EST, the usual slot
                      "2031-01-15T22:00:00Z"):     # 17:00 EST
            with self.subTest(utc=stamp):
                self.assertEqual(extra_ids(rotation_writes(stamp)), [])

    def test_second_write_same_local_day_alerts_once(self):
        text = rotation_writes("2031-01-15T08:00:00Z", "2031-01-15T22:00:00Z")
        hits = [h for h in hits_for(text) if h["rule"] == "rotation-extra-run"]
        self.assertEqual([h["request_id"] for h in hits], ["w-2"])
        self.assertEqual(hits[0]["severity"], "MEDIUM")
        (digest,) = ar.build_digests(hits)
        self.assertEqual(digest.subject, "[PAM-SIM VAULT] MEDIUM - rotation-extra-run")
        self.assertIn("Count: 1", digest.body)
        self.assertEqual(extra_ids(rotation_writes("2031-01-15T08:00:00Z", "2031-01-15T09:00:00Z",
                                                   "2031-01-15T10:00:00Z")), ["w-2", "w-3"])

    def test_create_counts_like_update_but_other_operations_and_identities_do_not(self):
        base = rotation_writes("2031-01-15T08:00:00Z")
        self.assertEqual(extra_ids(base + audit_line("c-1", "2031-01-15T09:00:00.000000000Z", "create",
                                                     "pam/data/linux/svc-deploy", policies=("cpm-rotation",))), ["c-1"])
        for other in (audit_line("o-1", "2031-01-15T09:00:00.000000000Z", "read", "pam/data/linux/svc-deploy", ("cpm-rotation",)),
                      audit_line("o-2", "2031-01-15T09:00:00.000000000Z", "delete", "pam/data/linux/svc-deploy", ("cpm-rotation",)),
                      audit_line("o-3", "2031-01-15T09:00:00.000000000Z", "update", "pam/metadata/linux/svc-deploy", ("cpm-rotation",)),
                      audit_line("o-4", "2031-01-15T09:00:00.000000000Z", "update", "pam/data/linux/svc-deploy", ("default", "pam-admin")),
                      audit_line("o-5", "2031-01-15T09:00:00.000000000Z", "update", "pam/data/linux/svc-deploy", ("cpm-rotation",), kind="response")):
            with self.subTest(other=other[:60]):
                self.assertEqual(extra_ids(base + other), [])

    def test_same_writes_replayed_do_not_alert_again_or_double_count(self):
        text = rotation_writes("2031-01-15T08:00:00Z", "2031-01-15T22:00:00Z")
        state = {}
        self.assertEqual(extra_ids(text, state), ["w-2"])
        self.assertEqual(state, {"2031-01-15": ["w-1", "w-2"]})
        self.assertEqual(extra_ids(text, state), [])                          # a rerun, same state
        self.assertEqual(state, {"2031-01-15": ["w-1", "w-2"]})               # no double count
        self.assertEqual(extra_ids(text + text), ["w-2"])                     # the lines twice in one input
        fresh = {}
        extra_ids(text + text, fresh)
        self.assertEqual(fresh["2031-01-15"], ["w-1", "w-2"])

    def test_one_write_replayed_does_not_become_a_second_write(self):
        text = rotation_writes("2031-01-15T08:00:00Z")
        state = {}
        self.assertEqual(extra_ids(text, state), [])
        self.assertEqual(extra_ids(text, state), [])
        self.assertEqual(state, {"2031-01-15": ["w-1"]})

    def test_just_before_and_after_local_midnight_are_different_days(self):
        for before, after, day_a, day_b in (
                ("2031-05-11T03:59:59Z", "2031-05-11T04:00:00Z", "2031-05-10", "2031-05-11"),   # EDT midnight 04:00Z
                ("2031-01-16T04:59:59Z", "2031-01-16T05:00:00Z", "2031-01-15", "2031-01-16")):  # EST midnight 05:00Z
            with self.subTest(utc=before):
                state = {}
                self.assertEqual(extra_ids(rotation_writes(before, after), state), [])
                self.assertEqual(sorted(state), [day_a, day_b])

    def test_writes_far_apart_in_utc_can_share_a_local_day(self):
        # 00:00:00 EST and 23:59:59 EST on 2031-01-15: 05:00Z and 04:59:59Z the next UTC day
        self.assertEqual(extra_ids(rotation_writes("2031-01-15T05:00:00Z", "2031-01-16T04:59:59Z")), ["w-2"])

    def test_a_batch_split_between_the_two_writes_still_alerts_in_the_second_batch(self):
        state = {}
        self.assertEqual(extra_ids(rotation_writes("2031-01-15T08:00:00Z"), state), [])
        second = audit_line("w-2", "2031-01-15T22:00:00.000000000Z", "update", "pam/data/linux/svc-deploy",
                            policies=("cpm-rotation",))
        self.assertEqual(extra_ids(second, state), ["w-2"])
        self.assertEqual(state["2031-01-15"], ["w-1", "w-2"])

    def test_events_are_processed_in_time_order_whatever_the_input_order(self):
        early = audit_line("early", "2031-01-15T08:00:00.000000000Z", "update", "pam/data/linux/svc-deploy",
                           policies=("cpm-rotation",))
        late = audit_line("late", "2031-01-15T22:00:00.000000000Z", "update", "pam/data/linux/svc-deploy",
                          policies=("cpm-rotation",))
        self.assertEqual(extra_ids(late + early), ["late"])
        self.assertEqual(extra_ids(early + late), ["late"])

    def test_winter_and_summer_days(self):
        for a, b in (("2031-01-15T05:00:00Z", "2031-01-16T04:59:59Z"),     # winter, UTC-5: 00:00 .. 23:59:59
                     ("2031-07-15T04:00:00Z", "2031-07-16T03:59:59Z")):    # summer, UTC-4
            with self.subTest(utc=a):
                self.assertEqual(extra_ids(rotation_writes(a, b)), ["w-2"])
        self.assertEqual(extra_ids(rotation_writes("2031-07-15T03:59:59Z", "2031-07-15T04:00:00Z")), [])

    def test_spring_forward_day_is_23_hours_long(self):
        # 2031-03-09: 02:00 EST -> 03:00 EDT at 07:00Z. Local midnights are 05:00Z (Mar 9) and 04:00Z (Mar 10).
        self.assertEqual(extra_ids(rotation_writes("2031-03-09T05:00:00Z", "2031-03-10T03:59:59Z")), ["w-2"])
        self.assertEqual(extra_ids(rotation_writes("2031-03-09T06:59:59Z", "2031-03-09T07:00:00Z")), ["w-2"])  # across the jump
        self.assertEqual(extra_ids(rotation_writes("2031-03-09T04:59:59Z", "2031-03-09T05:00:00Z")), [])
        self.assertEqual(extra_ids(rotation_writes("2031-03-10T03:59:59Z", "2031-03-10T04:00:00Z")), [])

    def test_fall_back_day_is_25_hours_long(self):
        # 2031-11-02: 02:00 EDT -> 01:00 EST at 06:00Z. Local midnights are 04:00Z (Nov 2) and 05:00Z (Nov 3).
        self.assertEqual(extra_ids(rotation_writes("2031-11-02T04:00:00Z", "2031-11-03T04:59:59Z")), ["w-2"])
        self.assertEqual(extra_ids(rotation_writes("2031-11-02T05:30:00Z", "2031-11-02T06:30:00Z")), ["w-2"])  # both 01:30
        self.assertEqual(extra_ids(rotation_writes("2031-11-02T03:59:59Z", "2031-11-02T04:00:00Z")), [])
        self.assertEqual(extra_ids(rotation_writes("2031-11-03T04:59:59Z", "2031-11-03T05:00:00Z")), [])

    def test_local_date_is_computed_from_the_instant(self):
        tz = params().tz
        self.assertEqual(ar.local_date(sva.parse_time_ns("2031-11-02T06:30:00Z"), tz), "2031-11-02")
        self.assertEqual(ar.local_date(sva.parse_time_ns("2031-11-03T04:59:59Z"), tz), "2031-11-02")
        self.assertEqual(ar.local_date(sva.parse_time_ns("2031-03-09T07:00:00Z"), tz), "2031-03-09")

    def test_old_days_are_pruned_after_14_days(self):
        tz = params().tz
        now = sva.parse_time_ns("2031-06-30T16:00:00Z") // 10**9     # 12:00 EDT on 2031-06-30
        state = {"2031-06-15": ["a"], "2031-06-16": ["b"], "2031-06-29": ["c"], "2031-06-30": ["d"]}
        ar.prune_rotation_writes(state, now, tz)
        self.assertEqual(sorted(state), ["2031-06-16", "2031-06-29", "2031-06-30"])  # 14 days back is kept
        ar.prune_rotation_writes(state, now, None)                                    # no zone: nothing happens
        self.assertEqual(len(state), 3)

    def test_ids_per_day_are_capped(self):
        stamps = ["2031-01-15T%02d:%02d:00Z" % (8 + i // 60, i % 60) for i in range(60)]
        state = {}
        hits = extra_ids(rotation_writes(*stamps), state)
        self.assertEqual(len(state["2031-01-15"]), ar.ROTATION_DAY_CAP)
        self.assertEqual(ar.ROTATION_DAY_CAP, 50)
        self.assertEqual(len(hits), 59)                  # every write after the first still alerts


def alert_line_denied_login():
    return audit_line("login-1", "2031-06-01T10:00:00.000000000Z", "update", "auth/approle/login",
                      policies=(), kind="response", error=DENIED)


# --------------------------------------------------------------------------
# Grouping and message shape
# --------------------------------------------------------------------------

class DigestTests(unittest.TestCase):
    def digests(self, text=None):
        return ar.build_digests(hits_for(text or alert_fixture("grouping.jsonl")))

    def test_hits_are_grouped_by_request_id_with_one_digest_per_headline_rule(self):
        digests = self.digests()
        self.assertEqual([d.rule for d in digests], ["root-token-use", "credential-read"])
        root, cred = digests
        self.assertEqual(root.severity, "CRITICAL")
        self.assertIn("Count: 2", root.body)
        self.assertIn("Count: 1", cred.body)
        # the other matching rules are tags on the headline entry, not extra messages
        self.assertIn("also_matched=rotation-wrong-identity", root.body)
        self.assertIn("also_matched=credential-read", root.body)
        self.assertNotIn("also_matched", cred.body)
        # every rule hit of the grouped requests is carried so it can be marked as sent
        self.assertEqual({(h["rule"], h["request_id"]) for h in root.hits},
                         {("root-token-use", "grp-1"), ("rotation-wrong-identity", "grp-1"),
                          ("root-token-use", "grp-2"), ("credential-read", "grp-2")})

    def test_body_lists_at_most_ten_entries_then_plus_n_more(self):
        text = "".join(audit_line("many-%02d" % i, "2031-06-01T11:00:%02d.000000000Z" % i, "read",
                                  "pam/data/linux/svc-deploy") for i in range(13))
        (digest,) = self.digests(text)
        entries = [ln for ln in digest.body.splitlines() if ln[:1].isdigit()]
        self.assertEqual(len(entries), 10)
        self.assertIn("Count: 13", digest.body)
        self.assertIn("+3 more", digest.body)
        self.assertEqual(len(digest.hits), 13)  # all 13 are marked sent, not just the 10 shown

    def test_a_failed_login_pair_is_one_entry_and_the_backend_hash_stays_out_of_the_message(self):
        (digest,) = self.digests(alert_fixture("auth-failure.positive.jsonl"))
        self.assertEqual(digest.rule, "auth-failure")
        self.assertIn("Count: 3", digest.body)                 # three request ids, six audit lines
        self.assertEqual(len([ln for ln in digest.body.splitlines() if ln[:1].isdigit()]), 3)
        self.assertEqual(len(digest.hits), 3)
        pos3 = [ln for ln in digest.body.splitlines() if "request_id=pos-af-3" in ln]
        self.assertEqual(len(pos3), 1)
        self.assertIn("error= |", pos3[0])                     # no error text for a backend error
        for banned in ("hmac", "0" * 16):
            self.assertNotIn(banned, digest.body)
        self.assertEqual(digest.subject, "[PAM-SIM VAULT] MEDIUM - auth-failure")

    def test_backend_shaped_failures_keep_the_ten_entry_cap(self):
        text = "".join(audit_line("bf-%02d" % i, "2031-06-01T12:00:%02d.000000000Z" % i, "update",
                                  "auth/kubernetes/login", policies=(), kind="response",
                                  backend_error=BACKEND_HASH) for i in range(12))
        (digest,) = self.digests(text)
        self.assertEqual(len([ln for ln in digest.body.splitlines() if ln[:1].isdigit()]), 10)
        self.assertIn("Count: 12", digest.body)
        self.assertIn("+2 more", digest.body)
        self.assertEqual(digest.severity, "HIGH")              # 12 >= the threshold of 5
        self.assertEqual(digest.subject, "[PAM-SIM VAULT] HIGH - auth-failure")
        self.assertNotIn("hmac", digest.body)

    def test_body_has_only_whitelisted_fields(self):
        body = "".join(d.body for d in self.digests())
        for banned in ("fakeaccessor", "faketoken", "fake-entity", "accessor", "client_token", "entity_id",
                       "token_policies", "hmac-sha256"):
            self.assertNotIn(banned, body)
        for wanted in ("time=", "operation=", "path=", "display_name=", "policies=", "error=",
                       "outcome=", "request_id=", "remote_address="):
            self.assertIn(wanted, body)
        self.assertIn("path=pam/data/linux/svc-deploy", body)
        self.assertIn("remote_address=203.0.113.7", body)

    def test_subject_is_ascii_single_line_and_at_most_100_characters(self):
        for rule in ar.RULES:
            for sev in ar.SEVERITY_RANK:
                s = ar.make_subject(sev, rule.id)
                self.assertTrue(s.startswith("[PAM-SIM VAULT] %s - " % sev))
                self.assertEqual(s, "[PAM-SIM VAULT] %s - %s" % (sev, rule.id))
                self.assertTrue(s.isascii() and "\n" not in s and "\r" not in s)
                self.assertLessEqual(len(s), 100)
        long_one = ar.make_subject("HIGH", "x" * 300 + "\né")
        self.assertLessEqual(len(long_one), 100)
        self.assertTrue(long_one.isascii() and "\n" not in long_one)

    def test_error_text_is_one_bounded_line(self):
        text = audit_line("e-1", "2031-06-01T11:00:00.000000000Z", "update", "sys/seal", kind="response",
                          error="line one\nline two " + "y" * 500)
        (digest,) = self.digests(text)
        entry = [ln for ln in digest.body.splitlines() if ln.startswith("1. ")]
        self.assertEqual(len(entry), 1)
        self.assertLess(len(entry[0]), 700)


# --------------------------------------------------------------------------
# Wiring in the shipper
# --------------------------------------------------------------------------

class WiringTests(unittest.TestCase):
    def test_hits_are_published_once_per_headline_and_shipping_still_happens(self):
        h = AlertHarness(self)
        h.current = alert_fixture("grouping.jsonl")
        code, _o, err = h.run()
        self.assertEqual(code, 0)
        self.assertEqual([s for s, _b in h.sns],
                         ["[PAM-SIM VAULT] CRITICAL - root-token-use", "[PAM-SIM VAULT] MEDIUM - credential-read"])
        self.assertEqual(len(h.shipped_lines()), 6)
        st = h.alerts()
        self.assertEqual((st["last_sns_result"], st["pending"]), ("ok", []))
        self.assertEqual(len(st["sent"]), 5)  # five rule/request pairs across the three requests
        self.assertNotIn("grp-", err)
        self.assertNotIn("fake-root-user", err)

    def test_dedupe_across_two_runs(self):
        h = AlertHarness(self)
        h.current = alert_fixture("grouping.jsonl")
        self.assertEqual(h.run()[0], 0)
        first = len(h.sns)
        self.assertEqual(first, 2)
        os.remove(h.checkpoint_path())      # shipper state lost: the same events are "new" again
        self.assertEqual(h.run()[0], 0)
        self.assertEqual(len(h.sns), first)  # nothing re-sent

    def test_s3_failure_does_not_block_alerts_and_exits_nonzero(self):
        h = AlertHarness(self)
        h.current = alert_fixture("grouping.jsonl")
        h.fail_cp = True
        code, _o, err = h.run()
        self.assertNotEqual(code, 0)
        self.assertEqual(len(h.sns), 2)
        self.assertFalse(os.path.exists(h.checkpoint_path()))
        self.assertIn("error:", err)
        self.assertIsNone(h.alerts()["last_success_run"])
        h.fail_cp = False
        self.assertEqual(h.run()[0], 0)       # retry: ships, and does not alert twice
        self.assertEqual(len(h.sns), 2)
        self.assertEqual(len(h.shipped_lines()), 6)

    def test_sns_failure_does_not_block_s3_keeps_pending_and_exits_nonzero(self):
        h = AlertHarness(self)
        h.current = alert_fixture("grouping.jsonl")
        h.fail_sns = True
        code, _o, err = h.run()
        self.assertNotEqual(code, 0)
        self.assertEqual(len(h.shipped_lines()), 6)             # S3 write happened
        self.assertTrue(os.path.exists(h.checkpoint_path()))    # and the checkpoint moved
        st = h.alerts()
        self.assertEqual(st["last_sns_result"], "failed")
        self.assertEqual(len(st["pending"]), 5)
        self.assertEqual(st["sent"], {})
        self.assertIn("alert publish failed", err)
        self.assertNotIn(ARN, err)                               # the topic ARN never reaches the log
        self.assertIsNone(st["last_success_run"])
        # next run has no new events but retries the pending hits
        h.fail_sns = False
        code, _o, _e = h.run()
        self.assertEqual(code, 0)
        self.assertEqual(len(h.sns), 2)
        st = h.alerts()
        self.assertEqual((st["pending"], st["last_sns_result"]), ([], "ok"))
        self.assertTrue(st["last_success_run"])

    def test_missing_arn_evaluates_and_logs_but_does_not_publish(self):
        h = AlertHarness(self)
        h.current = alert_fixture("grouping.jsonl")
        code, _o, err = h.run(arn=None)
        self.assertEqual(code, 0)
        self.assertEqual(h.sns_calls(), [])
        self.assertIn("PAM_SIM_ALERT_TOPIC_ARN is not set", err)
        self.assertIn("alert hit: root-token-use update pam/data/linux/svc-deploy", err)
        self.assertEqual(len(h.shipped_lines()), 6)
        st = h.alerts()
        self.assertEqual((st["last_sns_result"], st["pending"], st["sent"]), ("not-configured", [], {}))

    def test_body_goes_by_file_not_on_the_command_line_and_the_file_is_removed(self):
        h = AlertHarness(self)
        h.current = alert_fixture("grouping.jsonl")
        self.assertEqual(h.run()[0], 0)
        calls = h.sns_calls()
        self.assertEqual(len(calls), 2)
        for cmd in calls:
            self.assertIsInstance(cmd, list)
            self.assertTrue(all(isinstance(a, str) for a in cmd))
            ref = cmd[cmd.index("--message") + 1]
            self.assertTrue(ref.startswith("file://"))
            self.assertNotIn("Rule:", " ".join(cmd))           # no body text in the arguments
            self.assertNotIn("svc-deploy", " ".join(cmd))
            self.assertNotIn("fake-root-user", " ".join(cmd))
            self.assertLessEqual(len(cmd[cmd.index("--subject") + 1]), 100)
        self.assertEqual(h.msg_file_modes, [0o600, 0o600])
        for path in h.msg_files:
            self.assertFalse(os.path.exists(path))

    def test_the_message_file_is_removed_when_the_publish_fails(self):
        h = AlertHarness(self)
        h.current = alert_fixture("grouping.jsonl")
        h.fail_sns = True
        self.assertNotEqual(h.run()[0], 0)
        import glob
        import tempfile
        self.assertEqual(glob.glob(os.path.join(tempfile.gettempdir(), "pam-sim-alert-*.txt")), [])

    def test_default_runner_passes_an_argument_list_and_never_a_shell(self):
        from unittest import mock
        with mock.patch.object(sva.subprocess, "run") as run:
            run.return_value = mock.Mock(returncode=0, stdout=b"", stderr=b"")
            sva.default_runner(["aws", "sns", "publish"])
        args, kwargs = run.call_args
        self.assertIsInstance(args[0], list)
        self.assertFalse(kwargs.get("shell", False))

    def test_body_text_is_ascii(self):
        text = audit_line("u-1", "2031-06-01T11:00:00.000000000Z", "update", "sys/seal", kind="response",
                          error="caf\u00e9 failure")
        (digest,) = ar.build_digests(hits_for(text))
        self.assertTrue(digest.body.isascii())

    def test_extra_run_is_counted_across_batches_and_alerts_once(self):
        h = AlertHarness(self)
        first = audit_line("w-1", "2031-01-15T08:00:00.100000000Z", "update", "pam/data/linux/svc-deploy",
                           policies=("cpm-rotation",))
        second = audit_line("w-2", "2031-01-15T22:00:00.100000000Z", "update", "pam/data/linux/svc-deploy",
                            policies=("cpm-rotation",))
        h.current = first
        self.assertEqual(h.run()[0], 0)
        self.assertEqual(h.sns_calls(), [])                                   # first write of the day
        self.assertEqual(h.alerts()["rotation_writes"], {"2031-01-15": ["w-1"]})
        h.current = first + second                                            # batch 2: only the second is new
        self.assertEqual(h.run()[0], 0)
        self.assertEqual([s for s, _b in h.sns], ["[PAM-SIM VAULT] MEDIUM - rotation-extra-run"])
        self.assertEqual(h.alerts()["rotation_writes"], {"2031-01-15": ["w-1", "w-2"]})
        self.assertEqual(h.run()[0], 0)                                       # nothing new
        self.assertEqual(len(h.sns), 1)

    def test_extra_run_rerun_of_the_same_events_does_not_double_count_or_alert(self):
        h = AlertHarness(self)
        h.current = (audit_line("w-1", "2031-01-15T08:00:00.100000000Z", "update", "pam/data/linux/svc-deploy",
                                policies=("cpm-rotation",)) +
                     audit_line("w-2", "2031-01-15T22:00:00.100000000Z", "update", "pam/data/linux/svc-deploy",
                                policies=("cpm-rotation",)))
        self.assertEqual(h.run()[0], 0)
        self.assertEqual(len(h.sns), 1)
        os.remove(h.checkpoint_path())                 # the same events are new again
        self.assertEqual(h.run()[0], 0)
        self.assertEqual(len(h.sns), 1)
        self.assertEqual(h.alerts()["rotation_writes"], {"2031-01-15": ["w-1", "w-2"]})

    def test_rotation_writes_are_pruned_in_the_state_file(self):
        h = AlertHarness(self)
        today = ar.local_date(NOW * 10**9, ar.load_params({})[0].tz)
        state = sva.new_alert_state()
        state["rotation_writes"] = {"2001-01-01": ["old"], today: ["today-1"]}
        h.write_alerts(state)
        h.current = fixture_text("current_full.txt")
        self.assertEqual(h.run()[0], 0)
        self.assertEqual(h.alerts()["rotation_writes"], {today: ["today-1"]})

    def test_state_without_rotation_writes_is_accepted(self):
        h = AlertHarness(self)
        state = sva.new_alert_state()
        del state["rotation_writes"]
        h.write_alerts(state)
        h.current = fixture_text("current_full.txt")
        self.assertEqual(h.run()[0], 0)
        self.assertEqual(h.alerts()["rotation_writes"], {})

    def test_malformed_arn_is_a_publish_failure(self):
        h = AlertHarness(self)
        h.current = alert_fixture("grouping.jsonl")
        code, _o, err = h.run(arn="not-an-arn")
        self.assertNotEqual(code, 0)
        self.assertEqual(h.sns_calls(), [])
        self.assertEqual(len(h.alerts()["pending"]), 5)
        self.assertNotIn("not-an-arn", err)

    def test_dry_run_publishes_nothing_and_writes_no_alert_state(self):
        h = AlertHarness(self)
        h.current = alert_fixture("grouping.jsonl")
        code, _o, err = h.run(go=False)
        self.assertEqual(code, 0)
        self.assertEqual(h.sns_calls(), [])
        self.assertFalse(os.path.exists(h.alerts_path()))
        self.assertIn("alert hits: 5 new", err)

    def test_file_mode_does_not_evaluate_or_publish(self):
        h = AlertHarness(self)
        path = os.path.join(h.tmp, "old.log")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(alert_fixture("grouping.jsonl"))
        code, _o, err = h.run(["--source", "file", path])
        self.assertEqual(code, 0)
        self.assertEqual(h.sns_calls(), [])
        self.assertFalse(os.path.exists(h.alerts_path()))
        self.assertIn("alert rules are not evaluated", err)

    def test_state_file_mode_and_untouched_checkpoint_format(self):
        h = AlertHarness(self)
        h.current = alert_fixture("grouping.jsonl")
        self.assertEqual(h.run()[0], 0)
        self.assertEqual(os.stat(h.alerts_path()).st_mode & 0o777, 0o600)
        self.assertNotEqual(h.alerts_path(), h.checkpoint_path())
        with open(h.checkpoint_path(), encoding="utf-8") as fh:
            cp = json.load(fh)
        self.assertEqual(sorted(cp), ["last_event_time", "last_event_time_ns", "restart_count",
                                      "started_at", "tie_hashes", "version"])
        self.assertEqual(sorted(h.alerts()), ["gap", "last_gap_at", "last_sns_result", "last_sns_time",
                                              "last_success_run", "pending", "rotation_writes", "sent",
                                              "version"])

    def test_sent_entries_are_pruned_after_14_days(self):
        h = AlertHarness(self)
        state = sva.new_alert_state()
        state["sent"] = {"policy-change|old": NOW - 15 * 86400, "policy-change|recent": NOW - 13 * 86400}
        h.write_alerts(state)
        h.current = fixture_text("current_full.txt")
        self.assertEqual(h.run()[0], 0)
        sent = h.alerts()["sent"]
        self.assertNotIn("policy-change|old", sent)
        self.assertIn("policy-change|recent", sent)

    def test_pending_is_capped_at_500(self):
        h = AlertHarness(self)
        state = sva.new_alert_state()
        state["pending"] = [
            {"rule": "credential-read", "severity": "MEDIUM", "request_id": "old-%03d" % i, "time_ns": i,
             "time": ar.fmt_time(i), "operation": "read", "path": "pam/data/linux/svc-deploy",
             "display_name": "", "policies": [], "error": "", "outcome": "unknown", "remote_address": ""}
            for i in range(600)]
        h.write_alerts(state)
        h.current = fixture_text("current_full.txt")
        h.fail_sns = True
        self.assertNotEqual(h.run()[0], 0)
        pending = h.alerts()["pending"]
        self.assertEqual(len(pending), 500)
        self.assertEqual(pending[0]["request_id"], "old-100")  # oldest dropped first

    def test_pending_is_retried_even_when_kubectl_fails(self):
        h = AlertHarness(self)
        h.current = alert_fixture("grouping.jsonl")
        h.fail_sns = True
        h.run()
        h.fail_sns = False
        h.fail_get = True
        code, _o, _e = h.run()
        self.assertNotEqual(code, 0)       # kubectl failed
        self.assertEqual(len(h.sns), 2)    # but the queued alerts went out
        self.assertEqual(h.alerts()["pending"], [])

    def test_routine_traffic_raises_no_alerts(self):
        h = AlertHarness(self)
        h.current = fixture_text("current_full.txt")
        self.assertEqual(h.run()[0], 0)
        self.assertEqual(h.sns_calls(), [])

    def test_unreadable_alert_state_is_set_aside_not_fatal(self):
        h = AlertHarness(self)
        os.makedirs(h.state_dir)
        with open(h.alerts_path(), "w", encoding="utf-8") as fh:
            fh.write("{ not json")
        h.current = alert_fixture("grouping.jsonl")
        self.assertEqual(h.run()[0], 0)
        self.assertTrue(os.path.exists(h.alerts_path() + ".bad"))
        self.assertEqual(len(h.sns), 2)


class GapTests(unittest.TestCase):
    def ship_first(self, h):
        h.current = alert_fixture("denied-request.negative.jsonl")   # latest event 13:13
        self.assertEqual(h.run()[0], 0)

    def test_gap_is_flagged_without_changing_exit_code_or_blocking_shipping(self):
        h = AlertHarness(self)
        self.ship_first(h)
        shipped_before = len(h.shipped_lines())
        h.current = alert_fixture("credential-read.negative.jsonl")  # oldest event 18:10, after the checkpoint
        code, _o, err = h.run()
        self.assertEqual(code, 0)
        self.assertIn("possible gap", err)
        self.assertIn("2031-05-10T18:10:00", err)
        self.assertNotIn("fake-user", err)
        st = h.alerts()
        self.assertTrue(st["gap"])
        self.assertTrue(st["last_gap_at"])
        self.assertGreater(len(h.shipped_lines()), shipped_before)

    def test_gap_is_not_flagged_when_the_log_reaches_back_past_the_checkpoint(self):
        h = AlertHarness(self)
        self.ship_first(h)
        h.current = (alert_fixture("denied-request.negative.jsonl") +
                     alert_fixture("credential-read.negative.jsonl"))
        code, _o, err = h.run()
        self.assertEqual(code, 0)
        self.assertNotIn("possible gap", err)
        self.assertFalse(h.alerts()["gap"])
        self.assertIsNone(h.alerts()["last_gap_at"])

    def test_no_checkpoint_yet_means_no_gap_check(self):
        h = AlertHarness(self)
        h.current = alert_fixture("credential-read.negative.jsonl")
        code, _o, err = h.run()
        self.assertEqual(code, 0)
        self.assertNotIn("possible gap", err)


# --------------------------------------------------------------------------
# --replay, --send-test-alert, --status
# --------------------------------------------------------------------------

class ModeTests(unittest.TestCase):
    def run_main(self, h, argv, env=None, stdin_text=None):
        out, err = io.StringIO(), io.StringIO()
        code = sva.main(argv, runner=h.runner, env=env if env is not None else {},
                        stdout=out, stderr=err, stdin=io.StringIO(stdin_text or ""))
        return code, out.getvalue(), err.getvalue()

    def test_replay_prints_counts_and_operation_path_with_no_aws_and_no_state(self):
        h = AlertHarness(self)
        text = (alert_fixture("grouping.jsonl") + alert_fixture("denied-request.positive.jsonl") +
                "2031-05-10T10:00:00Z [INFO] core: noise line\n")
        code, out, err = self.run_main(h, ["--replay", "-", "--state-dir", h.state_dir], stdin_text=text)
        self.assertEqual(code, 0)
        self.assertEqual(h.calls, [])                       # no kubectl, no aws
        self.assertFalse(os.path.exists(h.state_dir))       # no state read or written
        self.assertRegex(out, r"root-token-use\s+CRITICAL\s+2")
        self.assertRegex(out, r"denied-request\s+MEDIUM\s+2")
        self.assertRegex(out, r"credential-read\s+MEDIUM\s+2")
        self.assertIn("root-token-use update pam/data/linux/svc-deploy", out)
        for hidden in ("grp-1", "fake-root-user", "fake-admin", "203.0.113", "fakeaccessor", "faketoken"):
            self.assertNotIn(hidden, out + err)

    def test_replay_of_a_backend_shaped_failed_login_counts_it_with_no_aws_and_no_state(self):
        h = AlertHarness(self)
        text = alert_fixture("auth-failure.positive.jsonl")
        code, out, err = self.run_main(h, ["--replay", "-", "--state-dir", h.state_dir], stdin_text=text)
        self.assertEqual(code, 0)
        self.assertEqual(h.calls, [])
        self.assertFalse(os.path.exists(h.state_dir))
        self.assertRegex(out, r"auth-failure\s+MEDIUM\s+3")
        self.assertRegex(out, r"denied-request\s+MEDIUM\s+0")
        self.assertNotIn("hmac", out + err)

    def test_replay_keeps_the_rotation_day_count_in_memory_only(self):
        h = AlertHarness(self)
        text = rotation_writes("2031-01-15T08:00:00Z", "2031-01-15T22:00:00Z", "2031-01-16T08:00:00Z")
        code, out, _e = self.run_main(h, ["--replay", "-", "--state-dir", h.state_dir], stdin_text=text)
        self.assertEqual(code, 0)
        self.assertRegex(out, r"rotation-extra-run\s+MEDIUM\s+1")
        self.assertIn("rotation-extra-run update pam/data/linux/svc-deploy", out)
        self.assertFalse(os.path.exists(h.state_dir))
        self.assertEqual(h.calls, [])
        code, out, _e = self.run_main(h, ["--replay", "-"], stdin_text=rotation_writes("2031-01-15T22:00:00Z"))
        self.assertRegex(out, r"rotation-extra-run\s+MEDIUM\s+0")      # nothing carried over between replays

    def test_replay_with_a_runner_that_fails_on_any_call(self):
        def boom(cmd, timeout=300):
            raise AssertionError("replay must not run anything: %r" % (cmd,))
        out, err = io.StringIO(), io.StringIO()
        code = sva.main(["--replay", "-"], runner=boom, env={}, stdout=out, stderr=err,
                        stdin=io.StringIO(alert_fixture("policy-change.positive.jsonl")))
        self.assertEqual(code, 0)
        self.assertRegex(out.getvalue(), r"policy-change\s+HIGH\s+7")

    def test_replay_rejects_other_arguments_for_the_flag(self):
        h = AlertHarness(self)
        with contextlib.redirect_stderr(io.StringIO()):  # argparse prints its usage here
            self.assertNotEqual(self.run_main(h, ["--replay", "somefile"])[0], 0)
            self.assertNotEqual(self.run_main(h, ["--replay", "-", "--status"])[0], 0)

    def test_send_test_alert_publishes_one_labelled_message_and_changes_no_state(self):
        h = AlertHarness(self)
        code, _o, err = self.run_main(h, ["--send-test-alert", "--state-dir", h.state_dir],
                                      env={"PAM_SIM_ALERT_TOPIC_ARN": ARN})
        self.assertEqual(code, 0)
        self.assertEqual(h.sns, [("[PAM-SIM VAULT] TEST - alert path check", sva.TEST_BODY)])
        self.assertIn("TEST MESSAGE", h.sns[0][1])
        self.assertFalse(os.path.exists(h.state_dir))
        self.assertIn("test alert published", err)
        self.assertNotIn("delivered to", err)

    def test_send_test_alert_needs_the_topic_and_reports_failure(self):
        h = AlertHarness(self)
        code, _o, err = self.run_main(h, ["--send-test-alert", "--state-dir", h.state_dir])
        self.assertNotEqual(code, 0)
        self.assertEqual(h.sns_calls(), [])
        self.assertIn("PAM_SIM_ALERT_TOPIC_ARN is not set", err)
        h.fail_sns = True
        code, _o, err = self.run_main(h, ["--send-test-alert", "--state-dir", h.state_dir],
                                      env={"PAM_SIM_ALERT_TOPIC_ARN": ARN})
        self.assertNotEqual(code, 0)
        self.assertNotIn(ARN, err)
        self.assertFalse(os.path.exists(h.state_dir))

    def test_status_reads_state_without_writing_it(self):
        h = AlertHarness(self)
        h.current = alert_fixture("grouping.jsonl")
        h.fail_sns = True
        h.run()                                   # leaves alerts.json (5 pending) and checkpoint.json
        st = h.alerts()
        st["gap"], st["last_gap_at"], st["last_success_run"] = True, "2031-05-11T01:02:03Z", "2031-05-11T00:00:00Z"
        h.write_alerts(st)
        before = {}
        for p in (h.alerts_path(), h.checkpoint_path()):
            with open(p, "rb") as fh:
                before[p] = (fh.read(), os.stat(p).st_mtime_ns)
        h.calls.clear()
        code, out, _e = self.run_main(h, ["--status", "--state-dir", h.state_dir])
        self.assertEqual(code, 0)
        self.assertEqual(h.calls, [])             # no AWS, no kubectl
        self.assertIn("last successful run: 2031-05-11T00:00:00Z", out)
        self.assertIn("last SNS result: failed", out)
        self.assertIn("pending alert hits: 5", out)
        self.assertIn("gap flag (latest run): SET", out)
        self.assertIn("checkpoint, last shipped event:", out)
        for p, (data, mtime) in before.items():
            with open(p, "rb") as fh:
                self.assertEqual(fh.read(), data)
            self.assertEqual(os.stat(p).st_mtime_ns, mtime)
        self.assertEqual(sorted(os.listdir(h.state_dir)), ["alerts.json", "checkpoint.json", "staging"])

    def test_status_with_no_state_creates_nothing(self):
        h = AlertHarness(self)
        code, out, _e = self.run_main(h, ["--status", "--state-dir", h.state_dir])
        self.assertEqual(code, 0)
        self.assertIn("last successful run: never", out)
        self.assertIn("pending alert hits: 0", out)
        self.assertIn("gap flag (latest run): not set", out)
        self.assertFalse(os.path.exists(h.state_dir))


if __name__ == "__main__":
    unittest.main()
