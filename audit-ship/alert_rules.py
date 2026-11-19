"""Alert rules for the Vault audit stream. Pure functions, no I/O, standard library only.

The shipper (ship_vault_audit.py) feeds parsed audit events in and handles
state, SNS and exit codes. Nothing here touches the network, the disk or the
clock, so the whole module is testable without AWS.

Rule definitions live in RULES below: id, severity, path patterns, operations
and which audit line (request or response) they look at. Predicates that need
logic (error matching, policy checks, the extra-run day count, the escalation
count) are in PREDICATES and take the parsed event plus the Params.

Event fields are read from the Vault audit format: request.operation,
request.path, request.id, request.remote_address, top-level error,
response.data.error, and auth.policies / auth.token_policies / auth.display_name.

Vault records an error in one of two places. A core-level failure (such as
permission denied) puts it at the top level of the event, in plain text. A
backend-level failure (such as a login with an unknown role) puts it only at
response.data.error, and Vault hashes that string (hmac-sha256:...), so its
text cannot be matched. event_error() reports which of the two an event has.
"""

import datetime
import fnmatch
import re
from collections import namedtuple

try:  # Python 3.9+; the system tz database must also be present
    import zoneinfo
except ImportError:  # pragma: no cover
    zoneinfo = None

# --------------------------------------------------------------------------
# Rule table: the one place that says what each rule looks at
# --------------------------------------------------------------------------

WRITE_OPS = ("create", "update", "patch", "delete")

SEVERITY_RANK = {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1}

# lines: which audit line type the rule evaluates ("request", "response", "any").
# paths: fnmatch patterns on request.path (no leading slash; "*" matches anything,
#        slashes included). ops: request.operation values, or None for any.
Rule = namedtuple("Rule", "id severity paths ops lines")

SVC_DEPLOY_PATHS = ("pam/data/linux/svc-deploy", "pam/metadata/linux/svc-deploy")

RULES = (
    Rule("denied-request", "MEDIUM", ("*",), None, "response"),
    Rule("root-token-use", "CRITICAL", ("sys/generate-root*",), None, "any"),
    Rule("policy-change", "HIGH", (
        "sys/policies/acl/*", "sys/policy/*", "sys/auth/*", "sys/mounts/*",
        "auth/*/role/*", "auth/*/config",
    ), WRITE_OPS, "any"),
    Rule("auth-failure", "MEDIUM", ("auth/*/login",), None, "response"),
    Rule("rotation-wrong-identity", "HIGH", SVC_DEPLOY_PATHS, WRITE_OPS, "any"),
    Rule("rotation-extra-run", "MEDIUM", ("pam/data/linux/svc-deploy",), ("create", "update"), "request"),
    Rule("audit-or-seal-change", "CRITICAL", ("sys/audit/*", "sys/seal", "sys/step-down"), WRITE_OPS, "any"),
    Rule("credential-read", "MEDIUM", ("pam/data/linux/svc-deploy",), ("read",), "any"),
)

RULES_BY_ID = {r.id: r for r in RULES}
RULE_ORDER = {r.id: i for i, r in enumerate(RULES)}

# --------------------------------------------------------------------------
# Parameters (the shipper fills them from PAM_SIM_ALERT_* environment variables)
# --------------------------------------------------------------------------

DEFAULTS = {
    "PAM_SIM_ALERT_AUTHFAIL_HIGH_AT": "5",
    "PAM_SIM_ALERT_ROTATION_POLICY": "cpm-rotation",
    # The zone that defines "the same calendar day" for rotation-extra-run. The
    # rotation CronJob runs in the zone of the cluster's controller, which is
    # America/New_York on this VM.
    "PAM_SIM_ALERT_ROTATION_TZ": "America/New_York",
}

# tz is a zoneinfo.ZoneInfo, or None when the zone cannot be loaded (rotation-extra-run
# is then switched off and load_params says so; it never guesses a zone).
Params = namedtuple("Params", "authfail_high_at rotation_policy tz")


def _load_zone(name):
    if zoneinfo is None:
        return None
    try:
        return zoneinfo.ZoneInfo(name)
    except (zoneinfo.ZoneInfoNotFoundError, ValueError, OSError):
        return None


def load_params(env):
    """Return (Params, warnings). A bad value falls back to its default."""
    warnings = []

    def get(name):
        v = env.get(name)
        return v.strip() if isinstance(v, str) and v.strip() else DEFAULTS[name]

    high = get("PAM_SIM_ALERT_AUTHFAIL_HIGH_AT")
    if not high.isdigit() or int(high) < 1:
        warnings.append("PAM_SIM_ALERT_AUTHFAIL_HIGH_AT is not a positive integer; using default")
        high = DEFAULTS["PAM_SIM_ALERT_AUTHFAIL_HIGH_AT"]
    tz = _load_zone(get("PAM_SIM_ALERT_ROTATION_TZ"))
    if tz is None and get("PAM_SIM_ALERT_ROTATION_TZ") != DEFAULTS["PAM_SIM_ALERT_ROTATION_TZ"]:
        warnings.append("PAM_SIM_ALERT_ROTATION_TZ is not a known zone; using default")
        tz = _load_zone(DEFAULTS["PAM_SIM_ALERT_ROTATION_TZ"])
    if tz is None:
        warnings.append("time zone data is not available: rotation-extra-run is OFF until it is")
    return Params(int(high), get("PAM_SIM_ALERT_ROTATION_POLICY"), tz), warnings


# --------------------------------------------------------------------------
# Event normalisation
# --------------------------------------------------------------------------

ERROR_MAX = 200


def _clean(value, limit=ERROR_MAX):
    """One line, single spaces, bounded length."""
    return re.sub(r"\s+", " ", str(value)).strip()[:limit]


def _str_list(value):
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def fmt_time(ns):
    secs, nanos = divmod(ns, 1_000_000_000)
    dt = datetime.datetime.fromtimestamp(secs, tz=datetime.timezone.utc)
    return "%s.%09dZ" % (dt.strftime("%Y-%m-%dT%H:%M:%S"), nanos)


ERROR_CORE = "core"        # top-level "error", plain text
ERROR_BACKEND = "backend"  # response.data.error, hashed: present, text unusable


def event_error(obj):
    """What error, if any, a raw audit event carries: (kind, text).

    ("core", cleaned text)  a non-empty top-level "error". If the event also has
                            response.data.error, the top-level one wins.
    ("backend", "")         a response.data.error key (any value) and no
                            top-level error. The text is always "": it is a hash,
                            so it is never read, matched or put in a message.
    (None, "")              no error.
    """
    err = obj.get("error")
    if err:
        return ERROR_CORE, _clean(err)
    response = obj.get("response")
    data = response.get("data") if isinstance(response, dict) else None
    if isinstance(data, dict) and "error" in data:
        return ERROR_BACKEND, ""
    return None, ""


def normalize(obj, time_ns):
    """Flatten one audit event to the few fields the rules and messages use."""
    req = obj.get("request") if isinstance(obj.get("request"), dict) else {}
    auth = obj.get("auth") if isinstance(obj.get("auth"), dict) else {}
    error_kind, error_text = event_error(obj)
    path = str(req.get("path") or "").lstrip("/")
    op = str(req.get("operation") or "").lower()
    rid = req.get("id")
    return {
        "type": obj.get("type"),
        "time_ns": time_ns,
        "operation": op,
        "path": path,
        "request_id": rid if isinstance(rid, str) and rid else "noid:%d:%s:%s" % (time_ns, op, path),
        "display_name": _clean(auth.get("display_name") or "", 100),
        "policies": sorted(set(_str_list(auth.get("policies")) + _str_list(auth.get("token_policies")))),
        "error": error_text,        # plain text, core errors only; "" for a backend error
        "error_kind": error_kind,   # ERROR_CORE, ERROR_BACKEND or None
        "remote_address": _clean(req.get("remote_address") or "", 64),
    }


# --------------------------------------------------------------------------
# Predicates (rule logic that is more than a path and operation match)
# --------------------------------------------------------------------------

def path_matches(rule_id, path):
    return any(fnmatch.fnmatchcase(path, pat) for pat in RULES_BY_ID[rule_id].paths)


def op_matches(rule_id, op):
    ops = RULES_BY_ID[rule_id].ops
    return ops is None or op in ops


def _path_and_op(rule_id, ev):
    return path_matches(rule_id, ev["path"]) and op_matches(rule_id, ev["operation"])


def _permission_denied(ev):
    return "permission denied" in ev["error"].lower()


def _has_rotation_policy(ev, params):
    return params.rotation_policy in ev["policies"]


# --------------------------------------------------------------------------
# rotation-extra-run: per local day, distinct request ids of rotation writes
# --------------------------------------------------------------------------

ROTATION_RULE = "rotation-extra-run"
ROTATION_DAY_CAP = 50          # request ids remembered per local day
ROTATION_RETENTION_DAYS = 14   # local days kept in the state


def local_date(time_ns, tz):
    """The calendar day (YYYY-MM-DD) of an instant in zone tz.

    The instant is converted from UTC, so it is never ambiguous: the repeated
    hour on a fall-back day and the missing hour on a spring-forward day need
    no special handling (those days are 25 and 23 hours long).
    """
    dt = datetime.datetime.fromtimestamp(time_ns // 1_000_000_000, tz=datetime.timezone.utc).astimezone(tz)
    return dt.date().isoformat()


def prune_rotation_writes(rotation_writes, now_epoch, tz):
    """Drop local days older than ROTATION_RETENTION_DAYS (in place)."""
    if tz is None:
        return
    today = datetime.datetime.fromtimestamp(int(now_epoch), tz=datetime.timezone.utc).astimezone(tz).date()
    cutoff = (today - datetime.timedelta(days=ROTATION_RETENTION_DAYS)).isoformat()
    for day in [d for d in rotation_writes if not isinstance(d, str) or d < cutoff]:
        del rotation_writes[day]


def _denied_request(ev, params):
    return _permission_denied(ev) and not path_matches("auth-failure", ev["path"])


def _root_token_use(ev, params):
    return "root" in ev["policies"] or path_matches("root-token-use", ev["path"])


def _policy_change(ev, params):
    return _path_and_op("policy-change", ev)


def _auth_failure(ev, params):
    # Base severity only; the run-level escalation is apply_escalation().
    # A failed login carries an error of either kind: a backend failure (unknown
    # role, bad credentials) is recorded as a hash under response.data.error, so
    # only its presence is checked, never its text.
    return path_matches("auth-failure", ev["path"]) and ev["error_kind"] in (ERROR_CORE, ERROR_BACKEND)


def _rotation_wrong_identity(ev, params):
    return _path_and_op("rotation-wrong-identity", ev) and not _has_rotation_policy(ev, params)


def _rotation_extra_run(ev, params):
    """True for a rotation write (the rotation identity updating or creating the data path).

    Whether it is an *extra* run depends on what was written earlier the same
    local day, which is state: evaluate() applies that count to the events this
    predicate accepts.
    """
    return (
        params.tz is not None
        and _path_and_op(ROTATION_RULE, ev)
        and _has_rotation_policy(ev, params)
    )


def _audit_or_seal_change(ev, params):
    return _path_and_op("audit-or-seal-change", ev)


def _credential_read(ev, params):
    return _path_and_op("credential-read", ev) and not _has_rotation_policy(ev, params)


PREDICATES = {
    "denied-request": _denied_request,
    "root-token-use": _root_token_use,
    "policy-change": _policy_change,
    "auth-failure": _auth_failure,
    "rotation-wrong-identity": _rotation_wrong_identity,
    "rotation-extra-run": _rotation_extra_run,
    "audit-or-seal-change": _audit_or_seal_change,
    "credential-read": _credential_read,
}


# --------------------------------------------------------------------------
# Evaluation
# --------------------------------------------------------------------------

def _outcome(response):
    """applied, denied or unknown, from the paired response (None if not in the batch).

    Any error other than permission denied is "unknown": the change is not
    confirmed applied, and the error text is shown separately. A backend error
    (response.data.error only) is hashed, so it cannot be told from a denial:
    it returns "unknown", never "applied". A core error is "denied" when its
    text says permission denied, otherwise "unknown".
    """
    if response is None:
        return "unknown"
    kind = response["error_kind"]
    if kind is None:
        return "applied"
    if kind == ERROR_BACKEND:
        return "unknown"
    return "denied" if _permission_denied(response) else "unknown"


def _new_hit(rule, ev):
    return {
        "rule": rule.id,
        "severity": rule.severity,
        "request_id": ev["request_id"],
        "time_ns": ev["time_ns"],
        "time": fmt_time(ev["time_ns"]),
        "operation": ev["operation"],
        "path": ev["path"],
        "display_name": ev["display_name"],
        "policies": ev["policies"],
        "error": ev["error"],
        "remote_address": ev["remote_address"],
    }


def evaluate(events, params, rotation_writes=None):
    """Evaluate every rule over [(time_ns, parsed_audit_object)].

    Returns one hit per (rule, request id), sorted by time then rule order.
    A hit is a plain dict (JSON-safe): rule, severity, request_id, time,
    operation, path, display_name, policies, error, outcome, remote_address.

    rotation_writes is the only state: {local date: [request ids]} for
    rotation-extra-run. It is updated in place, so passing the same dict to
    the next batch continues the count; None means a fresh in-memory dict.
    Events are processed in time order.
    """
    if rotation_writes is None:
        rotation_writes = {}
    norm = sorted((normalize(obj, t) for t, obj in events), key=lambda e: e["time_ns"])
    responses = {}
    for ev in norm:
        if ev["type"] == "response":
            responses.setdefault(ev["request_id"], ev)

    found = {}
    for ev in norm:
        for rule in RULES:
            if rule.lines != "any" and rule.lines != ev["type"]:
                continue
            if not PREDICATES[rule.id](ev, params):
                continue
            if rule.id == ROTATION_RULE:
                # Distinct request ids per local day: seeing the same call again
                # (a rerun, a second batch containing it) never counts twice.
                ids = rotation_writes.setdefault(local_date(ev["time_ns"], params.tz), [])
                if ev["request_id"] in ids:
                    continue
                extra = len(ids) >= 1
                if len(ids) < ROTATION_DAY_CAP:
                    ids.append(ev["request_id"])
                if not extra:
                    continue  # the first write of a local day never alerts
            key = (rule.id, ev["request_id"])
            hit = found.get(key)
            if hit is None:
                found[key] = _new_hit(rule, ev)
            else:  # request and response of the same call: fill what the first line lacked
                for field in ("display_name", "policies", "error", "remote_address"):
                    if not hit[field] and ev[field]:
                        hit[field] = ev[field]
                if ev["time_ns"] < hit["time_ns"]:
                    hit["time_ns"], hit["time"] = ev["time_ns"], fmt_time(ev["time_ns"])
    hits = list(found.values())
    for hit in hits:
        resp = responses.get(hit["request_id"])
        hit["outcome"] = _outcome(resp)
        if not hit["error"] and resp is not None and resp["error"]:
            hit["error"] = resp["error"]
    hits.sort(key=lambda h: (h["time_ns"], RULE_ORDER[h["rule"]], h["request_id"]))
    return hits


def apply_escalation(hits, params):
    """auth-failure goes MEDIUM -> HIGH when this run has authfail_high_at or more of them."""
    fails = [h for h in hits if h["rule"] == "auth-failure"]
    if len(fails) >= params.authfail_high_at:
        for h in fails:
            h["severity"] = "HIGH"
    return hits


# --------------------------------------------------------------------------
# Digests: group by request id, one message per headline rule
# --------------------------------------------------------------------------

MAX_ENTRIES = 10
SUBJECT_MAX = 100
SUBJECT_PREFIX = "[PAM-SIM VAULT]"

# The only fields that ever reach a message body, in this order.
BODY_FIELDS = (
    ("time", "time"), ("operation", "operation"), ("path", "path"),
    ("display_name", "display_name"), ("policies", "policies"), ("error", "error"),
    ("outcome", "outcome"), ("request_id", "request_id"), ("remote_address", "remote_address"),
)

Digest = namedtuple("Digest", "rule severity subject body hits")


def make_subject(severity, rule):
    text = "%s %s - %s" % (SUBJECT_PREFIX, severity, rule)
    text = re.sub(r"[^\x20-\x7e]", "?", text)
    return text[:SUBJECT_MAX]


def _headline(hits_for_request):
    return min(hits_for_request, key=lambda h: (-SEVERITY_RANK[h["severity"]], RULE_ORDER[h["rule"]]))


def _entry_line(index, hit, tags):
    parts = []
    for label, key in BODY_FIELDS:
        value = hit.get(key)
        if isinstance(value, list):
            value = ",".join(value)
        parts.append("%s=%s" % (label, _clean(value if value is not None else "")))
    if tags:
        parts.append("also_matched=%s" % ",".join(tags))
    return "%d. %s" % (index, " | ".join(parts))


def build_digests(hits):
    """Group hits by request id and build one Digest per headline rule.

    A request that matches several rules is headlined by its highest-severity
    rule (ties go to the earlier rule in RULES); the other matching rule names
    are tags on that entry. Every hit that went into a digest is in
    Digest.hits, including the ones past the first MAX_ENTRIES shown.
    """
    by_request = {}
    for h in hits:
        by_request.setdefault(h["request_id"], []).append(h)

    by_headline = {}
    for group in by_request.values():
        head = _headline(group)
        tags = sorted((h["rule"] for h in group if h is not head), key=RULE_ORDER.get)
        by_headline.setdefault(head["rule"], []).append((head, tags, group))

    digests = []
    for rule_id, items in by_headline.items():
        items.sort(key=lambda it: (it[0]["time_ns"], it[0]["request_id"]))
        severity = max((it[0]["severity"] for it in items), key=SEVERITY_RANK.get)
        lines = [
            "PAM-SIM Vault audit alert (hourly batch, not real-time)",
            "Rule: %s" % rule_id,
            "Severity: %s" % severity,
            "Count: %d" % len(items),
            "",
        ]
        for i, (head, tags, _group) in enumerate(items[:MAX_ENTRIES], 1):
            lines.append(_entry_line(i, head, tags))
        if len(items) > MAX_ENTRIES:
            lines.append("+%d more" % (len(items) - MAX_ENTRIES))
        all_hits = [h for _head, _tags, group in items for h in group]
        body = ("\n".join(lines) + "\n").encode("ascii", "replace").decode("ascii")
        digests.append(Digest(rule_id, severity, make_subject(severity, rule_id), body, all_hits))
    digests.sort(key=lambda d: (-SEVERITY_RANK[d.severity], RULE_ORDER[d.rule]))
    return digests
