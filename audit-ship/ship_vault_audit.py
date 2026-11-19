#!/usr/bin/env python3
"""Ship Vault audit events to the shared S3 data lake.

Sources
  --source cluster          read the vault container log of the pam-sim pod
                            (kubectl, read-only); this is the default
  --source file PATH        read a local audit file (one-time historical load)

Flow: read -> keep only audit events -> apply checkpoint (cluster mode) ->
group by UTC day -> stage NDJSON files locally -> denylist scan -> upload.

The upload (and the checkpoint update that follows it) happens only when the
environment variable GO=1 is set. Without it the run is a dry run: files are
staged and summarised, AWS is not called and the checkpoint is not touched.

Standard library only; kubectl and aws are called through subprocess.
Log lines go to stderr and never contain event payloads.
"""

import argparse
import calendar
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
from collections import Counter, namedtuple

EXIT_OK = 0
EXIT_FAIL = 1
EXIT_DENYLIST = 2

DEFAULT_NAMESPACE = "pam-sim"
DEFAULT_POD = "vault-0"
DEFAULT_CONTAINER = "vault"
SOURCE_PREFIX = "source=pam-sim"
GLUE_DB = "okta_siem_db"
GLUE_REFERENCE_TABLE = "okta_siem_logs"

CHECKPOINT_VERSION = 1

Result = namedtuple("Result", "returncode stdout stderr")


class ShipError(Exception):
    """A failure that should end the run with a non-zero exit code."""


# --------------------------------------------------------------------------
# Output helpers (everything printed is masked)
# --------------------------------------------------------------------------

STDERR_HINT_MAX = 200


def mask_text(text):
    """Replace $HOME with ~ and any 12-digit sequence with <12-digit>."""
    home = os.path.expanduser("~")
    if home and home != "/":
        text = text.replace(home, "~")
    return re.sub(r"[0-9]{12}", "<12-digit>", text)


def stderr_hint(stderr):
    """First line of a command's stderr for error messages, masked, <= 200 chars.

    Returns "" when there is nothing to show, else ": <line>". Only the first
    non-blank line is used, and stdout is never part of it. Masking happens
    before truncation so a cut can never leave a partial 12-digit value behind.
    """
    for line in (stderr or "").splitlines():
        line = line.strip()
        if line:
            return ": " + mask_text(line)[:STDERR_HINT_MAX]
    return ""


class Out:
    def __init__(self, stdout, stderr):
        self._stdout = stdout
        self._stderr = stderr

    def mask(self, text):
        return mask_text(text)

    def log(self, msg):
        print("ship_vault_audit: " + self.mask(msg), file=self._stderr)

    def say(self, msg=""):
        print(self.mask(msg), file=self._stdout)


def default_runner(cmd, timeout=300):
    try:
        p = subprocess.run(
            cmd, capture_output=True, timeout=timeout, check=False
        )
    except FileNotFoundError:
        return Result(127, "", "command not found: " + cmd[0])
    except subprocess.TimeoutExpired:
        return Result(124, "", "timed out: " + " ".join(cmd[:3]))
    return Result(
        p.returncode,
        p.stdout.decode("utf-8", errors="replace"),
        p.stderr.decode("utf-8", errors="replace"),
    )


# --------------------------------------------------------------------------
# Time handling
# --------------------------------------------------------------------------

_TIME_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})"
    r"(?:\.(\d+))?(Z|[+-]\d{2}:\d{2})$"
)


def parse_time_ns(value):
    """RFC 3339 string -> integer nanoseconds since the epoch, or None."""
    if not isinstance(value, str):
        return None
    m = _TIME_RE.match(value)
    if not m:
        return None
    y, mo, d, h, mi, s = (int(m.group(i)) for i in range(1, 7))
    frac = (m.group(7) or "0")[:9].ljust(9, "0")
    try:
        secs = calendar.timegm((y, mo, d, h, mi, s, 0, 0, 0))
        datetime.datetime(y, mo, d, h, mi, s)  # validates the ranges
    except (ValueError, OverflowError):
        return None
    tz = m.group(8)
    if tz != "Z":
        sign = 1 if tz[0] == "+" else -1
        secs -= sign * (int(tz[1:3]) * 3600 + int(tz[4:6]) * 60)
    return secs * 1_000_000_000 + int(frac)


def ns_to_utc(ns):
    secs, nanos = divmod(ns, 1_000_000_000)
    dt = datetime.datetime.fromtimestamp(secs, tz=datetime.timezone.utc)
    return dt, nanos


def ns_compact(ns):
    """Compact UTC form used in object names: 20260604T151049.061802503Z."""
    dt, nanos = ns_to_utc(ns)
    return "%s.%09dZ" % (dt.strftime("%Y%m%dT%H%M%S"), nanos)


def ns_iso(ns):
    dt, nanos = ns_to_utc(ns)
    return "%s.%09dZ" % (dt.strftime("%Y-%m-%dT%H:%M:%S"), nanos)


# --------------------------------------------------------------------------
# Event filtering
# --------------------------------------------------------------------------

Event = namedtuple("Event", "time_ns line digest")


def line_digest(line):
    return hashlib.sha256(line.encode("utf-8")).hexdigest()


def filter_audit_lines(lines):
    """Keep only Vault audit events.

    Returns (events, stats). An audit event is a JSON object whose top-level
    "type" is "request" or "response" and which has a "request" or "auth" key.
    The original line text is preserved byte for byte.
    """
    events = []
    stats = Counter()
    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        stats["lines"] += 1
        if not line.startswith("{"):
            stats["dropped_not_json"] += 1
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            stats["dropped_malformed_json"] += 1
            continue
        if (
            not isinstance(obj, dict)
            or obj.get("type") not in ("request", "response")
            or not ("request" in obj or "auth" in obj)
        ):
            stats["dropped_not_audit"] += 1
            continue
        t_ns = parse_time_ns(obj.get("time"))
        if t_ns is None:
            stats["dropped_bad_time"] += 1
            continue
        events.append(Event(t_ns, line, line_digest(line)))
        stats["kept"] += 1
    return events, stats


# --------------------------------------------------------------------------
# Checkpoint
# --------------------------------------------------------------------------

def load_checkpoint(path):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            cp = json.load(fh)
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        raise ShipError("checkpoint unreadable (%s); refusing to guess" % type(exc).__name__)
    if not isinstance(cp, dict) or cp.get("version") != CHECKPOINT_VERSION:
        raise ShipError("checkpoint has an unexpected format; refusing to guess")
    return cp


def save_checkpoint(path, cp):
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(cp, fh, indent=1, sort_keys=True)
        fh.write("\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def select_new(events, cp):
    """Apply the checkpoint rules and in-run dedupe; return sorted new events."""
    if cp is not None:
        cp_ns = cp["last_event_time_ns"]
        tie = set(cp.get("tie_hashes", []))
    else:
        cp_ns, tie = None, set()
    seen = set()
    fresh = []
    for ev in events:
        key = (ev.time_ns, ev.digest)
        if key in seen:
            continue
        seen.add(key)
        if cp_ns is not None:
            if ev.time_ns < cp_ns:
                continue
            if ev.time_ns == cp_ns and ev.digest in tie:
                continue
        fresh.append(ev)
    fresh.sort(key=lambda e: e.time_ns)  # stable: ties keep source order
    return fresh


def next_checkpoint(old_cp, shipped, pod_state):
    if shipped:
        last_ns = shipped[-1].time_ns
        tie = {e.digest for e in shipped if e.time_ns == last_ns}
        if old_cp is not None and old_cp["last_event_time_ns"] == last_ns:
            tie |= set(old_cp.get("tie_hashes", []))
    else:
        last_ns = old_cp["last_event_time_ns"]
        tie = set(old_cp.get("tie_hashes", []))
    return {
        "version": CHECKPOINT_VERSION,
        "last_event_time_ns": last_ns,
        "last_event_time": ns_iso(last_ns),
        "tie_hashes": sorted(tie),
        "started_at": pod_state[0] if pod_state else None,
        "restart_count": pod_state[1] if pod_state else None,
    }


# --------------------------------------------------------------------------
# Cluster reads (kubectl, read-only)
# --------------------------------------------------------------------------

def kubectl_base(args):
    return ["kubectl", "-n", args.namespace]


def read_pod_state(args, runner):
    cmd = kubectl_base(args) + [
        "get", "pod", args.pod, "-o",
        "jsonpath={.status.containerStatuses[?(@.name==\"%s\")].state.running.startedAt}"
        "{\"\\t\"}"
        "{.status.containerStatuses[?(@.name==\"%s\")].restartCount}"
        % (args.container, args.container),
    ]
    res = runner(cmd)
    if res.returncode != 0:
        raise ShipError("kubectl get pod failed (rc=%s)%s" % (res.returncode, stderr_hint(res.stderr)))
    parts = res.stdout.strip().split("\t")
    if len(parts) != 2 or not parts[0] or not parts[1].isdigit():
        raise ShipError("could not read startedAt/restartCount (container not running?)")
    return parts[0], int(parts[1])


def read_container_log(args, runner, previous):
    cmd = kubectl_base(args) + ["logs", args.pod, "-c", args.container]
    if previous:
        cmd.append("--previous")
    res = runner(cmd, timeout=600)
    if res.returncode != 0:
        which = "previous" if previous else "current"
        raise ShipError("kubectl logs (%s) failed (rc=%s)%s" % (which, res.returncode, stderr_hint(res.stderr)))
    return res.stdout.splitlines()


def collect_cluster(args, runner, cp, out):
    state = read_pod_state(args, runner)
    changed = cp is None or (
        cp.get("started_at") != state[0] or cp.get("restart_count") != state[1]
    )
    lines = []
    read_previous = False
    if changed:
        if state[1] > 0:
            if cp is not None and isinstance(cp.get("restart_count"), int):
                missed = state[1] - cp["restart_count"]
                if missed > 1:
                    out.log(
                        "restartCount advanced by %d; only the most recent previous "
                        "container log exists, %d earlier container log(s) are not "
                        "recoverable" % (missed, missed - 1)
                    )
            lines += read_container_log(args, runner, previous=True)
            read_previous = True
        elif cp is not None:
            out.log("restart state changed but restartCount is 0; no previous log to read")
    lines += read_container_log(args, runner, previous=False)
    # The container must not have restarted while we were reading.
    after = read_pod_state(args, runner)
    if after != state:
        raise ShipError("pod restarted while reading logs; nothing shipped, retry next run")
    return lines, state, read_previous


# --------------------------------------------------------------------------
# Staging
# --------------------------------------------------------------------------

Batch = namedtuple("Batch", "key path events nbytes")


def group_by_day(events):
    days = {}
    for ev in events:
        dt, _ = ns_to_utc(ev.time_ns)
        days.setdefault(dt.date(), []).append(ev)
    return days


def object_key(day, first_ns, last_ns):
    return "%s/year=%04d/month=%02d/day=%02d/vault-audit-%s-%s.json" % (
        SOURCE_PREFIX, day.year, day.month, day.day,
        ns_compact(first_ns), ns_compact(last_ns),
    )


def clean_staging(staging_dir):
    """Remove stale staged files from an earlier run (only our own pattern)."""
    root = os.path.join(staging_dir, SOURCE_PREFIX)
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            if name.startswith("vault-audit-") and name.endswith(".json"):
                os.remove(os.path.join(dirpath, name))


def stage_batches(events, staging_dir):
    batches = []
    for day, evs in sorted(group_by_day(events).items()):
        key = object_key(day, evs[0].time_ns, evs[-1].time_ns)
        path = os.path.join(staging_dir, key)
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        data = "".join(e.line + "\n" for e in evs).encode("utf-8")
        with open(path, "wb") as fh:
            fh.write(data)
        os.chmod(path, 0o600)
        batches.append(Batch(key, path, evs, len(data)))
    return batches


# --------------------------------------------------------------------------
# Denylist scan (entry numbers and counts only, never the matching text)
# --------------------------------------------------------------------------

_TWELVE_RE = re.compile(r"(?<![0-9])[0-9]{12}(?![0-9])")


def load_denylist(path):
    """Return [(entry_number, lowercased_text)]; number = physical line number."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            raw = fh.read().splitlines()
    except OSError as exc:
        raise ShipError("denylist unreadable (%s); cannot scan, refusing" % type(exc).__name__)
    entries = []
    for i, text in enumerate(raw, 1):
        t = text.strip()
        if t and not t.startswith("#"):
            entries.append((i, t.lower()))
    if not entries:
        raise ShipError("denylist has no entries; cannot scan, refusing")
    return entries


def scan_files(paths, denylist_path):
    """Case-insensitive fixed-string scan.

    Returns (hits, twelve) where hits maps entry number -> matching line count
    and twelve is the number of standalone 12-digit sequences.
    """
    entries = load_denylist(denylist_path)
    hits = Counter()
    twelve = 0
    for p in paths:
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                low = line.lower()
                for num, text in entries:
                    if text in low:
                        hits[num] += 1
                twelve += len(_TWELVE_RE.findall(line))
    return dict(hits), twelve


# --------------------------------------------------------------------------
# AWS (only called when GO=1)
# --------------------------------------------------------------------------

def discover_bucket(args, runner):
    if args.bucket:
        return args.bucket
    res = runner([
        "aws", "glue", "get-table", "--database-name", GLUE_DB,
        "--name", GLUE_REFERENCE_TABLE,
        "--query", "Table.StorageDescriptor.Location", "--output", "text",
    ])
    if res.returncode != 0:
        raise ShipError("could not read the data-lake location from Glue (rc=%s)" % res.returncode)
    m = re.match(r"^s3://([^/\s]+)", res.stdout.strip())
    if not m:
        raise ShipError("unexpected Glue table location format")
    return m.group(1)


def upload(batches, bucket, runner, out):
    for b in batches:
        res = runner([
            "aws", "s3", "cp", "--only-show-errors", "--no-progress",
            b.path, "s3://%s/%s" % (bucket, b.key),
        ])
        if res.returncode != 0:
            raise ShipError("aws s3 cp failed (rc=%s) for %s" % (res.returncode, os.path.basename(b.path)))
        out.log("uploaded %s (%d events)" % (os.path.basename(b.path), len(b.events)))


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------

def parse_args(argv):
    ap = argparse.ArgumentParser(
        description="Ship Vault audit events to the S3 data lake (GO=1 to upload).",
    )
    ap.add_argument("--source", nargs="+", default=["cluster"], metavar="SRC",
                    help="'cluster' (default) or 'file PATH'")
    ap.add_argument("--namespace", default=DEFAULT_NAMESPACE)
    ap.add_argument("--pod", default=DEFAULT_POD)
    ap.add_argument("--container", default=DEFAULT_CONTAINER)
    ap.add_argument("--state-dir", default=None,
                    help="default ~/.local/state/pam-sim-audit-ship (env PAM_AUDIT_SHIP_STATE_DIR)")
    ap.add_argument("--staging-dir", default=None,
                    help="default <state-dir>/staging")
    ap.add_argument("--checkpoint", default=None,
                    help="default <state-dir>/checkpoint.json")
    ap.add_argument("--bucket", default=None,
                    help="override; default is read from the Glue table at run time")
    args = ap.parse_args(argv)
    src = args.source
    if src[0] == "cluster" and len(src) == 1:
        args.mode, args.path = "cluster", None
    elif src[0] == "file" and len(src) == 2:
        args.mode, args.path = "file", src[1]
    else:
        ap.error("--source must be 'cluster' or 'file PATH'")
    return args


def run(argv, runner, env, out):
    args = parse_args(argv)
    go = env.get("GO") == "1"
    state_dir = args.state_dir or env.get("PAM_AUDIT_SHIP_STATE_DIR") or os.path.expanduser(
        "~/.local/state/pam-sim-audit-ship")
    staging_dir = args.staging_dir or os.path.join(state_dir, "staging")
    cp_path = args.checkpoint or os.path.join(state_dir, "checkpoint.json")
    denylist = env.get("PAM_AUDIT_SHIP_DENYLIST") or os.path.expanduser("~/.config/mig-denylist.txt")

    out.log("mode=%s upload=%s" % (args.mode, "yes" if go else "no (dry run)"))

    cp = None
    pod_state = None
    read_previous = False
    source_bytes = None

    if args.mode == "cluster":
        cp = load_checkpoint(cp_path)
        lines, pod_state, read_previous = collect_cluster(args, runner, cp, out)
    else:
        try:
            source_bytes = os.stat(args.path).st_size
            with open(args.path, "r", encoding="utf-8", errors="replace") as fh:
                lines = fh.read().splitlines()
        except OSError as exc:
            raise ShipError("cannot read source file (%s)" % type(exc).__name__)

    events, stats = filter_audit_lines(lines)
    dropped = stats["lines"] - stats["kept"]
    out.log("lines=%d kept=%d dropped=%d (not_json=%d malformed_json=%d not_audit=%d bad_time=%d)" % (
        stats["lines"], stats["kept"], dropped, stats["dropped_not_json"],
        stats["dropped_malformed_json"], stats["dropped_not_audit"], stats["dropped_bad_time"]))
    if stats["dropped_malformed_json"]:
        out.log("warning: %d malformed JSON line(s) dropped" % stats["dropped_malformed_json"])
    if stats["dropped_bad_time"]:
        out.log("warning: %d audit-shaped line(s) dropped for an unparseable time" % stats["dropped_bad_time"])

    new = select_new(events, cp if args.mode == "cluster" else None)
    already = len(events) - len(new)

    summary = {
        "mode": args.mode, "lines": stats["lines"], "kept": stats["kept"],
        "dropped": dropped, "already_shipped": already, "new": len(new),
        "read_previous": read_previous, "source_bytes": source_bytes,
    }

    if events:
        out.log("kept-event time range: %s .. %s" % (
            ns_iso(min(e.time_ns for e in events)), ns_iso(max(e.time_ns for e in events))))

    if not new:
        # Keep the pod state current so a later run does not re-read --previous.
        if args.mode == "cluster" and go and cp is not None and pod_state != (
                cp.get("started_at"), cp.get("restart_count")):
            save_checkpoint(cp_path, next_checkpoint(cp, [], pod_state))
        print_summary(out, summary, [], go, None)
        out.log("no new events; nothing written")
        return EXIT_OK, summary

    clean_staging(staging_dir)
    batches = stage_batches(new, staging_dir)

    hits, twelve = scan_files([b.path for b in batches], denylist)
    summary["denylist_hits"] = hits
    summary["twelve_digit"] = twelve
    print_summary(out, summary, batches, go, (hits, twelve))

    if hits:
        out.log("denylist hits in staged files (entries %s); refusing to upload" % ",".join(
            str(n) for n in sorted(hits)))
        return EXIT_DENYLIST, summary

    if not go:
        out.log("dry run (GO is not 1): no upload, checkpoint untouched")
        return EXIT_OK, summary

    bucket = discover_bucket(args, runner)
    upload(batches, bucket, runner, out)
    if args.mode == "cluster":
        save_checkpoint(cp_path, next_checkpoint(cp, new, pod_state))
        out.log("checkpoint updated")
    for b in batches:
        os.remove(b.path)
    out.log("done: %d object(s), %d event(s)" % (len(batches), len(new)))
    return EXIT_OK, summary


def print_summary(out, summary, batches, go, scan):
    out.say("== audit-ship summary (%s) ==" % ("upload" if go else "dry run"))
    out.say("mode: %s" % summary["mode"])
    if summary["source_bytes"] is not None:
        out.say("source bytes: %d" % summary["source_bytes"])
    out.say("lines read: %d, events kept: %d, lines dropped: %d" % (
        summary["lines"], summary["kept"], summary["dropped"]))
    out.say("already shipped (skipped): %d, new events: %d" % (
        summary["already_shipped"], summary["new"]))
    if summary["mode"] == "cluster":
        out.say("previous container log read: %s" % ("yes" if summary["read_previous"] else "no"))
    out.say("staged files: %d" % len(batches))
    for b in batches:
        out.say("  %5d events %9d bytes  s3://<bucket>/%s" % (len(b.events), b.nbytes, b.key))
    if scan is not None:
        hits, twelve = scan
        out.say("denylist hits: %s" % (
            ", ".join("entry %d: %d" % (n, c) for n, c in sorted(hits.items())) or "none"))
        out.say("12-digit sequences in staged files: %d" % twelve)


def main(argv=None, runner=None, env=None, stdout=None, stderr=None):
    out = Out(stdout or sys.stdout, stderr or sys.stderr)
    try:
        code, _ = run(
            sys.argv[1:] if argv is None else argv,
            runner or default_runner,
            os.environ if env is None else env,
            out,
        )
        return code
    except ShipError as exc:
        out.log("error: %s" % exc)
        return EXIT_FAIL
    except SystemExit as exc:  # argparse
        return exc.code if isinstance(exc.code, int) else EXIT_FAIL
    except Exception as exc:  # never print payloads; type name only
        out.log("unexpected %s" % type(exc).__name__)
        return EXIT_FAIL


if __name__ == "__main__":
    sys.exit(main())
