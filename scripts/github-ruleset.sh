#!/usr/bin/env bash
# Audit and idempotently apply the versioned GitHub repository ruleset for `main`.
#
# Usage:
#   scripts/github-ruleset.sh [audit|audit-local|apply] [options]
#
# Subcommands:
#   audit-local   Validate the ruleset JSON and verify required status checks
#                 match non-skipped pull_request jobs in .github/workflows/*.yml.
#                 Runs offline with no GitHub credentials required.
#   audit         Run audit-local, then compare live GitHub repository rulesets
#                 and classic branch protection on `main` against the template.
#                 (Default subcommand.)
#   apply         Run audit-local, create or update the live ruleset via `gh api`,
#                 remove any superseded classic branch protection on `main`, and
#                 re-run audit to confirm zero drift. Requires repo admin rights.
#
# Options:
#   --repo <owner/repo>     Override GitHub repository slug (default: inferred
#                           from `git remote get-url origin`, fallback joshlacal/catbird-mls-web)
#   --ruleset <path>        Path to ruleset JSON (default: .github/rulesets/main.json)
#   --workflows-dir <path>  Path to workflows dir (default: .github/workflows)
#   --dry-run               Print mutations `apply` would perform without calling write APIs
#   -h, --help              Show this help text
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEFAULT_REPO="joshlacal/catbird-mls-web"
SUBCOMMAND="audit"
REPO=""
RULESET_FILE="$ROOT/.github/rulesets/main.json"
WORKFLOWS_DIR="$ROOT/.github/workflows"
DRY_RUN=0

usage() {
  sed -n '2,23p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

if [[ $# -gt 0 ]]; then
  case "$1" in
    audit|audit-local|apply)
      SUBCOMMAND="$1"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
  esac
fi

while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo)
      [[ $# -ge 2 ]] || { echo "error: --repo requires a value" >&2; exit 2; }
      REPO="$2"
      shift 2
      ;;
    --ruleset)
      [[ $# -ge 2 ]] || { echo "error: --ruleset requires a value" >&2; exit 2; }
      RULESET_FILE="$2"
      shift 2
      ;;
    --workflows-dir)
      [[ $# -ge 2 ]] || { echo "error: --workflows-dir requires a value" >&2; exit 2; }
      WORKFLOWS_DIR="$2"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

infer_repo() {
  local url
  url="$(git -C "$ROOT" remote get-url origin 2>/dev/null || true)"
  if [[ "$url" =~ github\.com[:/]([^/]+/[^/.]+)(\.git)?$ ]]; then
    printf '%s\n' "${BASH_REMATCH[1]}"
  else
    printf '%s\n' "$DEFAULT_REPO"
  fi
}

if [[ -z "$REPO" ]]; then
  REPO="$(infer_repo)"
fi

command -v python3 >/dev/null 2>&1 || {
  echo "error: python3 is required" >&2
  exit 1
}

require_gh() {
  command -v gh >/dev/null 2>&1 || {
    echo "error: GitHub CLI (gh) is required for '$SUBCOMMAND'" >&2
    exit 1
  }
}

GH_API_HEADERS=(
  -H "Accept: application/vnd.github+json"
  -H "X-GitHub-Api-Version: 2022-11-28"
)

audit_local() {
  python3 - "$RULESET_FILE" "$WORKFLOWS_DIR" <<'PY'
import json
import re
import sys
from pathlib import Path

ruleset_path = Path(sys.argv[1])
workflows_dir = Path(sys.argv[2])

if not ruleset_path.is_file():
    sys.exit(f"error: ruleset file not found: {ruleset_path}")

try:
    ruleset = json.loads(ruleset_path.read_text(encoding="utf-8"))
except json.JSONDecodeError as exc:
    sys.exit(f"error: invalid JSON in {ruleset_path}: {exc}")

errors = []

if not isinstance(ruleset.get("name"), str) or not ruleset["name"].strip():
    errors.append("ruleset.name must be a non-empty string")
if ruleset.get("target") != "branch":
    errors.append(f"ruleset.target must be 'branch' (found {ruleset.get('target')!r})")
if ruleset.get("enforcement") != "active":
    errors.append(f"ruleset.enforcement must be 'active' (found {ruleset.get('enforcement')!r})")

bypass_actors = ruleset.get("bypass_actors")
if not isinstance(bypass_actors, list):
    errors.append("ruleset.bypass_actors must be a list")

ref_name = (ruleset.get("conditions") or {}).get("ref_name") or {}
includes = ref_name.get("include") or []
if "refs/heads/main" not in includes:
    errors.append("ruleset.conditions.ref_name.include must contain 'refs/heads/main'")

rules = ruleset.get("rules")
if not isinstance(rules, list):
    errors.append("ruleset.rules must be a list")
    rules = []

rules_by_type = {}
for rule in rules:
    rtype = rule.get("type") if isinstance(rule, dict) else None
    if not rtype:
        errors.append("each rule in ruleset.rules must have a 'type'")
        continue
    if rtype in rules_by_type:
        errors.append(f"duplicate rule type in ruleset.rules: {rtype}")
    rules_by_type[rtype] = rule

for required_type in ("deletion", "non_fast_forward", "pull_request", "required_status_checks"):
    if required_type not in rules_by_type:
        errors.append(f"missing required rule type: {required_type}")

pr_rule = rules_by_type.get("pull_request")
if pr_rule is not None:
    params = pr_rule.get("parameters") or {}
    if not isinstance(params.get("required_approving_review_count"), int):
        errors.append("pull_request.parameters.required_approving_review_count must be an integer")

status_checks = []
rsc_rule = rules_by_type.get("required_status_checks")
if rsc_rule is not None:
    params = rsc_rule.get("parameters") or {}
    checks = params.get("required_status_checks")
    if not isinstance(checks, list) or not checks:
        errors.append("required_status_checks.parameters.required_status_checks must be a non-empty list")
    else:
        seen = set()
        for entry in checks:
            ctx = entry.get("context") if isinstance(entry, dict) else None
            integration_id = entry.get("integration_id") if isinstance(entry, dict) else None
            if not isinstance(ctx, str) or not ctx.strip():
                errors.append(f"invalid status check context: {entry!r}")
                continue
            if integration_id != 15368:
                errors.append(
                    f"status check {ctx!r} must pin GitHub Actions integration_id=15368 "
                    f"(found {integration_id!r})"
                )
            if ctx in seen:
                errors.append(f"duplicate required status check context: {ctx!r}")
            seen.add(ctx)
            status_checks.append(ctx)

# Parse .github/workflows/*.yml using stdlib only so no third-party YAML library is needed.
def strip_quotes(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    return value


def expand_job_name(raw_name: str) -> list[str]:
    """Expand simple ternary expressions in workflow job names into emitted check names."""
    match = re.search(
        r"\$\{\{[^}]*&&\s*'([^']*)'\s*\|\|\s*'([^']*)'\s*\}\}",
        raw_name,
    )
    if not match:
        return [raw_name]
    prefix = raw_name[: match.start()]
    suffix = raw_name[match.end() :]
    return [f"{prefix}{match.group(2)}{suffix}", f"{prefix}{match.group(1)}{suffix}"]


def is_if_expr_skipped_on_pr(if_expr: str) -> bool:
    """Return True only when a job `if:` expression provably evaluates to False on pull_request."""
    expr = if_expr.strip()
    if not expr:
        return False
    if expr.startswith("${{") and expr.endswith("}}"):
        expr = expr[3:-2].strip()
    if not expr:
        return False

    tokens = []
    i = 0
    n = len(expr)
    while i < n:
        ch = expr[i]
        if ch.isspace():
            i += 1
            continue
        if expr[i : i + 2] in ("&&", "||", "==", "!=", "<=", ">="):
            tokens.append(("OP", expr[i : i + 2]))
            i += 2
            continue
        if ch in ("(", ")", "!", "<", ">", "[", "]"):
            tokens.append((ch, ch))
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            i += 1
            buf = []
            closed = False
            while i < n:
                if expr[i] == quote:
                    if quote == "'" and i + 1 < n and expr[i + 1] == "'":
                        buf.append("'")
                        i += 2
                        continue
                    closed = True
                    i += 1
                    break
                buf.append(expr[i])
                i += 1
            if not closed:
                return False
            tokens.append(("STR", "".join(buf)))
            continue
        atom_match = re.match(r"[A-Za-z0-9_.*-]+", expr[i:])
        if atom_match:
            tokens.append(("ATOM", atom_match.group(0)))
            i += len(atom_match.group(0))
            continue
        tokens.append(("OTHER", ch))
        i += 1

    pos = 0

    def peek():
        return tokens[pos] if pos < len(tokens) else None

    def consume():
        nonlocal pos
        tok = tokens[pos]
        pos += 1
        return tok

    def skip_balanced(open_tok: str, close_tok: str):
        depth = 0
        while peek() is not None:
            kind, _ = consume()
            if kind == open_tok:
                depth += 1
            elif kind == close_tok:
                depth -= 1
                if depth == 0:
                    return
        raise ValueError("unclosed delimiter")

    def tri_not(val):
        if val is None:
            return None
        return not val

    def tri_and(left, right):
        if left is False or right is False:
            return False
        if left is True and right is True:
            return True
        return None

    def tri_or(left, right):
        if left is True or right is True:
            return True
        if left is False and right is False:
            return False
        return None

    def parse_term():
        tok = peek()
        if tok is None:
            raise ValueError("unexpected end of expression")
        kind, text = tok
        if kind == "STR":
            consume()
            return ("STR", text)
        if kind == "ATOM":
            consume()
            is_complex = False
            while peek() is not None and peek()[0] in ("(", "["):
                is_complex = True
                if peek()[0] == "(":
                    skip_balanced("(", ")")
                else:
                    skip_balanced("[", "]")
                while peek() is not None and peek()[0] == "ATOM":
                    consume()
            if is_complex:
                return ("UNKNOWN", None)
            lower = text.lower()
            if lower == "github.event_name":
                return ("EVENT_NAME", None)
            if lower == "true":
                return ("BOOL", True)
            if lower == "false":
                return ("BOOL", False)
            return ("UNKNOWN", None)
        raise ValueError(f"unexpected token {tok!r}")

    def parse_primary():
        tok = peek()
        if tok is None:
            raise ValueError("unexpected end of expression")
        if tok[0] == "(":
            consume()
            val = parse_or()
            if peek() is None or peek()[0] != ")":
                raise ValueError("missing closing parenthesis")
            consume()
            return val
        lhs = parse_term()
        nxt = peek()
        if nxt is not None and (
            (nxt[0] == "OP" and nxt[1] in ("==", "!=", "<=", ">="))
            or nxt[0] in ("<", ">")
        ):
            op = consume()[1]
            rhs = parse_term()
            if op in ("==", "!="):
                if lhs[0] == "EVENT_NAME" and rhs[0] == "STR":
                    return (rhs[1] == "pull_request") if op == "==" else (rhs[1] != "pull_request")
                if rhs[0] == "EVENT_NAME" and lhs[0] == "STR":
                    return (lhs[1] == "pull_request") if op == "==" else (lhs[1] != "pull_request")
            return None
        if lhs[0] == "BOOL":
            return lhs[1]
        return None

    def parse_unary():
        tok = peek()
        if tok is not None and tok[0] == "!":
            consume()
            return tri_not(parse_unary())
        return parse_primary()

    def parse_and():
        val = parse_unary()
        while peek() == ("OP", "&&"):
            consume()
            val = tri_and(val, parse_unary())
        return val

    def parse_or():
        val = parse_and()
        while peek() == ("OP", "||"):
            consume()
            val = tri_or(val, parse_and())
        return val

    try:
        result = parse_or()
        if pos != len(tokens):
            return False
    except ValueError:
        return False
    return result is False


def parse_workflow_pr_jobs(workflow_path: Path):
    lines = workflow_path.read_text(encoding="utf-8").splitlines()
    in_on = False
    has_pr_trigger = False
    in_jobs = False
    current_job = None
    job_indent = None
    prop_indent = None
    jobs = {}

    for raw_line in lines:
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if indent == 0:
            in_on = False
            in_jobs = False
            current_job = None
            key_match = re.match(r"^(['\"]?)(on|jobs)\1\s*:(.*)$", stripped)
            if key_match:
                key = key_match.group(2)
                rest = key_match.group(3).strip()
                if key == "on":
                    in_on = True
                    if "pull_request" in rest:
                        has_pr_trigger = True
                elif key == "jobs":
                    in_jobs = True
            continue

        if in_on:
            if re.match(r"^(['\"]?)pull_request\1\s*:", stripped) or re.match(
                r"^-\s*['\"]?pull_request['\"]?$", stripped
            ):
                has_pr_trigger = True
            continue

        if in_jobs:
            if job_indent is None or indent == job_indent:
                job_match = re.match(r"^([A-Za-z0-9_-]+)\s*:\s*$", stripped)
                if job_match:
                    job_indent = indent
                    prop_indent = None
                    current_job = job_match.group(1)
                    jobs[current_job] = {"name": current_job, "if": ""}
                    continue
            if current_job is not None and indent > job_indent:
                if prop_indent is None:
                    prop_indent = indent
                if indent == prop_indent:
                    name_match = re.match(r"^name\s*:\s*(.+)$", stripped)
                    if name_match:
                        jobs[current_job]["name"] = strip_quotes(name_match.group(1))
                    if_match = re.match(r"^if\s*:\s*(.+)$", stripped)
                    if if_match:
                        jobs[current_job]["if"] = strip_quotes(if_match.group(1))

    active_pr_names = {}
    skipped_pr_names = {}
    if not has_pr_trigger:
        return active_pr_names, skipped_pr_names

    for job_id, meta in jobs.items():
        is_pr_skipped = is_if_expr_skipped_on_pr(meta["if"])
        for emitted in expand_job_name(meta["name"]):
            target = skipped_pr_names if is_pr_skipped else active_pr_names
            target[emitted] = f"{workflow_path.name}:{job_id}"
    return active_pr_names, skipped_pr_names


active_pr_checks = {}
skipped_pr_checks = {}
if not workflows_dir.is_dir():
    errors.append(f"workflows directory not found: {workflows_dir}")
else:
    for wf in sorted(workflows_dir.glob("*.yml")) + sorted(workflows_dir.glob("*.yaml")):
        active, skipped = parse_workflow_pr_jobs(wf)
        active_pr_checks.update(active)
        skipped_pr_checks.update(skipped)

for ctx in status_checks:
    if ctx in skipped_pr_checks:
        errors.append(
            f"required status check {ctx!r} is skipped on pull_request "
            f"({skipped_pr_checks[ctx]}) and would deadlock merges"
        )
    elif ctx not in active_pr_checks:
        errors.append(
            f"required status check {ctx!r} does not match any active pull_request "
            f"workflow job in {workflows_dir} (found: {sorted(active_pr_checks)})"
        )

if errors:
    for err in errors:
        print(f"DRIFT: {err}", file=sys.stderr)
    sys.exit(1)

print(f"OK: {ruleset_path} is valid and matches pull_request workflows in {workflows_dir}")
for ctx in status_checks:
    print(f"  required check: {ctx} (integration_id=15368, source={active_pr_checks[ctx]})")
optional = sorted(set(active_pr_checks) - set(status_checks))
for ctx in optional:
    print(f"  non-required PR check: {ctx} (source={active_pr_checks[ctx]})")
PY
}

gh_api_get() {
  local endpoint="$1"
  local out_file="$2"
  local err_file="$3"
  if gh api "${GH_API_HEADERS[@]}" "$endpoint" >"$out_file" 2>"$err_file"; then
    return 0
  fi
  return 1
}

classify_gh_error() {
  local err_file="$1"
  local err_text
  err_text="$(cat "$err_file")"
  if grep -Eq 'HTTP 404|404 Not Found|Branch not protected' <<<"$err_text"; then
    echo "404"
  elif grep -Eq 'HTTP 401|HTTP 403|Resource not accessible|Must have admin rights|Bad credentials' <<<"$err_text"; then
    echo "auth"
  else
    echo "other"
  fi
}

audit_live() {
  require_gh
  local tmpdir
  tmpdir="$(mktemp -d)"
  trap 'rm -rf "$tmpdir"' RETURN

  local rulesets_list="$tmpdir/rulesets.json"
  local rulesets_err="$tmpdir/rulesets.err"
  if ! gh_api_get "repos/$REPO/rulesets" "$rulesets_list" "$rulesets_err"; then
    if [[ "$(classify_gh_error "$rulesets_err")" == "auth" ]]; then
      echo "error: failed to read repos/$REPO/rulesets (HTTP 401/403). Repository admin credentials are required." >&2
    else
      echo "error: failed to read repos/$REPO/rulesets:" >&2
    fi
    cat "$rulesets_err" >&2
    return 1
  fi

  local desired_name
  desired_name="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["name"])' "$RULESET_FILE")"

  local matching_ids
  matching_ids="$(python3 - "$rulesets_list" "$desired_name" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
name = sys.argv[2]
ids = [str(r["id"]) for r in data if isinstance(r, dict) and r.get("name") == name]
print("\n".join(ids))
PY
)"

  if [[ -z "$matching_ids" ]]; then
    echo "DRIFT: no live ruleset named '$desired_name' found on $REPO" >&2
    return 1
  fi

  local match_count
  match_count="$(printf '%s\n' "$matching_ids" | wc -l | tr -d ' ')"
  if [[ "$match_count" -ne 1 ]]; then
    echo "DRIFT: expected 1 live ruleset named '$desired_name' on $REPO, found $match_count ($matching_ids)" >&2
    return 1
  fi

  local ruleset_id="$matching_ids"
  local live_ruleset="$tmpdir/live_ruleset.json"
  local live_err="$tmpdir/live_ruleset.err"
  if ! gh_api_get "repos/$REPO/rulesets/$ruleset_id" "$live_ruleset" "$live_err"; then
    echo "error: failed to read repos/$REPO/rulesets/$ruleset_id:" >&2
    cat "$live_err" >&2
    return 1
  fi

  local classic_status="absent"
  local classic_out="$tmpdir/classic.json"
  local classic_err="$tmpdir/classic.err"
  if gh_api_get "repos/$REPO/branches/main/protection" "$classic_out" "$classic_err"; then
    classic_status="present"
  else
    case "$(classify_gh_error "$classic_err")" in
      404)
        classic_status="absent"
        ;;
      auth)
        echo "error: failed to check classic branch protection on $REPO main (HTTP 401/403). Repository admin credentials are required." >&2
        cat "$classic_err" >&2
        return 1
        ;;
      *)
        echo "error: failed to check classic branch protection on $REPO main:" >&2
        cat "$classic_err" >&2
        return 1
        ;;
    esac
  fi

  python3 - "$RULESET_FILE" "$live_ruleset" "$classic_status" "$REPO" "$ruleset_id" <<'PY'
import json
import sys

desired = json.load(open(sys.argv[1], encoding="utf-8"))
live = json.load(open(sys.argv[2], encoding="utf-8"))
classic_status = sys.argv[3]
repo = sys.argv[4]
ruleset_id = sys.argv[5]

diffs = []

for key in ("name", "target", "enforcement"):
    if live.get(key) != desired.get(key):
        diffs.append(f"{key}: expected {desired.get(key)!r}, live {live.get(key)!r}")

def norm_bypass(actors):
    return sorted(
        (
            a.get("actor_id"),
            a.get("actor_type"),
            a.get("bypass_mode"),
        )
        for a in (actors or [])
    )

if norm_bypass(live.get("bypass_actors")) != norm_bypass(desired.get("bypass_actors")):
    diffs.append(
        f"bypass_actors: expected {desired.get('bypass_actors')!r}, live {live.get('bypass_actors')!r}"
    )

desired_ref = (desired.get("conditions") or {}).get("ref_name") or {}
live_ref = (live.get("conditions") or {}).get("ref_name") or {}
for branch_key in ("include", "exclude"):
    if sorted(live_ref.get(branch_key) or []) != sorted(desired_ref.get(branch_key) or []):
        diffs.append(
            f"conditions.ref_name.{branch_key}: expected {sorted(desired_ref.get(branch_key) or [])!r}, "
            f"live {sorted(live_ref.get(branch_key) or [])!r}"
        )

desired_rules = {r["type"]: r for r in desired.get("rules") or []}
live_rules = {r["type"]: r for r in live.get("rules") or []}

if set(live_rules) != set(desired_rules):
    diffs.append(
        f"rules types: expected {sorted(desired_rules)!r}, live {sorted(live_rules)!r}"
    )

for rtype, drule in desired_rules.items():
    lrule = live_rules.get(rtype)
    if lrule is None:
        continue
    dparams = drule.get("parameters") or {}
    lparams = lrule.get("parameters") or {}
    if rtype == "pull_request":
        for pkey, dval in dparams.items():
            if lparams.get(pkey) != dval:
                diffs.append(
                    f"rules.pull_request.parameters.{pkey}: expected {dval!r}, live {lparams.get(pkey)!r}"
                )
    elif rtype == "required_status_checks":
        for pkey in ("strict_required_status_checks_policy", "do_not_enforce_on_create"):
            dval = dparams.get(pkey, False)
            lval = lparams.get(pkey, False)
            if lval != dval:
                diffs.append(
                    f"rules.required_status_checks.parameters.{pkey}: expected {dval!r}, live {lval!r}"
                )
        dchecks = sorted(
            (c["context"], c.get("integration_id"))
            for c in dparams.get("required_status_checks") or []
        )
        lchecks = sorted(
            (c["context"], c.get("integration_id"))
            for c in lparams.get("required_status_checks") or []
        )
        if lchecks != dchecks:
            diffs.append(
                f"rules.required_status_checks: expected {dchecks!r}, live {lchecks!r}"
            )

if classic_status == "present":
    diffs.append(
        "classic branch protection is still enabled on refs/heads/main; remove it so the ruleset is the single governing policy"
    )

if diffs:
    for d in diffs:
        print(f"DRIFT: {d}", file=sys.stderr)
    sys.exit(1)

print(f"OK: live ruleset #{ruleset_id} on {repo} matches {sys.argv[1]} with no drift and no classic branch protection.")
PY
}

apply_live() {
  require_gh
  local tmpdir
  tmpdir="$(mktemp -d)"
  trap 'rm -rf "$tmpdir"' RETURN

  local rulesets_list="$tmpdir/rulesets.json"
  local rulesets_err="$tmpdir/rulesets.err"
  if ! gh_api_get "repos/$REPO/rulesets" "$rulesets_list" "$rulesets_err"; then
    if [[ "$(classify_gh_error "$rulesets_err")" == "auth" ]]; then
      echo "error: failed to read repos/$REPO/rulesets (HTTP 401/403). Repository admin credentials are required." >&2
    else
      echo "error: failed to read repos/$REPO/rulesets:" >&2
    fi
    cat "$rulesets_err" >&2
    return 1
  fi

  local desired_name
  desired_name="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["name"])' "$RULESET_FILE")"

  local matching_ids
  matching_ids="$(python3 - "$rulesets_list" "$desired_name" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
name = sys.argv[2]
ids = [str(r["id"]) for r in data if isinstance(r, dict) and r.get("name") == name]
print("\n".join(ids))
PY
)"

  if [[ -n "$matching_ids" ]]; then
    local match_count
    match_count="$(printf '%s\n' "$matching_ids" | wc -l | tr -d ' ')"
    if [[ "$match_count" -ne 1 ]]; then
      echo "error: found $match_count rulesets named '$desired_name' on $REPO ($matching_ids); resolve duplicates manually." >&2
      return 1
    fi
    local ruleset_id="$matching_ids"
    if [[ "$DRY_RUN" -eq 1 ]]; then
      echo "[dry-run] gh api --method PUT repos/$REPO/rulesets/$ruleset_id --input $RULESET_FILE"
    else
      echo "Updating ruleset #$ruleset_id ('$desired_name') on $REPO..."
      gh api "${GH_API_HEADERS[@]}" --method PUT "repos/$REPO/rulesets/$ruleset_id" --input "$RULESET_FILE" >/dev/null
    fi
  else
    if [[ "$DRY_RUN" -eq 1 ]]; then
      echo "[dry-run] gh api --method POST repos/$REPO/rulesets --input $RULESET_FILE"
    else
      echo "Creating ruleset '$desired_name' on $REPO..."
      gh api "${GH_API_HEADERS[@]}" --method POST "repos/$REPO/rulesets" --input "$RULESET_FILE" >/dev/null
    fi
  fi

  # Remove superseded classic branch protection ONLY after the ruleset is active.
  local classic_out="$tmpdir/classic.json"
  local classic_err="$tmpdir/classic.err"
  if gh_api_get "repos/$REPO/branches/main/protection" "$classic_out" "$classic_err"; then
    if [[ "$DRY_RUN" -eq 1 ]]; then
      echo "[dry-run] gh api --method DELETE repos/$REPO/branches/main/protection"
    else
      echo "Removing superseded classic branch protection on $REPO main..."
      gh api "${GH_API_HEADERS[@]}" --method DELETE "repos/$REPO/branches/main/protection" >/dev/null
    fi
  else
    case "$(classify_gh_error "$classic_err")" in
      404)
        echo "No classic branch protection present on $REPO main."
        ;;
      auth)
        echo "error: failed to inspect classic branch protection on $REPO main (HTTP 401/403). Repository admin credentials are required." >&2
        cat "$classic_err" >&2
        return 1
        ;;
      *)
        echo "error: failed to inspect classic branch protection on $REPO main:" >&2
        cat "$classic_err" >&2
        return 1
        ;;
    esac
  fi

  if [[ "$DRY_RUN" -eq 0 ]]; then
    audit_live
  fi
}

case "$SUBCOMMAND" in
  audit-local)
    audit_local
    ;;
  audit)
    audit_local
    audit_live
    ;;
  apply)
    audit_local
    apply_live
    ;;
esac
