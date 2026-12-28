#!/usr/bin/env bash
# Automated tests for scripts/github-ruleset.sh and .github/rulesets/main.json.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT="$ROOT/scripts/github-ruleset.sh"
RULESET="$ROOT/.github/rulesets/main.json"

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

assert_eq() {
  local expected="$1"
  local actual="$2"
  local msg="$3"
  if [[ "$expected" != "$actual" ]]; then
    fail "$msg (expected '$expected', got '$actual')"
  fi
}

# 1. Real repository ruleset passes audit-local
"$SCRIPT" audit-local >/dev/null || fail "audit-local should pass on real ruleset"

# 2. PR-skipped job (Deploy to GitHub Pages) must be rejected
python3 - "$RULESET" "$TMPDIR/skipped-job.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
for r in data["rules"]:
    if r["type"] == "required_status_checks":
        r["parameters"]["required_status_checks"].append(
            {"context": "Deploy to GitHub Pages", "integration_id": 15368}
        )
json.dump(data, open(sys.argv[2], "w"))
PY
if "$SCRIPT" audit-local --ruleset "$TMPDIR/skipped-job.json" >/dev/null 2>&1; then
  fail "audit-local should reject PR-skipped job 'Deploy to GitHub Pages'"
fi

# 3. Renamed / missing workflow job must be detected as drift
python3 - "$RULESET" "$TMPDIR/renamed-job.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
for r in data["rules"]:
    if r["type"] == "required_status_checks":
        r["parameters"]["required_status_checks"][0]["context"] = "Renamed CI check"
json.dump(data, open(sys.argv[2], "w"))
PY
if "$SCRIPT" audit-local --ruleset "$TMPDIR/renamed-job.json" >/dev/null 2>&1; then
  fail "audit-local should reject unknown workflow job name"
fi

# 4. Non-GitHub-Actions integration_id must be rejected
python3 - "$RULESET" "$TMPDIR/bad-app.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
for r in data["rules"]:
    if r["type"] == "required_status_checks":
        r["parameters"]["required_status_checks"][0]["integration_id"] = 99999
json.dump(data, open(sys.argv[2], "w"))
PY
if "$SCRIPT" audit-local --ruleset "$TMPDIR/bad-app.json" >/dev/null 2>&1; then
  fail "audit-local should reject non-15368 integration_id"
fi

# 4b. Mixed-event expression that still runs on pull_request must NOT be marked skipped
MIXED_WF_DIR="$TMPDIR/workflows-mixed"
mkdir -p "$MIXED_WF_DIR"
cp "$ROOT/.github/workflows/"*.yml "$MIXED_WF_DIR/"
python3 - "$MIXED_WF_DIR/ci.yml" <<'PY'
from pathlib import Path
import sys

wf = Path(sys.argv[1])
text = wf.read_text(encoding="utf-8")
marker = "  verify:\n"
assert marker in text, "verify job not found in ci.yml"
replacement = (
    "  verify:\n"
    "    if: github.event_name == 'workflow_dispatch' || github.event_name != 'push'\n"
)
wf.write_text(text.replace(marker, replacement, 1), encoding="utf-8")
PY
"$SCRIPT" audit-local --workflows-dir "$MIXED_WF_DIR" >/dev/null || \
  fail "audit-local should treat mixed-event condition (workflow_dispatch || != push) as active on pull_request"

# 4c. Mixed-event expression that actually excludes pull_request must still be rejected
SKIP_WF_DIR="$TMPDIR/workflows-skip"
mkdir -p "$SKIP_WF_DIR"
cp "$ROOT/.github/workflows/"*.yml "$SKIP_WF_DIR/"
python3 - "$SKIP_WF_DIR/ci.yml" <<'PY'
from pathlib import Path
import sys

wf = Path(sys.argv[1])
text = wf.read_text(encoding="utf-8")
marker = "  verify:\n"
assert marker in text, "verify job not found in ci.yml"
replacement = (
    "  verify:\n"
    "    if: github.ref == 'refs/heads/main' && (github.event_name == 'push' || github.event_name == 'workflow_dispatch')\n"
)
wf.write_text(text.replace(marker, replacement, 1), encoding="utf-8")
PY
if "$SCRIPT" audit-local --workflows-dir "$SKIP_WF_DIR" >/dev/null 2>&1; then
  fail "audit-local should reject required job gated to push/workflow_dispatch only"
fi

# 5. Mock gh CLI to test live audit and idempotent apply
MOCK_BIN="$TMPDIR/bin"
STATE_DIR="$TMPDIR/state"
mkdir -p "$MOCK_BIN" "$STATE_DIR"

cat >"$MOCK_BIN/gh" <<'MOCK'
#!/usr/bin/env python3
import json
import os
import sys
from pathlib import Path

state_dir = Path(os.environ["MOCK_GH_STATE"])
log_file = state_dir / "calls.log"
rulesets_file = state_dir / "rulesets.json"
classic_file = state_dir / "classic.json"

args = sys.argv[1:]
if not args or args[0] != "api":
    sys.exit("mock gh only supports 'gh api'")

method = "GET"
input_file = None
endpoint = None
i = 1
while i < len(args):
    a = args[i]
    if a == "--method":
        method = args[i + 1].upper()
        i += 2
    elif a == "--input":
        input_file = args[i + 1]
        i += 2
    elif a in ("-H", "--header"):
        i += 2
    elif not a.startswith("-"):
        endpoint = a
        i += 1
    else:
        i += 1

with log_file.open("a", encoding="utf-8") as fh:
    fh.write(f"{method} {endpoint}\n")

rulesets = json.loads(rulesets_file.read_text()) if rulesets_file.exists() else {}

if endpoint.endswith("/rulesets") and method == "GET":
    summary = [
        {"id": int(rid), "name": r["name"], "target": r["target"], "enforcement": r["enforcement"]}
        for rid, r in rulesets.items()
    ]
    print(json.dumps(summary))
    sys.exit(0)

if endpoint.endswith("/rulesets") and method == "POST":
    payload = json.loads(Path(input_file).read_text())
    new_id = max((int(k) for k in rulesets), default=100) + 1
    payload["id"] = new_id
    rulesets[str(new_id)] = payload
    rulesets_file.write_text(json.dumps(rulesets))
    print(json.dumps(payload))
    sys.exit(0)

if "/rulesets/" in endpoint:
    rid = endpoint.rsplit("/", 1)[-1]
    if method == "GET":
        if rid not in rulesets:
            print("gh: Not Found (HTTP 404)", file=sys.stderr)
            sys.exit(1)
        print(json.dumps(rulesets[rid]))
        sys.exit(0)
    if method == "PUT":
        payload = json.loads(Path(input_file).read_text())
        payload["id"] = int(rid)
        rulesets[rid] = payload
        rulesets_file.write_text(json.dumps(rulesets))
        print(json.dumps(payload))
        sys.exit(0)

if endpoint.endswith("/branches/main/protection"):
    if method == "GET":
        if classic_file.exists():
            print(classic_file.read_text())
            sys.exit(0)
        print("gh: Branch not protected (HTTP 404)", file=sys.stderr)
        sys.exit(1)
    if method == "DELETE":
        if classic_file.exists():
            classic_file.unlink()
            sys.exit(0)
        print("gh: Branch not protected (HTTP 404)", file=sys.stderr)
        sys.exit(1)

print(f"mock gh unhandled: {method} {endpoint}", file=sys.stderr)
sys.exit(1)
MOCK
chmod +x "$MOCK_BIN/gh"

export PATH="$MOCK_BIN:$PATH"
export MOCK_GH_STATE="$STATE_DIR"

# 5a. Live audit fails when ruleset is missing
if "$SCRIPT" audit --repo joshlacal/catbird-mls-web >/dev/null 2>&1; then
  fail "audit should fail when no live ruleset exists"
fi

# 5b. Dry-run apply prints POST without creating state
dry_out="$("$SCRIPT" apply --dry-run --repo joshlacal/catbird-mls-web)"
grep -q '\[dry-run\] gh api --method POST repos/joshlacal/catbird-mls-web/rulesets' <<<"$dry_out" || \
  fail "apply --dry-run should preview POST"
[[ ! -f "$STATE_DIR/rulesets.json" ]] || fail "apply --dry-run must not write state"

# 5c. Apply creates ruleset and removes classic branch protection if present
echo '{"enabled":true}' >"$STATE_DIR/classic.json"
"$SCRIPT" apply --repo joshlacal/catbird-mls-web >/dev/null || fail "initial apply should succeed"
[[ ! -f "$STATE_DIR/classic.json" ]] || fail "apply should remove classic branch protection"

# 5d. Audit passes with exit 0 on converged state
"$SCRIPT" audit --repo joshlacal/catbird-mls-web >/dev/null || fail "audit should pass after apply"

# 5e. Re-running apply is idempotent (uses PUT, not POST)
: >"$STATE_DIR/calls.log"
"$SCRIPT" apply --repo joshlacal/catbird-mls-web >/dev/null || fail "second apply should succeed"
grep -q '^PUT repos/joshlacal/catbird-mls-web/rulesets/101$' "$STATE_DIR/calls.log" || \
  fail "second apply should update existing ruleset via PUT"

# 5f. Audit detects classic branch protection drift
echo '{"enabled":true}' >"$STATE_DIR/classic.json"
if "$SCRIPT" audit --repo joshlacal/catbird-mls-web >/dev/null 2>&1; then
  fail "audit should fail when classic branch protection is present"
fi
rm -f "$STATE_DIR/classic.json"

# 5g. Audit detects bypass_actors drift
python3 - "$STATE_DIR/rulesets.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
data["101"]["bypass_actors"] = [{"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"}]
json.dump(data, open(sys.argv[1], "w"))
PY
if "$SCRIPT" audit --repo joshlacal/catbird-mls-web >/dev/null 2>&1; then
  fail "audit should fail when live bypass_actors drifts from template"
fi

echo "PASS: all catbird-mls-web github-ruleset tests passed."
