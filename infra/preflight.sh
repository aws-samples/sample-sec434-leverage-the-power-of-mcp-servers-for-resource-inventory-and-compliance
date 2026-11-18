#!/usr/bin/env bash
# Read-only pre-flight for a rehearsal or the talk. Changes nothing. Checks the three things that
# broke the 2026-10-27 dry run:
#   1. credentials: who each profile is and how long its session has left (secrets never printed)
#   2. drift: the web-tier SG has >=2 Config history points in the last 7 days, per Region
#      (otherwise Build 2's "what changed in the last 7 days" has nothing to diff)
#   3. proactive: the pre-deployed Guard rule Build 4 validates against exists in the home Region
#
#   infra/preflight.sh [--operator config-mcp-demo] [--agent sec434-agent] [--home us-east-1] [--second eu-west-1]
#
# Exit 0 = ready, 1 = something to fix (each failure prints the one command that fixes it).
set -uo pipefail

OPERATOR=config-mcp-demo
AGENT=sec434-agent
HOME_REGION=us-east-1
SECOND_REGION=eu-west-1
MIN_HOURS=2
while [[ $# -gt 0 ]]; do
  case "$1" in
    --operator) OPERATOR="$2"; shift 2 ;;
    --agent) AGENT="$2"; shift 2 ;;
    --home) HOME_REGION="$2"; shift 2 ;;
    --second) SECOND_REGION="$2"; shift 2 ;;
    --min-hours) MIN_HOURS="$2"; shift 2 ;;
    *) echo "unknown arg $1" >&2; exit 2 ;;
  esac
done
# An exported AWS_PROFILE would silently override every --profile below's source; clear it.
unset AWS_PROFILE AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN

FAIL=0
ok()   { printf '  \033[1;32mOK\033[0m   %s\n' "$*"; }
bad()  { printf '  \033[1;31mFIX\033[0m  %s\n' "$*"; FAIL=1; }
warn() { printf '  \033[1;33mWARN\033[0m %s\n' "$*"; }
hdr()  { printf '\n\033[1m%s\033[0m\n' "$*"; }

# Minutes until a profile's credentials expire; "none" for non-expiring, "" on failure.
# Only the Expiration field is extracted; the keys never reach stdout.
minutes_left() {
  aws configure export-credentials --profile "$1" --format process 2>/dev/null | python3 -c '
import json, sys, datetime as d
try:
    exp = json.load(sys.stdin).get("Expiration")
except Exception:
    sys.exit(0)
if not exp:
    print("none"); sys.exit(0)
t = d.datetime.fromisoformat(exp.replace("Z", "+00:00"))
print(int((t - d.datetime.now(d.timezone.utc)).total_seconds() // 60))'
}

hdr "1. Credentials"
for p in "$OPERATOR" "$AGENT"; do
  arn="$(aws sts get-caller-identity --profile "$p" --query Arn --output text 2>/dev/null)"
  if [[ -z "$arn" ]]; then
    bad "$p: no valid credentials. Log in to your identity provider for this profile (aws sso login, or your broker), then re-run."
    continue
  fi
  left="$(minutes_left "$p")"
  src="$(aws configure get source_profile --profile "$p" 2>/dev/null)"
  if [[ -n "$src" ]]; then
    # role_arn + source_profile: the SDK re-assumes the role whenever this session runs out (role
    # chaining caps it at 1h; that is fine). The SOURCE profile's lifetime is the real limit.
    ok "$p -> $arn (${left:-?} min; auto-renews from $src)"
  elif [[ "$left" == "none" ]]; then
    ok "$p -> $arn (no expiry)"
  elif [[ -z "$left" ]]; then
    warn "$p -> $arn (could not read expiry)"
  elif (( left < MIN_HOURS * 60 )); then
    if [[ -n "$(aws configure get credential_process --profile "$p" 2>/dev/null)" ]]; then
      ok "$p -> $arn (${left} min; credential_process re-mints it automatically)"
    else
      bad "$p -> $arn expires in ${left} min and will NOT renew itself. Re-run your SSO login (or use a credential_process profile) before starting."
    fi
  else
    ok "$p -> $arn, $((left / 60))h$((left % 60))m left"
  fi
done
case "$(aws sts get-caller-identity --profile "$AGENT" --query Arn --output text 2>/dev/null)" in
  *sec434-posture-agent*) ok "$AGENT is the least-privilege agent role (what the agent runs as)" ;;
  "") ;;
  *) bad "$AGENT is NOT the sec434-posture-agent role; check its role_arn" ;;
esac
if ! aws sts get-caller-identity --profile "$OPERATOR" >/dev/null 2>&1; then
  echo; echo "Not ready: no operator credentials, so the account checks below were skipped."; exit 1
fi

hdr "2. Drift history (web-tier SG, last 7 days)"
since="$(python3 -c 'import datetime as d; print((d.datetime.now(d.timezone.utc)-d.timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ"))')"
for r in "$HOME_REGION" "$SECOND_REGION"; do
  sg="$(aws configservice select-resource-config --profile "$OPERATOR" --region "$r" \
        --expression "SELECT resourceId WHERE resourceType = 'AWS::EC2::SecurityGroup' AND resourceName = 'web-tier'" \
        --query 'Results[0]' --output text 2>/dev/null | python3 -c 'import json,sys
s=sys.stdin.read().strip()
print(json.loads(s)["resourceId"] if s and s != "None" else "")' 2>/dev/null)"
  if [[ -z "$sg" ]]; then
    bad "$r: no web-tier SG recorded by Config. Seed it: AWS_PROFILE=$OPERATOR AWS_REGION=$r infra/seed-drift.sh"
    continue
  fi
  n="$(aws configservice get-resource-config-history --profile "$OPERATOR" --region "$r" \
        --resource-type AWS::EC2::SecurityGroup --resource-id "$sg" --earlier-time "$since" \
        --query 'length(configurationItems)' --output text 2>/dev/null)"
  open22="$(aws configservice select-resource-config --profile "$OPERATOR" --region "$r" \
        --expression "SELECT configuration.ipPermissions WHERE resourceId = '$sg'" \
        --query 'Results[0]' --output text 2>/dev/null | grep -c '0.0.0.0/0' )"
  if [[ "${n:-0}" =~ ^[0-9]+$ ]] && (( n >= 2 )); then
    ok "$r: $sg has $n history points since $since"
  else
    bad "$r: $sg has ${n:-0} history point(s) in 7 days; Build 2 needs >=2. Re-drift (then wait ~10 min): AWS_PROFILE=$OPERATOR AWS_REGION=$r infra/seed-drift.sh"
  fi
  [[ "$open22" -ge 1 ]] || warn "$r: $sg is not currently open to 0.0.0.0/0 (remediated?); the hook question will find nothing here"
done

hdr "3. Proactive rule (Build 4 validates against this)"
modes="$(aws configservice describe-config-rules --profile "$OPERATOR" --region "$HOME_REGION" \
          --config-rule-names sec434-proactive-s3-public-access \
          --query 'ConfigRules[0].EvaluationModes[].Mode' --output text 2>/dev/null)"
if [[ "$modes" == *PROACTIVE* ]]; then
  ok "sec434-proactive-s3-public-access exists in $HOME_REGION (modes: $modes)"
else
  bad "sec434-proactive-s3-public-access missing in $HOME_REGION. Deploy it: AWS_PROFILE=$OPERATOR infra/deploy.sh --home $HOME_REGION --second $SECOND_REGION --proactive"
fi

echo
if (( FAIL )); then echo "Not ready: fix the FIX lines above."; else echo "Ready."; fi
exit $FAIL
