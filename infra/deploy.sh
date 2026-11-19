#!/usr/bin/env bash
# Deploy the SEC434 demo environment with OPERATOR credentials (not the agent role).
#
#   infra/deploy.sh [--home us-east-1] [--second eu-west-1] [--bucket <existing-or-new-config-bucket>]
#                   [--agent-principal <arn>] [--org] [--proactive]
#
# Creates:
#   sec434-workload        in HOME and SECOND Regions (recorder, delivery channel, rules, remediation configs)
#   sec434-org-guard-rules in HOME Region (the two Organizations Custom Policy / Guard rules)
#   sec434-aggregator      in HOME Region (Config aggregator over both Regions + the agent IAM role)
#   sec434-proactive-rules in HOME Region (ONLY with --proactive; the Build 4 PROACTIVE-mode S3 Guard rule)
#
# Idempotent: uses `cloudformation deploy` (create-or-update). Safe to re-run.
set -euo pipefail

HOME_REGION="us-east-1"
SECOND_REGION="eu-west-1"
BUCKET=""
AGENT_PRINCIPAL=""
MODE="ACCOUNT"
DEPLOY_PROACTIVE="false"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --home) HOME_REGION="$2"; shift 2 ;;
    --second) SECOND_REGION="$2"; shift 2 ;;
    --bucket) BUCKET="$2"; shift 2 ;;
    --agent-principal) AGENT_PRINCIPAL="$2"; shift 2 ;;
    --org) MODE="ORGANIZATION"; shift ;;
    --proactive) DEPLOY_PROACTIVE="true"; shift ;;
    *) echo "unknown arg $1" >&2; exit 2 ;;
  esac
done

HERE="$(cd "$(dirname "$0")" && pwd)"
ACCOUNT="$(aws sts get-caller-identity --query Account --output text)"
CALLER_ARN="$(aws sts get-caller-identity --query Arn --output text)"
# assumed-role session ARN -> role ARN, so the trust policy survives session rotation
if [[ -z "$AGENT_PRINCIPAL" ]]; then
  if [[ "$CALLER_ARN" == arn:*:sts::*:assumed-role/* ]]; then
    ROLE_NAME="$(echo "$CALLER_ARN" | cut -d/ -f2)"
    AGENT_PRINCIPAL="arn:aws:iam::${ACCOUNT}:role/${ROLE_NAME}"
  else
    AGENT_PRINCIPAL="$CALLER_ARN"
  fi
fi
log() { printf '\033[1;32m[deploy]\033[0m %s\n' "$*"; }
log "account=$ACCOUNT home=$HOME_REGION second=$SECOND_REGION agent-principal=$AGENT_PRINCIPAL mode=$MODE"

# ------------------------------------------------------------------ delivery bucket
CREATE_BUCKET="false"
if [[ -z "$BUCKET" ]]; then
  # reuse an existing Config delivery channel bucket from ANY enabled Region (delivery buckets
  # are account-wide; Config in other Regions can write to it)
  # NOTE: --region is explicit everywhere; broker-vended profiles often have no default region and a
  # silent failure here previously sent us down the create-bucket path.
  REGIONS="$(aws ec2 describe-regions --region "$HOME_REGION" --query 'Regions[].RegionName' --output text)" \
    || { echo "ERROR: ec2:DescribeRegions failed; pass --bucket explicitly" >&2; exit 1; }
  for R in $REGIONS; do
    B="$(aws configservice describe-delivery-channels --region "$R" --query 'DeliveryChannels[0].s3BucketName' --output text 2>/dev/null || true)"
    if [[ -n "$B" && "$B" != "None" ]]; then BUCKET="$B"; log "found existing Config delivery bucket $B in $R"; break; fi
  done
fi
if [[ -z "$BUCKET" ]]; then
  BUCKET="config-${ACCOUNT}-sec434"
  if aws s3api head-bucket --bucket "$BUCKET" >/dev/null 2>&1; then
    # Bucket exists. If it has no policy it is an orphan from a rolled-back run (the bucket is
    # retained on rollback, its BucketPolicy is not) and Config will refuse to deliver to it.
    if ! aws s3api get-bucket-policy --bucket "$BUCKET" >/dev/null 2>&1; then
      if [[ -z "$(aws s3api list-objects-v2 --bucket "$BUCKET" --max-keys 1 --query 'Contents[0].Key' --output text 2>/dev/null | grep -v '^None$')" ]]; then
        log "$BUCKET exists without a bucket policy and is empty (orphan of a failed run); deleting so the stack recreates it"
        aws s3api delete-bucket --bucket "$BUCKET"
        CREATE_BUCKET="true"
      else
        echo "ERROR: $BUCKET exists, is non-empty and has no bucket policy. Fix the policy or pass --bucket." >&2; exit 1
      fi
    fi
  else
    CREATE_BUCKET="true"
  fi
fi
log "delivery bucket=$BUCKET (create=$CREATE_BUCKET)"

# ------------------------------------------------------------------ guard: delivery-channel bucket match
# AWS Config allows ONE delivery channel per Region. If a Region already has the sec434-delivery
# channel pointing at a DIFFERENT bucket than $BUCKET, the stack update tries to repoint the single
# channel and CloudFormation hangs waiting for it to stabilize (NotStabilized), then rolls back ~1h
# later. Detect that mismatch up front and fail fast with the fix, instead of letting it stall.
for R in "$HOME_REGION" "$SECOND_REGION"; do
  LIVE_B="$(aws configservice describe-delivery-channels --region "$R" \
    --query 'DeliveryChannels[0].s3BucketName' --output text 2>/dev/null || true)"
  if [[ -n "$LIVE_B" && "$LIVE_B" != "None" && "$LIVE_B" != "$BUCKET" ]]; then
    echo "ERROR: $R already has a Config delivery channel on bucket '$LIVE_B', but this deploy" >&2
    echo "       would set bucket '$BUCKET'. AWS Config permits one channel per Region, so the" >&2
    echo "       stack update would stall (NotStabilized) trying to repoint it." >&2
    echo "       Fix: re-run WITHOUT --bucket (auto-discovers '$LIVE_B'), or pass --bucket $LIVE_B." >&2
    exit 1
  fi
done

# ------------------------------------------------------------------ guard: clear failed stacks
# `deploy` cannot update a stack in ROLLBACK_COMPLETE; delete it first (nothing was created).
clear_failed() {
  local region="$1" name="$2"
  local st
  st="$(aws cloudformation describe-stacks --region "$region" --stack-name "$name" --query 'Stacks[0].StackStatus' --output text 2>/dev/null || true)"
  case "$st" in
    ROLLBACK_IN_PROGRESS|DELETE_IN_PROGRESS)
      log "$name in $region is $st; waiting for it to settle"
      aws cloudformation wait stack-delete-complete --region "$region" --stack-name "$name" 2>/dev/null || true
      st="$(aws cloudformation describe-stacks --region "$region" --stack-name "$name" --query 'Stacks[0].StackStatus' --output text 2>/dev/null || true)" ;;
  esac
  if [[ "$st" == "ROLLBACK_COMPLETE" || "$st" == "CREATE_FAILED" || "$st" == "CREATE_IN_PROGRESS" ]]; then
    log "$name in $region is $st; deleting it before redeploy (nothing usable was created)"
    aws cloudformation delete-stack --region "$region" --stack-name "$name"
    aws cloudformation wait stack-delete-complete --region "$region" --stack-name "$name"
  fi
}
for R in "$HOME_REGION" "$SECOND_REGION"; do clear_failed "$R" sec434-workload; done
clear_failed "$HOME_REGION" sec434-aggregator

# ------------------------------------------------------------------ guard: one recorder per Region
for R in "$HOME_REGION" "$SECOND_REGION"; do
  EXISTING="$(aws configservice describe-configuration-recorders --region "$R" --query 'ConfigurationRecorders[0].name' --output text 2>/dev/null || true)"
  if [[ -n "$EXISTING" && "$EXISTING" != "None" && "$EXISTING" != "sec434-recorder" ]]; then
    echo "ERROR: $R already has a Config recorder named '$EXISTING'. A Region allows one recorder." >&2
    echo "       Pick another Region with --home/--second, or import that recorder manually." >&2
    exit 1
  fi
done

# ------------------------------------------------------------------ workload stacks
deploy_workload() {
  local region="$1" create_bucket="$2" record_global="$3"
  log "deploying sec434-workload in $region"
  aws cloudformation deploy --region "$region" --stack-name sec434-workload \
    --template-file "$HERE/workload-baseline.yaml" --capabilities CAPABILITY_NAMED_IAM \
    --no-fail-on-empty-changeset \
    --tags Owner=platform-governance Purpose=sec434-demo \
    --parameter-overrides DeliveryBucketName="$BUCKET" CreateDeliveryBucket="$create_bucket" RecordGlobalResources="$record_global"
}
deploy_workload "$HOME_REGION" "$CREATE_BUCKET" "true"
deploy_workload "$SECOND_REGION" "false" "false"

# ------------------------------------------------------------------ Organizations Guard rules (home Region only)
# ORG-001 / ORG-002 live in their own stack: they are home-Region-only and need only the recorder
# (which the workload stack above creates), NOT the delivery channel. Keeping them separate avoids
# entangling them with the single-per-Region delivery channel, whose stabilization previously
# stalled workload-stack updates.
clear_failed "$HOME_REGION" sec434-org-guard-rules
log "deploying sec434-org-guard-rules in $HOME_REGION"
aws cloudformation deploy --region "$HOME_REGION" --stack-name sec434-org-guard-rules \
  --template-file "$HERE/org-guard-rules.yaml" --capabilities CAPABILITY_NAMED_IAM \
  --no-fail-on-empty-changeset \
  --tags Owner=platform-governance Purpose=sec434-demo

# ------------------------------------------------------------------ proactive rule (opt-in, home Region only)
# The Build 4 proactive beat needs a PROACTIVE-mode Custom Policy rule. It is demo-only (used by
# `agent --mode proactive` with StartResourceEvaluation), NOT part of the always-on baseline, so
# it deploys only when --proactive is passed. Standalone stack: like the Org rules it needs only
# the recorder, not the delivery channel. Scoped to AWS::S3::Bucket because AWS Config proactive
# evaluation does not support AWS::EC2::SecurityGroup.
if [[ "$DEPLOY_PROACTIVE" == "true" ]]; then
  clear_failed "$HOME_REGION" sec434-proactive-rules
  log "deploying sec434-proactive-rules in $HOME_REGION"
  aws cloudformation deploy --region "$HOME_REGION" --stack-name sec434-proactive-rules \
    --template-file "$HERE/proactive-rules.yaml" --capabilities CAPABILITY_NAMED_IAM \
    --no-fail-on-empty-changeset \
    --tags Owner=platform-governance Purpose=sec434-demo
fi

# ------------------------------------------------------------------ aggregator + agent role
log "deploying sec434-aggregator in $HOME_REGION"
EXTRA=()
[[ "$MODE" == "ORGANIZATION" ]] && EXTRA+=(AggregationMode=ORGANIZATION)
aws cloudformation deploy --region "$HOME_REGION" --stack-name sec434-aggregator \
  --template-file "$HERE/org-aggregator.yaml" --capabilities CAPABILITY_NAMED_IAM \
  --no-fail-on-empty-changeset \
  --tags Owner=platform-governance Purpose=sec434-demo \
  --parameter-overrides AgentPrincipalArn="$AGENT_PRINCIPAL" SourceRegions="${HOME_REGION},${SECOND_REGION}" ${EXTRA[@]+"${EXTRA[@]}"}

ROLE_ARN="$(aws cloudformation describe-stacks --region "$HOME_REGION" --stack-name sec434-aggregator --query 'Stacks[0].Outputs[?OutputKey==`AgentRoleArn`].OutputValue' --output text)"
cat <<EOF

Deployed.
  Regions governed : $HOME_REGION (home), $SECOND_REGION
  Aggregator       : sec434-org-aggregator ($HOME_REGION)
  Agent role       : $ROLE_ARN

Next:
  1. Add an agent profile that assumes the role (operator profile as source):
       [profile sec434-agent]
       role_arn = $ROLE_ARN
       source_profile = ${AWS_PROFILE:-default}
       region = $HOME_REGION
  2. Seed drift in each Region:  AWS_REGION=$HOME_REGION infra/seed-drift.sh ; AWS_REGION=$SECOND_REGION infra/seed-drift.sh
  3. Run the agent:              AWS_PROFILE=sec434-agent uv run agent "Which S3 buckets are public?"
EOF
