#!/usr/bin/env bash
# Seed the demo with deliberately non-compliant resources and a drift history.
# Idempotent. Customer-style names only. Run with operator (NOT agent) credentials.
#
#   infra/seed-drift.sh [--region us-east-1] [--suffix <unique>] [--reset]
#
# Creates:
#   s3://acme-marketing-assets-<suffix>   public-access-block OFF, no default encryption, no Owner tag
#   s3://acme-payments-ledger-<suffix>    compliant (contrast)
#   sg  web-tier                           443 from anywhere, then SSH 22 from 10.0.0.0/8, then
#                                          *drifted* to 22 from 0.0.0.0/0 — two Config history points
#   sg  bastion                            SSH 22 from 0.0.0.0/0 ON PURPOSE, tagged
#                                          PostureException=EC2-SG-001: the accepted exception the
#                                          agent must report and never fix (contrast with web-tier)
#   --reset puts the SG back to the compliant state so the drift can be replayed before a run.
set -euo pipefail

REGION="${AWS_REGION:-us-east-1}"
SUFFIX="$(aws sts get-caller-identity --query Account --output text | tail -c 5)"
SUFFIX_DEFAULT=1
RESET=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --region) REGION="$2"; shift 2 ;;
    --suffix) SUFFIX="$2"; SUFFIX_DEFAULT=0; shift 2 ;;
    --reset) RESET=1; shift ;;
    *) echo "unknown arg $1" >&2; exit 2 ;;
  esac
done
export AWS_REGION="$REGION"
# S3 bucket names are global: the default suffix is the account tail, plus the Region prefix
# ("eu", "ap", ...) outside the home Region so a second Region doesn't collide with the first.
if [[ "$SUFFIX_DEFAULT" == 1 && "$REGION" != "us-east-1" ]]; then SUFFIX="${SUFFIX}-${REGION%%-*}"; fi
PUBLIC_BUCKET="acme-marketing-assets-${SUFFIX}"
GOOD_BUCKET="acme-payments-ledger-${SUFFIX}"

log() { printf '\033[1;34m[seed]\033[0m %s\n' "$*"; }

bucket_exists() { aws s3api head-bucket --bucket "$1" >/dev/null 2>&1; }
create_bucket() {
  if [[ "$REGION" == "us-east-1" ]]; then
    aws s3api create-bucket --bucket "$1" >/dev/null
  else
    aws s3api create-bucket --bucket "$1" --create-bucket-configuration LocationConstraint="$REGION" >/dev/null
  fi
}

# ------------------------------------------------------------------ buckets
if ! bucket_exists "$PUBLIC_BUCKET"; then
  log "creating non-compliant bucket $PUBLIC_BUCKET"
  create_bucket "$PUBLIC_BUCKET"
fi
# Make it non-compliant on purpose: PAB off (bucket stays private via account-level PAB + ACLs,
# but Config's S3_BUCKET_LEVEL_PUBLIC_ACCESS_PROHIBITED and our S3-001 rule will flag it).
aws s3api put-public-access-block --bucket "$PUBLIC_BUCKET" --public-access-block-configuration \
  BlockPublicAcls=false,IgnorePublicAcls=false,BlockPublicPolicy=false,RestrictPublicBuckets=false
aws s3api delete-bucket-encryption --bucket "$PUBLIC_BUCKET" 2>/dev/null || true
aws s3api delete-bucket-tagging --bucket "$PUBLIC_BUCKET" 2>/dev/null || true

if ! bucket_exists "$GOOD_BUCKET"; then
  log "creating compliant bucket $GOOD_BUCKET"
  create_bucket "$GOOD_BUCKET"
fi
aws s3api put-public-access-block --bucket "$GOOD_BUCKET" --public-access-block-configuration \
  BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
aws s3api put-bucket-encryption --bucket "$GOOD_BUCKET" --server-side-encryption-configuration \
  '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}'
aws s3api put-bucket-tagging --bucket "$GOOD_BUCKET" --tagging 'TagSet=[{Key=Owner,Value=payments-team}]'

# ------------------------------------------------------------------ security group with drift
VPC_ID="$(aws ec2 describe-vpcs --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text)"
if [[ "$VPC_ID" == "None" || -z "$VPC_ID" ]]; then
  log "no default VPC in $REGION; creating one"
  VPC_ID="$(aws ec2 create-default-vpc --query 'Vpc.VpcId' --output text)"
fi
SG_ID="$(aws ec2 describe-security-groups --filters Name=group-name,Values=web-tier Name=vpc-id,Values="$VPC_ID" \
  --query 'SecurityGroups[0].GroupId' --output text 2>/dev/null || true)"
if [[ "$SG_ID" == "None" || -z "$SG_ID" ]]; then
  log "creating security group web-tier"
  SG_ID="$(aws ec2 create-security-group --group-name web-tier --description "web tier" --vpc-id "$VPC_ID" \
    --tag-specifications 'ResourceType=security-group,Tags=[{Key=Owner,Value=web-team}]' \
    --query GroupId --output text)"
  aws ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol tcp --port 443 --cidr 0.0.0.0/0 >/dev/null
fi

# ------------------------------------------------------------------ the accepted exception
# A bastion legitimately needs SSH from the internet. The owner records that decision on the
# resource (tag PostureException=EC2-SG-001). Config still says NON_COMPLIANT; the posture
# server reports it as EXCEPTED and refuses to remediate it. Not touched by --reset.
BASTION_ID="$(aws ec2 describe-security-groups --filters Name=group-name,Values=bastion Name=vpc-id,Values="$VPC_ID" \
  --query 'SecurityGroups[0].GroupId' --output text 2>/dev/null || true)"
if [[ "$BASTION_ID" == "None" || -z "$BASTION_ID" ]]; then
  log "creating security group bastion (SSH open on purpose, tagged PostureException=EC2-SG-001)"
  BASTION_ID="$(aws ec2 create-security-group --group-name bastion --description "bastion host" --vpc-id "$VPC_ID" \
    --tag-specifications 'ResourceType=security-group,Tags=[{Key=Owner,Value=platform-team},{Key=PostureException,Value=EC2-SG-001}]' \
    --query GroupId --output text)"
fi
aws ec2 create-tags --resources "$BASTION_ID" --tags Key=PostureException,Value=EC2-SG-001 Key=Owner,Value=platform-team
aws ec2 authorize-security-group-ingress --group-id "$BASTION_ID" --protocol tcp --port 22 --cidr 0.0.0.0/0 >/dev/null 2>&1 || true

# state A (compliant): SSH from the corporate range only
aws ec2 revoke-security-group-ingress --group-id "$SG_ID" --protocol tcp --port 22 --cidr 0.0.0.0/0 >/dev/null 2>&1 || true
aws ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol tcp --port 22 --cidr 10.0.0.0/8 >/dev/null 2>&1 || true

if [[ $RESET -eq 1 ]]; then
  log "reset: $SG_ID left compliant (SSH from 10.0.0.0/8). Run again without --reset to drift it."
  exit 0
fi

# state B (drift): "someone" opens SSH to the world. Config records a new configuration item;
# CloudTrail records "who did it" (diff_config joins it via LookupEvents by resource id).
log "drifting $SG_ID: opening SSH to 0.0.0.0/0 (waits 30s first so Config sees two states)"
sleep 30
aws ec2 revoke-security-group-ingress --group-id "$SG_ID" --protocol tcp --port 22 --cidr 10.0.0.0/8 >/dev/null 2>&1 || true
aws ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol tcp --port 22 --cidr 0.0.0.0/0 >/dev/null

cat <<EOF

Seeded in $REGION:
  non-compliant bucket : $PUBLIC_BUCKET
  compliant bucket     : $GOOD_BUCKET
  drifted SG           : $SG_ID (web-tier, SSH now open to 0.0.0.0/0)
  excepted SG          : $BASTION_ID (bastion, SSH open on purpose, PostureException=EC2-SG-001)

Config needs a few minutes to record. Verify with:
  aws configservice select-resource-config --expression \
    "SELECT resourceId, configuration.ipPermissions WHERE resourceType='AWS::EC2::SecurityGroup' AND resourceId='$SG_ID'"
EOF
