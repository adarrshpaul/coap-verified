#!/bin/sh
# Sets up the gateway and a function in your AWS account, checks them, or removes them.
# It uses the published image and npm package, so you need no Rust and no Docker.
#
#   sh deploy/aws/setup.sh            shows what it makes and what it costs, then asks
#   sh deploy/aws/setup.sh check      sends about 60 test requests
#   sh deploy/aws/setup.sh destroy    removes it all (tofu asks first)
#
# Needs OpenTofu 1.9, the AWS CLI 2 and Node.js 20. For check: python3 and coap-client from libcoap 4.3.5.
set -eu
self=$0
cd "$(dirname "$0")"
action=${1:-up}
case $action in up | check | destroy) ;; *) echo "use: sh $self [check|destroy]" >&2 && exit 2 ;; esac

fail() { echo "$*" >&2 && exit 1; }
missing=
need() { command -v "$1" > /dev/null || missing="$missing
  $1: $2"; }
need tofu https://opentofu.org/docs/intro/install
need aws https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html
need node 'https://nodejs.org, version 20 or later'
need npm 'comes with Node.js'
[ "$action" != check ] || need coap-client 'libcoap 4.3.5 or later with OpenSSL, https://libcoap.net'
[ -z "$missing" ] || fail "Install these first:$missing"

arn=$(aws sts get-caller-identity --query Arn --output text 2> /dev/null) || fail "Sign in to AWS first: aws login"
# OpenTofu cannot read every kind of AWS sign-in, so it gets short-lived keys.
if keys=$(aws configure export-credentials --format env 2> /dev/null); then
  eval "$keys"
  unset keys AWS_PROFILE
fi

# The function is deploy/function/app.mjs with the published package, in the version of the image.
build() {
  version=$(sed -n 's|.*coap-gateway:\([0-9][0-9.]*\)".*|\1|p' common.tf)
  [ -n "$version" ] || fail "No image version in common.tf"
  work=$(mktemp -d)
  trap 'rm -rf "$work"' EXIT
  cp ../function/app.mjs ../function/aws.mjs ../function/secure.mjs ../function/build.mjs "$work"
  (cd "$work" && npm init -y > /dev/null &&
    npm install --silent --no-audit --no-fund "coap-verified@$version" esbuild@0.28.2 && node build.mjs aws)
  rm -rf ../function/dist/aws
  mkdir -p ../function/dist
  cp -R "$work/dist/aws" ../function/dist/aws
}

if [ "$action" = check ]; then
  exec python3 ../community/check.py aws
fi

if [ "$action" = destroy ]; then
  [ -f terraform.tfvars ] || fail "There is no terraform.tfvars here, so nothing was set up from this folder."
  [ -d ../function/dist/aws ] || build
  tofu init -input=false > /dev/null
  tofu destroy
  exit
fi

# Making the roles of the gateway and the function needs rights that "PowerUserAccess" does not have.
# Without this check, the setup stops half done, and the half that exists costs money.
case $arn in
*:root) echo "Note: you are signed in as root. An administrator user is safer." ;;
*)
  if [ -z "${SKIP_IAM_CHECK:-}" ]; then
    who=$arn
    case $arn in
    *:assumed-role/*)
      role=${arn#*:assumed-role/}
      who=$(aws iam get-role --role-name "${role%%/*}" --query Role.Arn --output text 2> /dev/null) || who=$arn
      ;;
    esac
    denied=$(aws iam simulate-principal-policy --policy-source-arn "$who" --action-names iam:CreateRole iam:PassRole \
      --query 'EvaluationResults[?EvalDecision!=`allowed`].EvalActionName' --output text 2> /dev/null) || denied=unknown
    [ -z "$denied" ] || fail "$arn may not be able to create IAM roles, which this setup needs.
Sign in as an administrator (aws login), and run this again. Nothing was made.
If you know that you have these rights, run: SKIP_IAM_CHECK=1 sh $self"
  fi
  ;;
esac

if [ ! -f terraform.tfvars ]; then
  default=$(aws configure get region 2> /dev/null) || default=us-east-1
  printf 'AWS region [%s]: ' "$default"
  read -r region
  printf 'Device names, with spaces between them [sensor-1]: '
  read -r names
  printf 'Gateways: 1 to try it, 2 for real use [2]: '
  read -r instances
  region=${region:-$default}
  names=${names:-sensor-1}
  instances=${instances:-2}
  echo "$region" | grep -qE '^[a-z]+(-[a-z]+)+-[0-9]$' || fail "That is not a region: $region"
  echo "$names" | grep -qE '^[A-Za-z0-9._:@ -]+$' || fail "Use only A-Z a-z 0-9 . _ : @ - in device names."
  case $instances in [1-4]) ;; *) fail "Use 1 to 4 gateways." ;; esac
  list=$(printf '"%s", ' $names)
  printf 'region    = "%s"\ndevices   = [%s]\ninstances = %s\n' "$region" "${list%, }" "$instances" > terraform.tfvars
  echo "Saved in deploy/aws/terraform.tfvars. Edit that file to change something."
fi

build
tofu init -input=false > /dev/null
(umask 077 && tofu plan -input=false -out .terraform/plan)
cat <<EOF

These resources cost money for as long as they exist, also without any device:
about \$50 a month with 2 gateways, about \$38 with 1, plus traffic.
(AWS list prices for us-east-1 on 29 December 2026. Check the prices of your region.)

EOF
printf 'Type yes to make them: '
read -r answer
if [ "$answer" != yes ]; then
  rm -f .terraform/plan
  echo "Nothing was made."
  exit
fi
(umask 077 && tofu apply -input=false .terraform/plan)
rm -f .terraform/plan
host=$(tofu output -raw endpoint)
cat <<EOF

Done. The address is $host
A new load balancer needs about 5 minutes. Then:

  tofu -chdir=deploy/aws output -json device_keys          shows the key of each device
  coap-client -m get -u DEVICE -k 0xKEY $host/me
  sh $self check                                  sends about 60 test requests
  sh $self destroy                                removes it all

The file deploy/aws/terraform.tfstate holds all keys. Keep it private, and keep it: without it,
destroy cannot remove anything.
EOF
