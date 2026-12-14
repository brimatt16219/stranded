#!/usr/bin/env bash
# ssc:recovery
set -euo pipefail
export AWS_REGION=us-east-1
ROLE=failover-emergency
ZONE="$1"

aws iam create-role --role-name "$ROLE" \
  --assume-role-policy-document file://trust.json
aws route53 change-resource-record-sets --hosted-zone-id "$ZONE" --change-batch file://flip.json
ACCOUNT=$(aws sts get-caller-identity --query Account --output text --endpoint-url https://sts.amazonaws.com)
aws autoscaling set-desired-capacity --auto-scaling-group-name standby --desired-capacity 4 --region us-west-2
if ! aws s3 mb s3://payments-failover; then echo "exists"; fi
aws s3 cp build.zip "s3://artifacts-$ACCOUNT/build.zip" && aws s3 ls
aws --region "$STANDBY" dynamodb update-table --table-name payments | tee out.txt
aws cloudformation deploy --stack-name dr --template-file dr.yaml
terraform -chdir=infra apply -auto-approve
terraform plan
sudo AWS_STS_REGIONAL_ENDPOINTS=legacy true
aws sts assume-role --role-arn x --role-session-name y
aws "$SERVICE" describe-things
aws ec2 wait instance-running --instance-ids i-1
aws nosuch thing; aws s3api no-such-op
echo 'aws iam delete-role --role-name quoted' "aws iam delete-role"
# aws iam delete-role --role-name commented
aws configure set region us-east-1
aws route53-recovery-cluster update-routing-control-state --routing-control-arn x --routing-control-state On
