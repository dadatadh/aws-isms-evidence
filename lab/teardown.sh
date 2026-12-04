#!/usr/bin/env bash
# 가상 회사 "isms-lab" 삭제 스크립트. setup.sh 가 만든 사용자·그룹·보안그룹을 모두 지운다.
# (조치 단계에서 만든 비밀번호 정책·CloudTrail 은 남긴다. 실제 계정 보호에도 필요한 설정이기 때문)
set -euo pipefail
export AWS_PAGER=""
REGION="${AWS_REGION:-ap-southeast-2}"
USERS="dev-kim ops-lee carol-left admin-park svc-batch"
GROUPS_="lab-developers lab-operations"

ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
echo "대상 계정: ${ACCOUNT:0:4}******${ACCOUNT: -2} / 리전: $REGION"
read -r -p "isms-lab 사용자·그룹·보안그룹을 삭제합니다. 계속하려면 yes 입력: " ans
[ "$ans" = "yes" ] || { echo "중단했습니다."; exit 1; }

for u in $USERS; do
  aws iam get-user --user-name "$u" >/dev/null 2>&1 || continue
  # IAM 사용자는 딸린 것(비밀번호·키·MFA·권한·그룹)을 먼저 모두 떼야 지워진다
  aws iam delete-login-profile --user-name "$u" 2>/dev/null || true
  for k in $(aws iam list-access-keys --user-name "$u" --query 'AccessKeyMetadata[].AccessKeyId' --output text); do
    aws iam delete-access-key --user-name "$u" --access-key-id "$k"
  done
  for m in $(aws iam list-mfa-devices --user-name "$u" --query 'MFADevices[].SerialNumber' --output text); do
    aws iam deactivate-mfa-device --user-name "$u" --serial-number "$m"
    aws iam delete-virtual-mfa-device --serial-number "$m"
  done
  for p in $(aws iam list-attached-user-policies --user-name "$u" --query 'AttachedPolicies[].PolicyArn' --output text); do
    aws iam detach-user-policy --user-name "$u" --policy-arn "$p"
  done
  for g in $(aws iam list-groups-for-user --user-name "$u" --query 'Groups[].GroupName' --output text); do
    aws iam remove-user-from-group --user-name "$u" --group-name "$g"
  done
  aws iam delete-user --user-name "$u"
  echo "  사용자 삭제: $u"
done

# 등록 도중 실패해 남은 가상 MFA 장치 정리
for m in $(aws iam list-virtual-mfa-devices --assignment-status Unassigned \
           --query "VirtualMFADevices[?contains(SerialNumber, 'mfa/ops-lee')].SerialNumber" --output text); do
  aws iam delete-virtual-mfa-device --serial-number "$m"
done

for g in $GROUPS_; do
  aws iam get-group --group-name "$g" >/dev/null 2>&1 || continue
  for p in $(aws iam list-attached-group-policies --group-name "$g" --query 'AttachedPolicies[].PolicyArn' --output text); do
    aws iam detach-group-policy --group-name "$g" --policy-arn "$p"
  done
  aws iam delete-group --group-name "$g"
  echo "  그룹 삭제: $g"
done

SG=$(aws ec2 describe-security-groups --region "$REGION" --filters Name=group-name,Values=lab-temp-bastion \
  --query 'SecurityGroups[0].GroupId' --output text)
if [ "$SG" != "None" ]; then
  aws ec2 delete-security-group --region "$REGION" --group-id "$SG"
  echo "  보안그룹 삭제: $SG"
fi
echo "정리 완료"
