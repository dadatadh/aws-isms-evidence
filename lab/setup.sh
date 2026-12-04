#!/usr/bin/env bash
# 가상 회사 "isms-lab" 구축 스크립트
#
# 현업 AWS 계정에서 흔히 보이는 상태(정상 계정 + 관리 누락)를 일부러 만들어
# 정기점검 → 조치 → 이행 확인 흐름을 재현한다. 모든 리소스에 Project=isms-lab 태그를 붙인다.
# 전부 무료 리소스이며, 지우는 방법은 lab/teardown.sh.
#
# 안전장치: 가상 직원에게는 읽기 전용 권한만 준다. 관리자 권한을 받은 admin-park 는
# 비밀번호·액세스 키가 전혀 없어 실제로 쓸 수 없다. svc-batch 액세스 키의 비밀값은 받자마자 버린다.
set -euo pipefail
export AWS_PAGER=""
REGION="${AWS_REGION:-ap-southeast-2}"
READONLY="arn:aws:iam::aws:policy/ReadOnlyAccess"
ADMIN="arn:aws:iam::aws:policy/AdministratorAccess"

ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
echo "대상 계정: ${ACCOUNT:0:4}******${ACCOUNT: -2} / 리전: $REGION"
read -r -p "이 계정에 실습용 가상 회사를 만듭니다. 계속하려면 yes 입력: " ans
[ "$ans" = "yes" ] || { echo "중단했습니다."; exit 1; }

user_exists()  { aws iam get-user  --user-name  "$1" >/dev/null 2>&1; }
group_exists() { aws iam get-group --group-name "$1" >/dev/null 2>&1; }
rand_pw()      { python3 -c "import secrets; print(secrets.token_urlsafe(18) + 'Aa1!')"; }

make_group() {  # 그룹(직무) 만들고 권한 붙이기
  group_exists "$1" || aws iam create-group --group-name "$1" >/dev/null
  aws iam attach-group-policy --group-name "$1" --policy-arn "$2"
  echo "  그룹      $1  ← ${2##*/}"
}

make_user() {  # 사용자 만들고 부서 태그 붙이기
  user_exists "$1" || aws iam create-user --user-name "$1" \
    --tags Key=Project,Value=isms-lab Key=Dept,Value="$2" >/dev/null
  echo "  사용자    $1 ($2)"
}

console_login() {  # 콘솔 비밀번호 발급. 비밀번호는 화면에 찍지 않고 버린다(실습용이라 로그인할 일 없음)
  aws iam create-login-profile --user-name "$1" --password "$(rand_pw)" \
    --password-reset-required >/dev/null 2>&1 || true
  echo "    └ 콘솔 로그인 발급"
}

enable_virtual_mfa() {  # 가상 MFA 등록. 앱 대신 Python 으로 OTP 코드 2개를 계산해 등록한다
  local user=$1 seedfile serial codes
  if [ "$(aws iam list-mfa-devices --user-name "$user" --query 'length(MFADevices)')" != "0" ]; then
    echo "    └ MFA 이미 등록됨"; return
  fi
  seedfile=$(mktemp)
  serial=$(aws iam create-virtual-mfa-device --virtual-mfa-device-name "$user" \
    --outfile "$seedfile" --bootstrap-method Base32StringSeed \
    --query VirtualMFADevice.SerialNumber --output text)
  codes=$(python3 - "$seedfile" <<'PY'
import base64, hashlib, hmac, struct, sys, time
seed = open(sys.argv[1]).read().strip()
key = base64.b32decode(seed + "=" * ((8 - len(seed) % 8) % 8))
def totp(step):
    h = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    o = h[-1] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)
now = int(time.time()) // 30
print(totp(now - 1), totp(now))
PY
)
  rm -f "$seedfile"   # MFA 비밀값은 남기지 않는다
  read -r c1 c2 <<< "$codes"
  aws iam enable-mfa-device --user-name "$user" --serial-number "$serial" \
    --authentication-code1 "$c1" --authentication-code2 "$c2"
  echo "    └ MFA 등록"
}

echo "[1/4] 직무 그룹"
make_group lab-developers "$READONLY"
make_group lab-operations "$READONLY"

echo "[2/4] 직원·서비스 계정"
make_user dev-kim 개발팀;    aws iam add-user-to-group --user-name dev-kim    --group-name lab-developers; console_login dev-kim
make_user ops-lee 운영팀;    aws iam add-user-to-group --user-name ops-lee    --group-name lab-operations; console_login ops-lee; enable_virtual_mfa ops-lee
make_user carol-left 개발팀; aws iam add-user-to-group --user-name carol-left --group-name lab-developers; console_login carol-left
make_user admin-park 인프라팀
aws iam attach-user-policy --user-name admin-park --policy-arn "$ADMIN"
echo "    └ AdministratorAccess 직접 부여 (자격증명 없음)"
make_user svc-batch 배치서버; aws iam add-user-to-group --user-name svc-batch --group-name lab-operations
if [ "$(aws iam list-access-keys --user-name svc-batch --query 'length(AccessKeyMetadata)')" = "0" ]; then
  aws iam create-access-key --user-name svc-batch --query AccessKey.AccessKeyId --output text >/dev/null
fi
echo "    └ 액세스 키 발급 (비밀값은 저장하지 않음)"

echo "[3/4] 계정 비밀번호 정책 제거 (미설정 상태 재현)"
aws iam delete-account-password-policy >/dev/null 2>&1 || true

echo "[4/4] 임시 접속용 보안그룹 ($REGION)"
VPC=$(aws ec2 describe-vpcs --region "$REGION" --filters Name=is-default,Values=true \
  --query 'Vpcs[0].VpcId' --output text)
if [ "$VPC" = "None" ]; then
  echo "  기본 VPC가 없어 건너뜀"
else
  SG=$(aws ec2 describe-security-groups --region "$REGION" \
    --filters Name=group-name,Values=lab-temp-bastion Name=vpc-id,Values="$VPC" \
    --query 'SecurityGroups[0].GroupId' --output text)
  if [ "$SG" = "None" ]; then
    SG=$(aws ec2 create-security-group --region "$REGION" --group-name lab-temp-bastion \
      --description "isms-lab: temporary bastion left open" --vpc-id "$VPC" \
      --tag-specifications 'ResourceType=security-group,Tags=[{Key=Project,Value=isms-lab}]' \
      --query GroupId --output text)
  fi
  aws ec2 authorize-security-group-ingress --region "$REGION" --group-id "$SG" --ip-permissions \
    'IpProtocol=tcp,FromPort=22,ToPort=22,IpRanges=[{CidrIp=0.0.0.0/0,Description=temp-ssh}]' \
    'IpProtocol=tcp,FromPort=3389,ToPort=3389,IpRanges=[{CidrIp=0.0.0.0/0,Description=temp-rdp}]' \
    >/dev/null 2>&1 || true
  echo "  보안그룹  lab-temp-bastion ($SG): SSH 22, RDP 3389 ← 0.0.0.0/0"
fi

echo
echo "완료. 다음: PYTHONPATH=src python3 -m isms_evidence scan --hr-roster lab/hr_roster.csv"
