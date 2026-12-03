# 0. AWS 계정 세팅과 비용 가드레일

이 프로젝트는 **읽기 전용 API만** 쓰기 때문에 점검 도구 자체로는 요금이 거의 나오지 않는다.
돈이 새는 곳은 "실습하려고 만든 리소스를 안 지운 경우"와 "유료 보안 서비스를 켜 둔 경우"다.

## 1. 가입 (2025.07 이후 신규 계정 기준)

- 가입 화면에서 **Free plan(무료 플랜)** 을 고른다. 무료 플랜은 업그레이드하기 전까지 청구가 발생하지 않는다.
- 크레딧 $100가 바로 들어오고, 콘솔의 안내 활동을 하면 최대 $100를 더 받는다.
- 무료 플랜은 **가입 6개월 후 또는 크레딧 소진 시 계정이 닫힌다.** (이후 90일간 데이터 보관)
  → 3개월 프로젝트에는 충분하다. 가입일을 캘린더에 적어 둔다.
- **AWS Organizations / Control Tower 에 가입하지 않는다.** 하는 순간 유료 플랜으로 바뀌고 크레딧이 사라진다.
  멀티 계정 실습은 이 프로젝트 범위 밖으로 둔다.
- 예전에 AWS 계정을 만든 적이 있으면 무료 플랜·크레딧 대상이 아닐 수 있다. 가입 화면에서 확인한다.

## 2. 가입 직후 30분 체크리스트 (그대로 첫 점검 대상이 된다)

| # | 할 일 | 관련 점검 |
|---|---|---|
| 1 | 루트 계정에 MFA 등록 | IAM-01 |
| 2 | 루트 액세스 키는 만들지 않는다 | IAM-02 |
| 3 | IAM 사용자 `dh-admin` 생성 (AdministratorAccess, 콘솔 로그인, MFA 필수) → 이후 루트는 쓰지 않는다 | IAM-03 |
| 4 | Billing → Budgets 에서 월 $1 예산 + 80%/100% 메일 알림 | - |
| 5 | Billing preferences 에서 Free Tier 사용량 알림 켜기 | - |
| 6 | 리전은 서울(ap-northeast-2)만 쓴다 | - |
| 7 | 계정 ID·루트 메일·MFA 복구 방법을 비밀번호 관리자에 기록 | - |

## 3. 실행 환경: 처음에는 액세스 키를 만들지 않는다

- **1~2주차:** AWS CloudShell(콘솔 오른쪽 위 터미널 아이콘, 무료)에서 실행한다.
  로그인한 사용자 권한을 그대로 쓰므로 PC에 액세스 키를 저장할 필요가 없다. boto3 도 이미 깔려 있다.
  ```bash
  git clone https://github.com/<아이디>/aws-isms-evidence.git
  cd aws-isms-evidence && pip install -e . --user
  python -m isms_evidence scan --out evidence
  ```
- **3주차:** GitHub Actions 에서 OIDC 로 역할을 빌려 쓰는 방식으로 바꾼다 (장기 키 없음).
  권한은 AWS 관리형 정책 `SecurityAudit` (읽기 전용)만 붙인다.
- 로컬 PC에서 꼭 써야 하면 키를 만들되 90일 안에 지운다. 이 도구가 IAM-04 로 잡아낸다.

## 4. 요금이 나오는 것들 (켜면 크레딧이 줄어든다)

| 서비스 | 위험 | 대응 |
|---|---|---|
| NAT Gateway | 켜 두기만 해도 시간당 과금 | 만들지 않는다 |
| EC2·RDS | 중지 안 하면 계속 과금 | 실습 후 바로 종료(Terminate), 태그 `project=isms-lab` |
| 퍼블릭 IPv4 주소 | 붙어 있는 시간만큼 과금 | 실습 후 해제 |
| GuardDuty | 30일 무료 체험 후 과금 | 탐지 실습 기간에만 켜고 끈다 |
| Security Hub / Config | 점검·기록 건수만큼 과금 | 하루 이틀 비교 실습만 하고 끈다 |
| CloudTrail | 기본 이벤트 기록 1개 트레일은 무료, S3 저장비 소액 | 트레일 1개만, S3 수명주기 30일 |

**매주 금요일 루틴:** Billing → Bills, Cost Explorer 확인 → `project=isms-lab` 태그 리소스 정리 → 정리 결과를 worklog 에 기록.

## 5. 깃허브에 올리면 안 되는 것

- 액세스 키, 계정 ID, 실제 IAM 사용자명, 실제 점검 결과(`evidence/` 는 .gitignore 처리됨)
- **회사(유니클로) 데이터·구성·사내 문서.** 회사 경험은 README 에 "문제의식" 으로만 쓰고, 데이터는 모두 가상으로 만든다.
- pre-commit 의 gitleaks 와 GitHub 저장소 설정의 Secret scanning / Push protection 을 켜 둔다.
