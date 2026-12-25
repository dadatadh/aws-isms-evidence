# aws-isms-evidence

[![ci](https://github.com/dadatadh/aws-isms-evidence/actions/workflows/ci.yml/badge.svg)](https://github.com/dadatadh/aws-isms-evidence/actions/workflows/ci.yml)
[![CodeQL](https://github.com/dadatadh/aws-isms-evidence/actions/workflows/github-code-scanning/codeql/badge.svg)](https://github.com/dadatadh/aws-isms-evidence/actions/workflows/github-code-scanning/codeql)
[![monthly-scan](https://github.com/dadatadh/aws-isms-evidence/actions/workflows/scan.yml/badge.svg)](https://github.com/dadatadh/aws-isms-evidence/actions/workflows/scan.yml)

AWS 계정을 읽기 전용으로 점검하고, 결과를 **ISMS-P 통제 항목별 증적 패키지**(원본·리포트·해시)로 만드는 도구입니다.
가상 회사 계정에 취약점을 심고 **점검 → 조치 → 이행 확인**까지 실제 AWS 계정에서 수행했습니다.

## 한눈에 보기

| 구분 | 내용 |
|---|---|
| 점검 범위 | IAM·네트워크·로그·S3 15종, ISMS-P 통제 항목과 연결 |
| 실계정 검증 | 직접 심지 않은 취약점 3건을 찾아 조치하고, 재점검에서 28건 모두 양호 확인 |
| 자동화 | GitHub Actions가 매월 점검하고 증적을 S3에 보관. AWS 액세스 키는 쓰지 않음(OIDC) |
| 권한 | 읽기 전용(`SecurityAudit`) + 증적 버킷 쓰기만 |

```mermaid
flowchart LR
    A[GitHub Actions<br/>매월 1일] -->|OIDC 임시 자격증명 1시간| B[점검 전용 IAM 역할<br/>읽기 전용]
    B --> C[AWS 설정 수집]
    C --> D[점검 15종<br/>ISMS-P 매핑]
    D --> E[증적 패키지<br/>원본 · 리포트 · SHA-256]
    E --> F[(S3 증적 버킷<br/>버전 관리 · HTTPS 강제)]
```

## 왜 만들었나

ISMS-P 인증 준비에서 AWS 계정·권한·보안그룹 정기점검을 설계해 보니, 어려운 부분은 점검 자체보다
**"누가, 언제, 무엇에서 뽑은 결과인지"를 매달 같은 형식으로 남기는 일**이었습니다.
콘솔에서 사람이 확인하고 캡처하는 방식은 수행 주체가 흐려지고 항목마다 증적 형식이 달라집니다.
이 도구는 그 과정을 코드로 옮겨, 수행 부서는 명령 한 줄로 증적을 만들고 보안 담당자는 같은 형식의 결과를 검토하도록 합니다.

> 모든 예시 데이터는 가상입니다. 특정 회사의 데이터·구성은 포함하지 않습니다.

## 점검 항목 (15종)

| ID | 점검 | ISMS-P | 데이터 출처 |
|---|---|---|---|
| IAM-01 | 루트 계정 MFA | 2.5.3, 2.5.5 | Credential Report |
| IAM-02 | 루트 액세스 키 미보유 | 2.5.5 | Credential Report |
| IAM-03 | 콘솔 사용자 MFA | 2.5.3 | Credential Report |
| IAM-04 | 액세스 키 90일 이내 교체 | 2.5.4 | Credential Report |
| IAM-05 | 90일 이상 미사용 자격증명 | 2.5.1, 2.5.6 | Credential Report |
| IAM-06 | 퇴사·이동자 계정 대조 (인사 명단 CSV) | 2.2.5, 2.5.1, 2.5.6 | Credential Report + 인사 명단 |
| IAM-07 | 관리자 권한 사용자 직접 부여 금지 | 2.5.5, 2.5.6 | ListUsers, ListAttachedUserPolicies |
| IAM-08 | 계정 비밀번호 정책 | 2.5.4 | GetAccountPasswordPolicy |
| NET-01 | 보안그룹 0.0.0.0/0 위험 포트 (22, 3389, DB 포트 등) | 2.6.1, 2.10.2 | DescribeSecurityGroups |
| LOG-01 | CloudTrail 전체 리전·관리 이벤트 기록 | 2.9.4, 2.10.2 | DescribeTrails, GetTrailStatus, GetEventSelectors |
| DATA-01 | Credential Report 최신성 (실제 사용자 목록 대조) | 2.5.1 | Credential Report + ListUsers |
| S3-01 | 계정 단위 퍼블릭 액세스 차단 | 2.10.2 | GetPublicAccessBlock (s3control) |
| S3-02 | 버킷 공개 여부 (버킷 차단, 정책 공개 상태) | 2.10.2 | GetBucketPublicAccessBlock, GetBucketPolicyStatus |
| S3-03 | HTTPS 강제 (전송 구간 암호화) | 2.7.1 | GetBucketPolicy |
| S3-04 | 버전 관리 | 2.9.3 | GetBucketVersioning |

매핑은 [`controls/isms_p_mapping.csv`](controls/isms_p_mapping.csv)에 있으며, 공식 매핑이 아닌 작성자의 해석입니다.
코드와 분리해 둔 이유는 보안 담당자가 엑셀로 열어 회사 기준에 맞게 고칠 수 있게 하기 위해서입니다.

## 실계정 점검에서 발견한 것

실제 계정에서 돌리며 부딪힌 문제와, 그에 맞춰 도구를 고친 기록입니다.

| 발견 | 원인 | 도구 개선 |
|---|---|---|
| 조직 소속 샌드박스 계정에서 점검이 통째로 중단 | SCP가 일부 리전의 조회를 명시적으로 거부 | 리전별 오류를 잡아 **점검 불가(ERROR)** 로 기록하고 나머지 점검은 계속. 같은 사유로 막힌 리전은 한 줄로 묶음 |
| 루트 MFA 미설정으로 오탐 | 루트 비밀번호가 없는 계정은 로그인 자체가 불가 | `password_enabled=false` 면 MFA 대상 아님(양호)으로 판정 |
| **조치 후 재점검에서 삭제한 퇴사자 계정이 여전히 '취약'** | Credential Report는 4시간 동안 같은 보고서를 재사용 | **v0.4**: 보고서 생성 시각을 리포트에 표시하고, 실시간 사용자 목록과 대조하는 **DATA-01** 추가 |
| CloudTrail에서 IAM 조치 이력이 안 보임 | IAM은 글로벌 서비스라 이벤트가 us-east-1에 기록 | 이행 확인 시 us-east-1에서 조회 |
| **심어 두지 않은 실제 취약점**: 계정 단위 S3 퍼블릭 차단 미설정, CloudTrail 로그 버킷의 HTTPS 강제·버전 관리 없음 | 계정 단위 차단은 기본값이 꺼짐. 콘솔이 자동 생성한 로그 버킷은 두 설정이 없음 | **v0.5**: S3 점검 4종 추가. 조치 시 로그 버킷의 기존 정책을 백업·병합해 CloudTrail 로그 기록이 끊기지 않게 하고, 변경 후 로그 전달 시각으로 정상 동작 확인 |
| GitHub Actions의 OIDC 역할 빌리기가 `AccessDenied`로 실패 | 2026년 7월 이후 만든 저장소는 OIDC `sub`에 이름 대신 **바뀌지 않는 사용자·저장소 ID**가 들어감(저장소 이름 재사용 공격 방지). 신뢰 정책은 예전 이름 형식이었음 | CloudTrail에 남은 **실패한 요청의 실제 `sub`** 와 GitHub API의 ID를 대조해 원인 확인. 신뢰 정책을 새 형식으로만 수정(예전 형식은 허용하지 않음) |
| 증적 폴더가 CloudShell에서 사라진 것처럼 보임 | CloudShell 홈 디렉터리는 리전마다 따로이고 120일 미사용 시 삭제 | **v0.5**: `--upload`로 증적을 버전 관리·HTTPS 강제가 적용된 전용 S3 버킷에 보관 |

### Prowler와 비교

2026-12-25에 같은 실습 계정을 오픈소스 점검 도구 Prowler 5.55.0(`kisa_isms_p_2023_aws`, 서울 리전)으로도 점검해 대조했습니다.

| 구분 | 이 도구 | Prowler |
|---|---|---|
| 결과 | 28건 (15종) | 182건 (113종) |
| 겹치는 점검의 판정 | IAM-01~05, IAM-07, S3-01~04 | 10종 모두 같은 판정 |
| 비밀번호 정책(IAM-08) | 8자 이상·재사용 금지 설정 여부 → 양호 | 14자·24개 기준 → 취약 |
| 안 쓰는 보안그룹(NET-01) | 점검함 | 기본 실행은 건너뜀. `--scan-unused-services`를 주면 점검하고 판정도 같음 |
| CloudTrail 관리 이벤트(LOG-01) | 읽기·쓰기 모두 기록 → 양호 (v0.7) | 취약. 선택기 이름이 영어 기본값일 때만 인정해 생긴 오탐 |
| 퇴사자 계정(IAM-06) | 인사 명단과 자동 대조 | 수동 확인 항목(2.2.5) |
| 보고서 최신성(DATA-01) | 실시간 사용자 목록과 자동 대조 | 해당 점검 없음 |

- 점검 범위는 Prowler가 훨씬 넓습니다. 전체 취약점 탐지는 Prowler에 맡기고, 이 도구는 심사 증적과 인사 명단 대조에 집중합니다.
- 비교하면서 **이 도구의 빈틈도 찾았습니다.** LOG-01이 "전체 리전 기록 중"만 보고, 관리 이벤트를 실제로 기록하는지는 보지 않았습니다. v0.7에서 이벤트 선택기까지 점검하도록 고쳤습니다.
- **Prowler의 오탐도 발견해 원인을 찾았습니다.** `cloudtrail_multi_region_enabled_logging_management_events`는 고급 이벤트 선택기의 이름이 `Management events selector`인지로 판정합니다. 실습 계정의 이름은 `관리 이벤트 선택기`여서, 관리 이벤트를 모두 기록하는데도 취약으로 나왔습니다. 이 도구는 이름이 아니라 조건(`eventCategory`, `readOnly`)으로 판정합니다. 확인해 보니 같은 문제가 이미 제보돼 있어([#13033](https://github.com/prowler-cloud/prowler/issues/13033)) 새로 제보하지 않았습니다.

### 점검 → 조치 → 이행 확인 타임라인 (실습 계정)

| 시점 (KST) | 단계 | 결과 |
|---|---|---|
| 12/6 12:37 | 최초 점검 | 퇴사자 계정, MFA 미설정, 관리자 권한 직접 부여, 비밀번호 정책 없음, SSH/RDP 전체 개방 탐지 |
| 12/6 | 조치 | 퇴사자 삭제, 콘솔 접근 회수, 그룹 기반 권한 전환, 비밀번호 정책 설정, 위험 규칙 삭제 (CloudTrail에 기록) |
| 12/6 13:28 | 조치 직후 재점검 | 삭제한 사용자가 남아 있음 → 원인이 보고서 캐시임을 확인 |
| 12/7 22:17 | 이행 확인 | 20건 모두 양호 |
| 12/7 22:33 | v0.4 재점검 | 21건 모두 양호, 보고서 생성 시각 표시 확인 |
| 12/13 12:45~12:46 | DATA-01 시연 | 보고서 생성 직후 테스트 사용자 생성 → **⚠️ 확인 필요** 탐지 → 삭제 후 양호 복귀 |
| 12/13 13:04 | v0.5 S3 점검 (조치 전) | 28건 중 취약 3건 (계정 단위 차단, 로그 버킷 HTTPS 강제·버전 관리). 증적을 S3에 보관 |
| 12/13 13:06 | 조치 | 로그 버킷 정책 백업 후 HTTPS 강제 문 병합, 버전 관리 켜기, 계정 단위 차단 켜기 |
| 12/13 13:07~13:09 | 이행 확인 | 28건 모두 양호. CloudTrail 다음 로그 전달(13:09)도 오류 없이 정상 |
| 12/13 13:20 | v0.6 월간 자동 점검 첫 실행 | OIDC `sub` 형식 불일치로 역할 빌리기 거부 → CloudTrail 실패 기록으로 진단 후 신뢰 정책 수정 |
| 12/13 13:24 | 자동 점검 재실행 | 성공. 수집 주체가 `assumed-role/isms-evidence-scanner/gha-monthly-scan-<실행번호>`로 기록, 28건 모두 양호, 증적 S3 보관 |
| 12/25 21:35 | Prowler와 같은 시점에 점검 | 이 도구 28건, Prowler 182건을 대조해 LOG-01의 빈틈 발견 |
| 12/25 21:46 | v0.7 재점검 | 28건 모두 양호. 트레일이 관리 이벤트를 읽기·쓰기 모두 기록하는 것까지 확인 |

실제 증적 패키지는 계정 정보가 들어 있어 저장소에 올리지 않습니다(`.gitignore`). 형식은 [샘플 리포트](docs/sample-report.md)를 참고하세요.

## 실습 환경

실제 회사와 비슷한 상황을 재현하기 위해 별도 AWS 계정에 가상 조직을 만들었습니다. 생성과 삭제는 스크립트로 합니다.

| 구성 | 재현한 상황 |
|---|---|
| `dev-kim` | 콘솔 로그인 가능, MFA 없음 |
| `carol-left` | 퇴사했지만 계정이 남아 있음 ([`lab/hr_roster.csv`](lab/hr_roster.csv) 가상 인사 명단과 대조) |
| `admin-park` | AdministratorAccess를 사용자에게 직접 부여 |
| `ops-lee` | 정상 (콘솔 + MFA, 그룹 기반 권한) |
| `svc-batch` | 서비스 계정 (액세스 키, 소유 부서 명시) |
| 계정 설정 | 비밀번호 정책 없음 |
| `lab-temp-bastion` 보안그룹 | 임시로 연 SSH(22), RDP(3389)를 0.0.0.0/0에 방치 (서버는 연결하지 않음) |

```bash
bash lab/setup.sh      # 가상 조직 생성 (확인 입력 필요)
bash lab/teardown.sh   # 정리
```

계정 운영 원칙: 루트는 MFA를 걸고 비상용으로만 사용합니다. 일상 작업과 점검은 MFA를 쓰는 관리자 IAM 사용자로 합니다.
실습 리소스는 IAM과 보안그룹만 사용해 비용이 들지 않습니다.

## 실행

```bash
pip install -e ".[dev]"
python -m isms_evidence demo                 # AWS 없이 가상 데이터로 리포트 생성
python -m isms_evidence scan                 # 실제 계정 (CloudShell 권장, 읽기 전용)
python -m isms_evidence scan --all-regions --hr-roster lab/hr_roster.csv
python -m isms_evidence scan --hr-roster lab/hr_roster.csv --upload s3://<증적 버킷>/scans   # 증적을 S3에 보관
pytest -q
```

필요 권한: AWS 관리형 정책 `SecurityAudit` (읽기 전용). 점검에 쓰는 API 호출에는 요금이 붙지 않습니다.
`--upload`를 쓸 때만 증적 버킷 한정 `s3:PutObject`가 추가로 필요합니다.

## 결과물

```
evidence/20261207-223351/
├── raw/credential_report.csv   # AWS 원본
├── raw/security_groups.json
├── raw/iam_users.json, password_policy.json, cloudtrail.json, s3_buckets.json, errors.json
├── findings.json               # 점검 결과
├── report.md                   # ISMS-P 통제 항목별 요약
└── manifest.json               # 수집 일시·주체·Credential Report 생성 시각·파일별 SHA-256
```

원본과 해시를 함께 남기는 이유는 심사원이 "언제, 누가, 무엇에서 뽑은 결과이고 이후 수정하지 않았는가"를 물을 때 답하기 위해서입니다.

## 개발

- 점검 로직(순수 함수)과 AWS 수집을 분리해 계정 없이 테스트합니다. 실계정에서 겪은 캐시 문제도 테스트로 재현했습니다([`tests/test_freshness.py`](tests/test_freshness.py)).
- push마다 GitHub Actions에서 ruff, pytest, demo 리포트 생성, gitleaks(비밀값 유출 검사)를 실행합니다.
- **월간 정기점검 자동화** ([`scan.yml`](.github/workflows/scan.yml)): 매월 1일 GitHub Actions가 OIDC로 1시간짜리 임시 자격증명을 받아 점검하고 증적을 S3에 보관합니다. 저장소에는 액세스 키가 없습니다.
  - 점검 역할의 신뢰 조건은 **이 저장소의 main 브랜치만** 허용합니다([`lab/oidc-trust-policy.json`](lab/oidc-trust-policy.json)). `sub` 조건을 빠뜨리면 다른 GitHub 저장소도 역할을 빌릴 수 있습니다.
  - `sub`는 저장소 이름이 아니라 **사용자 ID·저장소 ID** 기반 형식입니다. 저장소가 지워지거나 이름이 바뀐 뒤 같은 이름으로 만든 다른 저장소가 역할을 빌리는 것을 막습니다.
  - 권한은 `SecurityAudit`(읽기 전용) + 증적 버킷 `scans/` 경로의 `s3:PutObject`뿐입니다. 삭제·읽기 권한이 없고, 덮어써도 버전 관리로 원본이 남습니다.
- GitHub Actions는 태그가 아니라 **커밋 SHA로 고정**합니다. 태그는 나중에 다른 코드로 바뀔 수 있기 때문입니다([ADR-008](docs/01-design-decisions.md)).
- 저장소 보안: CodeQL 정적 분석, Dependabot(취약점 알림·보안 업데이트, 월간 버전 점검), 비공개 취약점 신고([`SECURITY.md`](SECURITY.md)). CodeQL 경고는 검토 후 근거를 남겨 분류합니다([ADR-007](docs/01-design-decisions.md)).
- 설계 이유 → [설계 결정 기록](docs/01-design-decisions.md) / 비용 0원 운영 → [계정 세팅과 비용 가드레일](docs/00-setup-and-cost-guardrails.md) / 진행 기록 → [작업 일지](docs/worklog.md)

## 로드맵

- [x] v0.1 IAM·보안그룹 7개 점검, 증적 패키지
- [x] v0.2 권한 거부(SCP) 리전을 점검 불가로 기록, 중앙 관리 루트 오탐 수정
- [x] v0.3 관리자 권한 직접 부여, 비밀번호 정책, CloudTrail 점검
- [x] v0.4 Credential Report 생성 시각 표시, DATA-01 최신성 점검
- [x] v0.5 S3 점검 4종, 증적 패키지 S3 보관(`--upload`)
- [x] v0.6 GitHub Actions OIDC 월간 자동 점검 (장기 액세스 키 없이 SecurityAudit 역할, 증적 S3 보관)
- [x] v0.7 Prowler 비교, LOG-01에 관리 이벤트 기록 범위 점검 추가
- [ ] S3 Object Lock으로 증적 삭제 방지(WORM)
- [ ] 실무 적용 시 IAM Identity Center(SSO) 기반 계정 관리로 전환하는 경우의 점검 항목 정리
