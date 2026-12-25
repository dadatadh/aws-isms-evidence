# AWS 정기점검 증적 리포트

- 점검 일시: 2026-12-03 21:00 (KST)
- 대상 계정: 1234****12
- 수집 주체: arn:aws:iam::1234****12:user/demo-auditor
- Credential Report 생성: 2026-12-03 20:55 (KST) (최대 4시간 캐시되는 보고서)
- 결과: 전체 31건 · 양호 16 · 취약 14 · 확인 필요 1 · 점검 불가 0

## ISMS-P 통제 항목별 요약

| 통제 항목 | 점검 항목 | 양호 | 취약 | 확인 필요 | 판정 |
|---|---|---|---|---|---|
| 2.2.5 퇴직 및 직무변경 관리 | IAM-06 | 2 | 1 | 1 | 취약 |
| 2.5.1 사용자 계정 관리 | DATA-01, IAM-05, IAM-06 | 3 | 3 | 1 | 취약 |
| 2.5.3 사용자 인증 | IAM-01, IAM-03 | 3 | 1 | 0 | 취약 |
| 2.5.4 비밀번호 관리 | IAM-04, IAM-08 | 1 | 2 | 0 | 취약 |
| 2.5.5 특수 계정 및 권한 관리 | IAM-01, IAM-02, IAM-07 | 5 | 1 | 0 | 취약 |
| 2.5.6 접근권한 검토 | IAM-05, IAM-06, IAM-07 | 5 | 4 | 1 | 취약 |
| 2.6.1 네트워크 접근 | NET-01 | 2 | 2 | 0 | 취약 |
| 2.7.1 암호정책 적용 | S3-03 | 1 | 1 | 0 | 취약 |
| 2.9.3 백업 및 복구관리 | S3-04 | 1 | 1 | 0 | 취약 |
| 2.9.4 로그 및 접속기록 관리 | LOG-01 | 0 | 1 | 0 | 취약 |
| 2.10.2 클라우드 보안 | LOG-01, NET-01, S3-01, S3-02 | 3 | 5 | 0 | 취약 |

## 조치가 필요한 항목

| 상태 | 위험도 | 점검 항목 | 대상 | 내용 | 조치 방법 |
|---|---|---|---|---|---|
| ❌ FAIL | HIGH | IAM-03 콘솔 사용자 MFA 활성화 | `bob-ops` | 콘솔 로그인 가능하지만 MFA 없음 | 콘솔 로그인 가능한 모든 사용자에 MFA 등록 강제 |
| ⚠️ WARN | HIGH | IAM-06 퇴사·이동자 계정 대조 | `svc-batch` | 인사 명단에 없는 계정 (서비스 계정이면 소유 부서 기록 필요) | 퇴사자 계정 즉시 비활성화·삭제하고 소유자 미확인 계정은 담당 부서 확인 |
| ❌ FAIL | HIGH | IAM-06 퇴사·이동자 계정 대조 | `carol-left` | 퇴사자 계정이 남아 있음 (영업지원팀) | 퇴사자 계정 즉시 비활성화·삭제하고 소유자 미확인 계정은 담당 부서 확인 |
| ❌ FAIL | HIGH | IAM-07 관리자 권한 사용자 직접 부여 금지 | `bob-ops` | AdministratorAccess 를 사용자에게 직접 부여 | 관리자 권한은 관리자 그룹(또는 역할)에만 부여하고 사용자는 그룹으로 관리 |
| ❌ FAIL | HIGH | LOG-01 CloudTrail 전체 리전·관리 이벤트 기록 | `account` | CloudTrail 트레일 없음 - 관리 작업 감사 로그가 남지 않음 | 모든 리전의 관리 이벤트(읽기·쓰기)를 기록하는 트레일 생성 후 로그 버킷 접근 제한·수명주기 설정 |
| ❌ FAIL | HIGH | NET-01 보안그룹 전체 허용(0.0.0.0/0) 위험 포트 차단 | `ap-northeast-2/sg-0adm000000000002(bastion-temp)` | 22/SSH ← 0.0.0.0/0 | 관리·DB 포트는 허용 IP 대역으로 제한하거나 SSM Session Manager로 대체 |
| ❌ FAIL | HIGH | NET-01 보안그룹 전체 허용(0.0.0.0/0) 위험 포트 차단 | `us-east-1/sg-0all000000000004(test-anything)` | ALL TRAFFIC ← ::/0 | 관리·DB 포트는 허용 IP 대역으로 제한하거나 SSM Session Manager로 대체 |
| ❌ FAIL | HIGH | S3-01 S3 계정 단위 퍼블릭 액세스 차단 | `account` | 계정 단위 퍼블릭 액세스 차단이 설정되지 않음 | S3 콘솔 > 이 계정의 퍼블릭 액세스 차단 설정에서 4개 항목 모두 켜기 |
| ❌ FAIL | HIGH | S3-02 S3 버킷 공개 여부 | `demo-marketing-assets` | 버킷 정책이 공개(누구나 접근 가능) 상태 | 공개 정책 제거 후 버킷 단위 퍼블릭 액세스 차단 켜기(공개가 꼭 필요하면 CloudFront 등으로 대체) |
| ❌ FAIL | MEDIUM | IAM-04 액세스 키 90일 이내 교체 | `svc-batch/key1` | 키 사용 기간 263일 | 90일 초과 키 교체(신규 발급→적용 확인→기존 키 비활성화→삭제) |
| ❌ FAIL | MEDIUM | IAM-05 90일 이상 미사용 자격증명 정리 | `svc-batch/key1` | 마지막 사용 후 124일 경과 | 미사용 비밀번호·액세스 키 비활성화 후 소유자 확인을 거쳐 삭제 |
| ❌ FAIL | MEDIUM | IAM-05 90일 이상 미사용 자격증명 정리 | `carol-left/password` | 마지막 콘솔 로그인 후 146일 경과 | 미사용 비밀번호·액세스 키 비활성화 후 소유자 확인을 거쳐 삭제 |
| ❌ FAIL | MEDIUM | IAM-08 계정 비밀번호 정책 설정 | `account` | 비밀번호 정책이 설정되지 않음 (AWS 기본값만 적용) | 최소 8자 이상·3종류 이상 조합·재사용 금지·90일 이내 변경으로 정책 설정 |
| ❌ FAIL | MEDIUM | S3-03 S3 전송 구간 암호화(HTTPS 강제) | `demo-marketing-assets` | HTTPS 강제 정책 없음 - 비암호화 전송 허용 | aws:SecureTransport가 false인 요청을 모두 거부하는 Deny 문을 버킷 정책에 추가 |
| ❌ FAIL | MEDIUM | S3-04 S3 버전 관리 | `demo-marketing-assets` | 버전 관리 꺼짐 | 버전 관리를 켜고 이전 버전 보관 기간을 수명 주기 규칙으로 관리 |

## 전체 결과

| 상태 | 점검 항목 | 대상 | 내용 |
|---|---|---|---|
| ✅ | DATA-01 | `credential_report` | 실제 사용자 목록과 일치 (보고서 생성 0시간 5분 전) |
| ✅ | IAM-01 | `<root_account>` | MFA 활성화됨 |
| ✅ | IAM-02 | `<root_account>` | 루트 액세스 키 없음 |
| ✅ | IAM-03 | `alice-dev` | 콘솔 로그인 + MFA 활성화 |
| ❌ | IAM-03 | `bob-ops` | 콘솔 로그인 가능하지만 MFA 없음 |
| ✅ | IAM-03 | `carol-left` | 콘솔 로그인 + MFA 활성화 |
| ✅ | IAM-04 | `alice-dev/key1` | 키 사용 기간 63일 |
| ❌ | IAM-04 | `svc-batch/key1` | 키 사용 기간 263일 |
| ❌ | IAM-05 | `svc-batch/key1` | 마지막 사용 후 124일 경과 |
| ❌ | IAM-05 | `carol-left/password` | 마지막 콘솔 로그인 후 146일 경과 |
| ✅ | IAM-06 | `alice-dev` | 재직 (개발팀) |
| ✅ | IAM-06 | `bob-ops` | 재직 (운영팀) |
| ⚠️ | IAM-06 | `svc-batch` | 인사 명단에 없는 계정 (서비스 계정이면 소유 부서 기록 필요) |
| ❌ | IAM-06 | `carol-left` | 퇴사자 계정이 남아 있음 (영업지원팀) |
| ✅ | IAM-07 | `alice-dev` | 사용자 직접 관리자 권한 없음 |
| ❌ | IAM-07 | `bob-ops` | AdministratorAccess 를 사용자에게 직접 부여 |
| ✅ | IAM-07 | `svc-batch` | 사용자 직접 관리자 권한 없음 |
| ✅ | IAM-07 | `carol-left` | 사용자 직접 관리자 권한 없음 |
| ❌ | IAM-08 | `account` | 비밀번호 정책이 설정되지 않음 (AWS 기본값만 적용) |
| ❌ | LOG-01 | `account` | CloudTrail 트레일 없음 - 관리 작업 감사 로그가 남지 않음 |
| ✅ | NET-01 | `ap-northeast-2/sg-0web000000000001(web-alb)` | 전체 허용된 위험 포트 없음 |
| ❌ | NET-01 | `ap-northeast-2/sg-0adm000000000002(bastion-temp)` | 22/SSH ← 0.0.0.0/0 |
| ✅ | NET-01 | `ap-northeast-2/sg-0db0000000000003(rds-internal)` | 전체 허용된 위험 포트 없음 |
| ❌ | NET-01 | `us-east-1/sg-0all000000000004(test-anything)` | ALL TRAFFIC ← ::/0 |
| ❌ | S3-01 | `account` | 계정 단위 퍼블릭 액세스 차단이 설정되지 않음 |
| ✅ | S3-02 | `demo-evidence-bucket` | 버킷 단위 퍼블릭 액세스 차단 모두 켜짐 |
| ❌ | S3-02 | `demo-marketing-assets` | 버킷 정책이 공개(누구나 접근 가능) 상태 |
| ✅ | S3-03 | `demo-evidence-bucket` | 비암호화(HTTP) 요청 거부 정책 있음 |
| ❌ | S3-03 | `demo-marketing-assets` | HTTPS 강제 정책 없음 - 비암호화 전송 허용 |
| ✅ | S3-04 | `demo-evidence-bucket` | 버전 관리 켜짐 |
| ❌ | S3-04 | `demo-marketing-assets` | 버전 관리 꺼짐 |

> 원본 데이터와 파일별 SHA-256 해시는 같은 폴더의 `raw/`, `manifest.json`에 있습니다.
