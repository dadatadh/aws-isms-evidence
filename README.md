# aws-isms-evidence

AWS 계정을 읽기 전용으로 점검하고, 결과를 **ISMS-P 통제 항목별 증적 패키지**(원본·리포트·해시)로 만드는 도구입니다.

## 왜 만들었나

ISMS-P 인증 준비에서 AWS 계정·권한·보안그룹 정기점검을 설계해 보니, 어려운 부분은 점검 자체보다
**"누가, 언제, 무엇에서 뽑은 결과인지"를 매달 같은 형식으로 남기는 일**이었습니다.
콘솔에서 사람이 확인하고 캡처하는 방식은 수행 주체가 흐려지고 항목마다 증적 형식이 달라집니다.
이 도구는 그 과정을 코드로 옮겨, 수행 부서는 명령 한 줄로 증적을 만들고 보안 담당자는 같은 형식의 결과를 검토하도록 합니다.

> 모든 예시 데이터는 가상입니다. 특정 회사의 데이터·구성은 포함하지 않습니다.

## 점검 항목 (v0.1)

| ID | 점검 | ISMS-P | 주기 |
|---|---|---|---|
| IAM-01 | 루트 계정 MFA | 2.5.3, 2.5.5 | 매월 |
| IAM-02 | 루트 액세스 키 미보유 | 2.5.5 | 매월 |
| IAM-03 | 콘솔 사용자 MFA | 2.5.3 | 매월 |
| IAM-04 | 액세스 키 90일 이내 교체 | 2.5.4 | 매월 |
| IAM-05 | 90일 이상 미사용 자격증명 | 2.5.1, 2.5.6 | 매월 |
| IAM-06 | 퇴사·이동자 계정 대조 (인사 명단 CSV) | 2.5.1, 2.5.6 | 매월 |
| NET-01 | 보안그룹 0.0.0.0/0 위험 포트 | 2.6.1, 2.10.2 | 격월 |

매핑은 [`controls/isms_p_mapping.csv`](controls/isms_p_mapping.csv) 에 있으며, 공식 매핑이 아닌 작성자의 해석입니다.

## 실행

```bash
pip install -e ".[dev]"
python -m isms_evidence demo                 # AWS 없이 가상 데이터로 리포트 생성
python -m isms_evidence scan                 # 실제 계정 (CloudShell 권장, 읽기 전용)
python -m isms_evidence scan --all-regions --hr-roster roster.csv
pytest -q
```

필요 권한: AWS 관리형 정책 `SecurityAudit` (읽기 전용).

## 결과물

```
evidence/20261203-210000/
├── raw/credential_report.csv   # AWS 원본
├── raw/security_groups.json
├── findings.json               # 점검 결과
├── report.md                   # ISMS-P 통제 항목별 요약
└── manifest.json               # 수집 일시·주체·파일별 SHA-256
```

샘플: [docs/sample-report.md](docs/sample-report.md)

## 설계

- 점검 로직(순수 함수)과 AWS 수집을 분리해 계정 없이 테스트 → [설계 결정 기록](docs/01-design-decisions.md)
- 비용 0원 운영 방법 → [계정 세팅과 비용 가드레일](docs/00-setup-and-cost-guardrails.md)

## 로드맵

- [x] v0.1 IAM·보안그룹 7개 점검, 증적 패키지
- [ ] CloudTrail·S3 퍼블릭 접근·EBS 암호화 점검
- [ ] GitHub Actions OIDC 로 월간 자동 점검
- [ ] Prowler `kisa_isms_p_2023_aws` 결과와 비교
- [ ] 미조치 항목 Slack/Teams 알림
