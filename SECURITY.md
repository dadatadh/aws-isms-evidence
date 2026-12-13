# Security Policy

## 취약점 신고 (Reporting a Vulnerability)

이 도구에서 보안 취약점을 발견하면 **공개 이슈로 올리지 말고** GitHub의 비공개 신고 기능을 사용해 주세요.

- 저장소 **Security and quality** 탭 → **Report a vulnerability**
- 고쳐지기 전에 내용이 공개되지 않도록 비공개로 접수하고, 수정 후 공개합니다(responsible disclosure).

If you find a security issue, please report it privately via **Security and quality → Report a vulnerability** instead of opening a public issue.

## 지원 버전

| 버전 | 지원 |
|---|---|
| 최신 main | ✅ |
| 이전 버전 | ❌ |

## 이 도구의 보안 원칙

- 점검은 읽기 전용(`SecurityAudit`)으로 하고, 증적 업로드는 지정한 버킷 경로의 `s3:PutObject`만 씁니다.
- 자동 점검은 GitHub Actions OIDC 임시 자격증명(1시간)을 쓰며, 저장소에 액세스 키를 두지 않습니다.
- 실제 증적(`evidence/`)은 저장소에 올리지 않고, 계정 ID는 기본으로 마스킹합니다.
- push마다 gitleaks(비밀값 유출 검사)와 CodeQL(정적 분석)이 돌고, Dependabot이 의존성 취약점을 알립니다.
