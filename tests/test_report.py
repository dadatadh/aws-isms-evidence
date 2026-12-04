import hashlib
import json

from isms_evidence.cli import main


def test_demo_builds_evidence_package(tmp_path):
    assert main(["demo", "--out", str(tmp_path)]) == 0
    folder = next(tmp_path.iterdir())
    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))

    # 1) 계정 ID 마스킹이 기본값이어야 한다 (깃허브에 올릴 샘플 보호)
    assert "123456789012" not in (folder / "report.md").read_text(encoding="utf-8")
    assert "123456789012" not in (folder / "raw" / "credential_report.csv").read_text(encoding="utf-8")

    # 2) manifest 의 해시가 실제 파일과 일치해야 한다 (증적 무결성)
    for rel, digest in manifest["files"].items():
        assert hashlib.sha256((folder / rel).read_bytes()).hexdigest() == digest

    # 3) 리포트에 ISMS-P 통제 항목별 요약이 들어가야 한다
    report = (folder / "report.md").read_text(encoding="utf-8")
    assert "2.5.3 사용자 인증" in report and "2.10.2 클라우드 보안" in report


def test_blocked_region_is_error_not_pass():
    """SCP 등으로 모든 리전 조회가 막히면 NET-01 을 PASS 가 아니라 ERROR(점검 불가)로 남겨야 한다."""
    from datetime import datetime, timezone
    from pathlib import Path

    from isms_evidence.cli import run_checks
    from isms_evidence.models import Finding, Status

    cred = (Path(__file__).parent / "fixtures" / "credential_report.csv").read_text(encoding="utf-8")
    blocked = [Finding("NET-01", Status.ERROR, "1개 리전", "조회 불가 - UnauthorizedOperation: SCP 명시적 거부")]
    data = {"credential_report": cred, "security_groups": []}
    findings = run_checks(data, None, datetime(2026, 12, 3, tzinfo=timezone.utc), blocked)
    net = [f for f in findings if f.check_id == "NET-01"]
    assert [f.status for f in net] == [Status.ERROR]
    assert net[0].isms_p_controls  # 오류 결과에도 ISMS-P 매핑이 붙어야 한다


def test_fail_on_findings_exit_code(tmp_path):
    assert main(["demo", "--out", str(tmp_path), "--fail-on-findings"]) == 1
