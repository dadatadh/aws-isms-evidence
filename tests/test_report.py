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


def test_fail_on_findings_exit_code(tmp_path):
    assert main(["demo", "--out", str(tmp_path), "--fail-on-findings"]) == 1
