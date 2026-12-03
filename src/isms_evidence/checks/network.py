"""보안그룹 점검 (NET-01): 인터넷 전체(0.0.0.0/0, ::/0)에 관리·DB 포트를 연 규칙 찾기."""
from __future__ import annotations

from isms_evidence.models import Finding, Status

OPEN_CIDRS = {"0.0.0.0/0", "::/0"}
RISKY_PORTS = {
    22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL", 1433: "MSSQL",
    1521: "Oracle", 6379: "Redis", 27017: "MongoDB", 9200: "Elasticsearch", 23: "Telnet",
}


def _open_sources(perm: dict) -> list[str]:
    v4 = [r["CidrIp"] for r in perm.get("IpRanges", []) if r.get("CidrIp") in OPEN_CIDRS]
    v6 = [r["CidrIpv6"] for r in perm.get("Ipv6Ranges", []) if r.get("CidrIpv6") in OPEN_CIDRS]
    return v4 + v6


def _risky_ports_in(perm: dict) -> list[str]:
    if perm.get("IpProtocol") == "-1":  # 모든 프로토콜·모든 포트
        return ["ALL TRAFFIC"]
    lo, hi = perm.get("FromPort"), perm.get("ToPort")
    if lo is None or hi is None:
        return []
    return [f"{p}/{name}" for p, name in RISKY_PORTS.items() if lo <= p <= hi]


def check_open_security_groups(groups: list[dict]) -> list[Finding]:
    """groups: ec2.describe_security_groups() 의 SecurityGroups 에 Region 키를 더한 목록."""
    out = []
    for sg in groups:
        resource = f"{sg.get('Region', '?')}/{sg['GroupId']}({sg.get('GroupName', '')})"
        problems = []
        for perm in sg.get("IpPermissions", []):
            sources = _open_sources(perm)
            if not sources:
                continue
            for port in _risky_ports_in(perm):
                problems.append(f"{port} ← {', '.join(sources)}")
        if problems:
            out.append(Finding("NET-01", Status.FAIL, resource, "; ".join(problems)))
        else:
            out.append(Finding("NET-01", Status.PASS, resource, "전체 허용된 위험 포트 없음"))
    return out or [Finding("NET-01", Status.PASS, "-", "보안그룹 없음")]
