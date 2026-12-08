"""Local vulnerability records in Parquet, queried through DuckDB."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import duckdb
import pyarrow as pa
import pyarrow.parquet as pq

PARQUET_NAME = "vulnerabilities.parquet"


@dataclass(frozen=True)
class VulnerabilityRecord:
    vulnerability_id: str
    source: str
    title: str
    description: str
    cve_id: str
    ghsa_id: str
    osv_id: str
    cwe: str
    cvss_score: float | None
    cvss_vector: str
    severity: str
    affected_product: str
    affected_cpe: str
    version_range: str
    fix_version: str
    reference: str
    kev_status: str
    published_at: str
    modified_at: str


def parse_documents(documents: list[dict]) -> list[VulnerabilityRecord]:
    records: list[VulnerabilityRecord] = []
    for document in documents:
        records.extend(_parse_one(document))
    return records


def write_dataset(directory: Path, records: list[VulnerabilityRecord]) -> tuple[list[VulnerabilityRecord], list[dict]]:
    """Write the merged dataset. Conflicting scores are withheld from the match file."""
    merged, conflicts = merge_records(records)
    usable = [row for row in merged if row.vulnerability_id not in {item["vulnerability_id"] for item in conflicts}]
    directory.mkdir(parents=True, exist_ok=True)
    _write_parquet(directory / PARQUET_NAME, usable)
    (directory / "review.json").write_text(json.dumps(conflicts), encoding="utf-8")
    freshness = {
        "synced_at": datetime.now(timezone.utc).isoformat(),
        "sources": sorted({row.source for row in records}),
        "record_count": len(usable),
        "conflict_count": len(conflicts),
    }
    (directory / "freshness.json").write_text(json.dumps(freshness), encoding="utf-8")
    return usable, conflicts


def load_conflicts(directory: Path) -> list[dict]:
    path = directory / "review.json"
    if not path.exists():
        return []
    loaded = json.loads(path.read_text(encoding="utf-8"))
    return loaded if isinstance(loaded, list) else []


def load_freshness(directory: Path) -> dict:
    path = directory / "freshness.json"
    if not path.exists():
        return {}
    loaded = json.loads(path.read_text(encoding="utf-8"))
    return loaded if isinstance(loaded, dict) else {}


def match_product(directory: Path, product: str, version: str) -> list[dict]:
    path = directory / PARQUET_NAME
    if not path.exists():
        return []
    connection = duckdb.connect()
    try:
        result = connection.execute(
            "SELECT * FROM read_parquet(?) WHERE lower(affected_product) = lower(?)",
            [str(path), product],
        )
        columns = [item[0] for item in result.description]
        raw_rows = [dict(zip(columns, row, strict=True)) for row in result.fetchall()]
    finally:
        connection.close()
    matched: list[dict] = []
    for row in raw_rows:
        if version_matches(version, str(row.get("version_range") or "")):
            matched.append(row)
    return matched


def merge_records(records: list[VulnerabilityRecord]) -> tuple[list[VulnerabilityRecord], list[dict]]:
    grouped: dict[str, list[VulnerabilityRecord]] = {}
    for record in records:
        grouped.setdefault(record.vulnerability_id, []).append(record)
    merged: list[VulnerabilityRecord] = []
    conflicts: list[dict] = []
    for vulnerability_id, group in grouped.items():
        scores = {item.cvss_score for item in group if item.cvss_score is not None}
        if len(scores) > 1:
            conflicts.append(
                {
                    "vulnerability_id": vulnerability_id,
                    "cvss_scores": sorted(scores),
                    "sources": sorted({item.source for item in group}),
                }
            )
            continue
        merged.append(_merge_group(group))
    return merged, conflicts


def version_matches(version: str, spec: str) -> bool:
    if not spec or spec == "*":
        return False
    parsed = _parse_version(version)
    if parsed is None:
        return False
    for part in spec.split(","):
        piece = part.strip()
        if not piece:
            continue
        op, raw = _split_op(piece)
        bound = _parse_version(raw)
        if bound is None or not _compare(parsed, bound, op):
            return False
    return True


def _parse_one(document: dict) -> list[VulnerabilityRecord]:
    if "vulnerabilities" in document and document.get("vulnerabilities") and "cveID" in document["vulnerabilities"][0]:
        return [_from_kev(item) for item in document["vulnerabilities"]]
    if "vulnerabilities" in document:
        return [_from_nvd(item) for item in document["vulnerabilities"] if "cve" in item]
    if "affected" in document and "id" in document:
        return _from_osv(document)
    return []


def _from_nvd(item: dict) -> VulnerabilityRecord:
    cve = item["cve"]
    description = ""
    for entry in cve.get("descriptions") or []:
        if entry.get("lang") == "en":
            description = str(entry.get("value") or "")
            break
    score: float | None = None
    vector = ""
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30"):
        values = metrics.get(key) or []
        if values:
            data = values[0].get("cvssData") or {}
            score = data.get("baseScore")
            vector = str(data.get("vectorString") or "")
            break
    cwe = ""
    for weakness in cve.get("weaknesses") or []:
        for desc in weakness.get("description") or []:
            if str(desc.get("value") or "").startswith("CWE-"):
                cwe = str(desc["value"])
                break
    product, cpe, version_range = _from_nvd_configurations(cve.get("configurations") or [])
    return VulnerabilityRecord(
        vulnerability_id=str(cve.get("id") or ""),
        source="nvd",
        title=str(cve.get("id") or ""),
        description=description,
        cve_id=str(cve.get("id") or ""),
        ghsa_id="",
        osv_id="",
        cwe=cwe,
        cvss_score=float(score) if score is not None else None,
        cvss_vector=vector,
        severity=_severity(float(score) if score is not None else None),
        affected_product=product,
        affected_cpe=cpe,
        version_range=version_range,
        fix_version="",
        reference=str((cve.get("references") or [{}])[0].get("url") or ""),
        kev_status="",
        published_at=str(cve.get("published") or ""),
        modified_at=str(cve.get("lastModified") or ""),
    )


def _from_kev(item: dict) -> VulnerabilityRecord:
    cve_id = str(item.get("cveID") or "")
    return VulnerabilityRecord(
        vulnerability_id=cve_id,
        source="cisa-kev",
        title=str(item.get("vulnerabilityName") or cve_id),
        description=str(item.get("shortDescription") or ""),
        cve_id=cve_id,
        ghsa_id="",
        osv_id="",
        cwe="",
        cvss_score=None,
        cvss_vector="",
        severity="",
        affected_product=str(item.get("product") or ""),
        affected_cpe="",
        version_range="",
        fix_version="",
        reference="",
        kev_status="known-exploited",
        published_at=str(item.get("dateAdded") or ""),
        modified_at="",
    )


def _from_osv(document: dict) -> list[VulnerabilityRecord]:
    vuln_id = str(document.get("id") or "")
    cve_id = ""
    ghsa_id = vuln_id if vuln_id.startswith("GHSA-") else ""
    for alias in document.get("aliases") or []:
        if str(alias).startswith("CVE-"):
            cve_id = str(alias)
    severity_score: float | None = None
    for entry in document.get("severity") or []:
        if entry.get("type") == "CVSS_V3" and entry.get("score"):
            severity_score = _cvss_base_from_vector(str(entry["score"]))
    records: list[VulnerabilityRecord] = []
    for affected in document.get("affected") or []:
        package = (affected.get("package") or {}).get("name") or ""
        version_range, fix_version = _osv_range(affected.get("ranges") or [])
        records.append(
            VulnerabilityRecord(
                vulnerability_id=cve_id or vuln_id,
                source="osv",
                title=str(document.get("summary") or vuln_id),
                description=str(document.get("details") or ""),
                cve_id=cve_id,
                ghsa_id=ghsa_id,
                osv_id=vuln_id,
                cwe="",
                cvss_score=severity_score,
                cvss_vector="",
                severity=_severity(severity_score),
                affected_product=str(package),
                affected_cpe="",
                version_range=version_range,
                fix_version=fix_version,
                reference=str((document.get("references") or [{}])[0].get("url") or ""),
                kev_status="",
                published_at=str(document.get("published") or ""),
                modified_at=str(document.get("modified") or ""),
            )
        )
    return records


def _from_nvd_configurations(configurations: list[dict]) -> tuple[str, str, str]:
    for configuration in configurations:
        for node in configuration.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                criteria = str(match.get("criteria") or "")
                parts = criteria.split(":")
                product = parts[4] if len(parts) > 4 else ""
                start = str(match.get("versionStartIncluding") or "")
                end = str(match.get("versionEndExcluding") or match.get("versionEndIncluding") or "")
                spec = ""
                if start and end:
                    op = "<" if match.get("versionEndExcluding") else "<="
                    spec = f">={start},{op}{end}"
                elif start:
                    spec = f">={start}"
                return product, criteria, spec
    return "", "", ""


def _osv_range(ranges: list[dict]) -> tuple[str, str]:
    introduced = ""
    fixed = ""
    for block in ranges:
        for event in block.get("events") or []:
            if "introduced" in event:
                introduced = str(event["introduced"])
            if "fixed" in event:
                fixed = str(event["fixed"])
    if introduced and fixed:
        return f">={introduced},<{fixed}", fixed
    if introduced:
        return f">={introduced}", ""
    return "", fixed


def _merge_group(group: list[VulnerabilityRecord]) -> VulnerabilityRecord:
    current = group[0]
    for item in group[1:]:
        current = VulnerabilityRecord(
            vulnerability_id=current.vulnerability_id,
            source=",".join(sorted({current.source, item.source})),
            title=current.title or item.title,
            description=current.description or item.description,
            cve_id=current.cve_id or item.cve_id,
            ghsa_id=current.ghsa_id or item.ghsa_id,
            osv_id=current.osv_id or item.osv_id,
            cwe=current.cwe or item.cwe,
            cvss_score=current.cvss_score if current.cvss_score is not None else item.cvss_score,
            cvss_vector=current.cvss_vector or item.cvss_vector,
            severity=current.severity or item.severity,
            affected_product=current.affected_product or item.affected_product,
            affected_cpe=current.affected_cpe or item.affected_cpe,
            version_range=current.version_range or item.version_range,
            fix_version=current.fix_version or item.fix_version,
            reference=current.reference or item.reference,
            kev_status=current.kev_status or item.kev_status,
            published_at=current.published_at or item.published_at,
            modified_at=current.modified_at or item.modified_at,
        )
    return current


def _write_parquet(path: Path, records: list[VulnerabilityRecord]) -> None:
    columns = {
        "vulnerability_id": pa.string(),
        "source": pa.string(),
        "title": pa.string(),
        "description": pa.string(),
        "cve_id": pa.string(),
        "ghsa_id": pa.string(),
        "osv_id": pa.string(),
        "cwe": pa.string(),
        "cvss_score": pa.float64(),
        "cvss_vector": pa.string(),
        "severity": pa.string(),
        "affected_product": pa.string(),
        "affected_cpe": pa.string(),
        "version_range": pa.string(),
        "fix_version": pa.string(),
        "reference": pa.string(),
        "kev_status": pa.string(),
        "published_at": pa.string(),
        "modified_at": pa.string(),
    }
    if not records:
        table = pa.table({name: pa.array([], type=kind) for name, kind in columns.items()})
    else:
        table = pa.Table.from_pylist([record.__dict__ for record in records], schema=pa.schema(columns))
    pq.write_table(table, path)


def _severity(score: float | None) -> str:
    if score is None:
        return ""
    if score >= 9:
        return "critical"
    if score >= 7:
        return "high"
    if score >= 4:
        return "medium"
    return "low"


def _cvss_base_from_vector(vector: str) -> float | None:
    """OSV sometimes stores a vector. A numeric score is used when the field is numeric."""
    try:
        return float(vector)
    except ValueError:
        return None


def _parse_version(value: str) -> tuple[int, ...] | None:
    if not value or value == "0":
        return (0,)
    parts: list[int] = []
    for piece in value.split("."):
        digits = ""
        for char in piece:
            if char.isdigit():
                digits += char
            else:
                break
        if not digits:
            return None
        parts.append(int(digits))
    return tuple(parts)


def _split_op(expr: str) -> tuple[str, str]:
    for op in (">=", "<=", ">", "<", "="):
        if expr.startswith(op):
            return op, expr[len(op) :]
    return "=", expr


def _compare(left: tuple[int, ...], right: tuple[int, ...], op: str) -> bool:
    width = max(len(left), len(right))
    a = left + (0,) * (width - len(left))
    b = right + (0,) * (width - len(right))
    if op == ">=":
        return a >= b
    if op == "<=":
        return a <= b
    if op == ">":
        return a > b
    if op == "<":
        return a < b
    return a == b
