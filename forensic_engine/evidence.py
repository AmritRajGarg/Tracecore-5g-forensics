"""Digital forensic evidence preservation, manifest management, SHA-256 hashing & integrity verification."""

from __future__ import annotations

from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path
import hashlib
import json
import shutil
import uuid


def sha256_file(path: str | Path, chunk_size: int = 1024 * 1024) -> str:
    """Compute SHA-256 hex digest of a file without loading it entirely into memory."""
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_bytes(data: bytes) -> str:
    """Compute SHA-256 hex digest of in-memory bytes."""
    return hashlib.sha256(data).hexdigest()


@dataclass
class EvidenceRecord:
    evidence_id: str
    original_filename: str
    preserved_path: str
    file_type: str
    file_size: int
    acquisition_timestamp: str
    sha256: str
    source_description: str
    analysis_status: str = "acquired"
    integrity_status: str = "VERIFIED"
    last_verified_at: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


class EvidenceManager:
    """Manages an immutable-copy evidence store and JSON manifest.

    Note: SHA-256 hashing supports integrity verification after acquisition; it does
    not by itself constitute a complete legal chain-of-custody system.
    """

    def __init__(self, evidence_dir: str | Path = "evidence", reports_dir: str | Path = "reports") -> None:
        self.evidence_dir = Path(evidence_dir)
        self.preserved_dir = self.evidence_dir / "preserved"
        self.manifest_path = self.evidence_dir / "manifest.json"
        self.reports_dir = Path(reports_dir)
        self.history_path = self.reports_dir / "history.json"
        self.preserved_dir.mkdir(parents=True, exist_ok=True)
        self.reports_dir.mkdir(parents=True, exist_ok=True)

    def load_manifest(self) -> list[dict]:
        if not self.manifest_path.exists():
            return []
        try:
            return json.loads(self.manifest_path.read_text(encoding="utf-8"))
        except Exception:
            return []

    def _save_manifest(self, records: list[dict]) -> None:
        self.manifest_path.write_text(json.dumps(records, indent=2), encoding="utf-8")

    def acquire_file(self, source_path: str | Path, source_description: str = "Lab upload") -> EvidenceRecord:
        """Preserve an original copy of an evidence file and record its SHA-256 digest."""
        src = Path(source_path)
        if not src.exists():
            raise FileNotFoundError(f"Evidence file not found: {src}")
        now = datetime.now(timezone.utc).isoformat()
        ev_id = f"EV-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:6]}"
        safe_name = Path(src.name).name
        dest = self.preserved_dir / f"{ev_id}_{safe_name}"
        shutil.copy2(src, dest)
        digest = sha256_file(dest)
        rec = EvidenceRecord(
            evidence_id=ev_id,
            original_filename=safe_name,
            preserved_path=str(dest),
            file_type=src.suffix.lstrip(".").upper() or "UNKNOWN",
            file_size=dest.stat().st_size,
            acquisition_timestamp=now,
            sha256=digest,
            source_description=source_description,
            analysis_status="acquired",
            integrity_status="VERIFIED",
            last_verified_at=now,
        )
        manifest = self.load_manifest()
        manifest.append(rec.to_dict())
        self._save_manifest(manifest)
        return rec

    def acquire_bytes(self, filename: str, data: bytes, source_description: str = "Dashboard upload") -> EvidenceRecord:
        """Preserve uploaded bytes as an evidence file without overwriting prior acquisitions."""
        now = datetime.now(timezone.utc).isoformat()
        ev_id = f"EV-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:6]}"
        safe_name = Path(filename).name
        dest = self.preserved_dir / f"{ev_id}_{safe_name}"
        dest.write_bytes(data)
        digest = sha256_bytes(data)
        rec = EvidenceRecord(
            evidence_id=ev_id,
            original_filename=safe_name,
            preserved_path=str(dest),
            file_type=Path(safe_name).suffix.lstrip(".").upper() or "UNKNOWN",
            file_size=len(data),
            acquisition_timestamp=now,
            sha256=digest,
            source_description=source_description,
            analysis_status="acquired",
            integrity_status="VERIFIED",
            last_verified_at=now,
        )
        manifest = self.load_manifest()
        manifest.append(rec.to_dict())
        self._save_manifest(manifest)
        return rec

    def verify_evidence(self, evidence_id: str) -> dict:
        """Recalculate SHA-256 of a preserved evidence file and compare with recorded digest."""
        manifest = self.load_manifest()
        now = datetime.now(timezone.utc).isoformat()
        for entry in manifest:
            if entry.get("evidence_id") == evidence_id:
                p = Path(entry.get("preserved_path", ""))
                if not p.exists():
                    entry["integrity_status"] = "MISSING_FILE"
                    entry["last_verified_at"] = now
                    self._save_manifest(manifest)
                    return entry
                current = sha256_file(p)
                entry["integrity_status"] = "VERIFIED" if current == entry.get("sha256") else "MODIFIED_MISMATCH"
                entry["current_sha256"] = current
                entry["last_verified_at"] = now
                self._save_manifest(manifest)
                return entry
        raise KeyError(f"Evidence ID not found: {evidence_id}")

    def verify_all(self) -> list[dict]:
        """Verify all records in the evidence manifest."""
        manifest = self.load_manifest()
        results = []
        for entry in manifest:
            results.append(self.verify_evidence(entry["evidence_id"]))
        return results

    def update_status(self, evidence_id: str, status: str) -> None:
        manifest = self.load_manifest()
        for entry in manifest:
            if entry.get("evidence_id") == evidence_id:
                entry["analysis_status"] = status
        self._save_manifest(manifest)

    def record_analysis_run(self, case_id: str, case_name: str, summary: dict, evidence_ids: list[str]) -> dict:
        """Append a reproducible analysis run entry to reports/history.json."""
        history = self.load_analysis_history()
        entry = {
            "run_id": f"RUN-{uuid.uuid4().hex[:8]}",
            "case_id": case_id,
            "case_name": case_name,
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "evidence_ids": evidence_ids,
            "packets_analysed": summary.get("packets_analysed", 0),
            "events_analysed": summary.get("events_analysed", 0),
            "findings_total": summary.get("findings_total", 0),
            "severity_counts": summary.get("severity_counts", {}),
        }
        history.append(entry)
        self.history_path.write_text(json.dumps(history, indent=2), encoding="utf-8")
        return entry

    def load_analysis_history(self) -> list[dict]:
        if not self.history_path.exists():
            return []
        try:
            return json.loads(self.history_path.read_text(encoding="utf-8"))
        except Exception:
            return []
