"""TraceCore 5G — Spatial Brutalist Signal Intelligence ASGI Server."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import json
import shutil
import tempfile
from typing import Any

import pandas as pd
from starlette.applications import Starlette
from starlette.responses import FileResponse, JSONResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles
import uvicorn

from dashboard.views import compute_dashboard_metrics
from forensic_engine import (
    EVENT_COLUMNS,
    TRAFFIC_COLUMNS,
    DetectionConfig,
    EvidenceManager,
    PcapAnalysisBundle,
    analyse_traffic,
    build_timeline,
    correlate_events,
    generate_case_summary,
    load_events_csv,
    load_open5gs_log,
    load_traffic_csv,
    parse_pcap_bundle,
    sha256_bytes,
)
from protocols import find_tshark, summarize_gtpu, summarize_nas, summarize_ngap, summarize_sctp
from reporting import export_html, export_json, export_pdf

ROOT = Path(__file__).parent
WEB_DIR = ROOT / "web"
CONFIG_PATH = ROOT / "config" / "default_config.json"


class TraceCoreSession:
    """In-memory active forensic investigation session."""

    def __init__(self) -> None:
        self.config = DetectionConfig.from_file(CONFIG_PATH)
        self.evidence_mgr = EvidenceManager(ROOT / "evidence", ROOT / "reports")
        self.case_id = "CASE-5G-001"
        self.case_name = "5G Eavesdropping Lab Investigation"
        self.analysis_scope = "Controlled 5G lab PCAP & core logs"
        self.dataset_mode = "sample_5g_lab"
        self.provenance = "SYNTHETIC 5G LAB CAPTURE"
        self.evidence_name = "sample_5g_lab.pcap + sample_open5gs_amf.log"
        self.session_evidence_ids: list[str] = []
        self._acquired_hashes: dict[str, str] = {}

        self.traffic = pd.DataFrame(columns=TRAFFIC_COLUMNS)
        self.events = pd.DataFrame(columns=EVENT_COLUMNS)
        self.bundle: PcapAnalysisBundle | None = None
        self.findings = []
        self.timeline = pd.DataFrame()
        self.incidents = []
        self.last_reports: list[dict[str, str]] = []

        self.load_sample_dataset("sample_5g_lab")

    def _recompute(self) -> None:
        self.findings = analyse_traffic(
            self.traffic,
            self.events,
            config=self.config,
            bundle=self.bundle,
            evidence_name=self.evidence_name,
        )
        self.timeline = build_timeline(self.traffic, self.events, self.findings, bundle=self.bundle)
        self.incidents = correlate_events(
            self.findings,
            self.events,
            window_seconds=self.config.correlation_window_seconds,
        )

    def load_sample_dataset(self, mode: str) -> None:
        self.dataset_mode = mode
        self.bundle = None
        self.traffic = pd.DataFrame(columns=TRAFFIC_COLUMNS)
        self.events = pd.DataFrame(columns=EVENT_COLUMNS)
        self.session_evidence_ids = []

        if mode == "sample_5g_lab":
            pcap_p = ROOT / "data" / "sample_5g_lab.pcap"
            log_p = ROOT / "data" / "sample_open5gs_amf.log"
            if pcap_p.exists():
                self.bundle = parse_pcap_bundle(pcap_p)
                self.traffic = self.bundle.traffic
            if log_p.exists():
                self.events = load_open5gs_log(log_p)
            self.evidence_name = "sample_5g_lab.pcap + sample_open5gs_amf.log"
            self.provenance = "SYNTHETIC 5G LAB CAPTURE"
        elif mode == "sample_5g_benign":
            pcap_p = ROOT / "data" / "sample_5g_benign.pcap"
            if pcap_p.exists():
                self.bundle = parse_pcap_bundle(pcap_p)
                self.traffic = self.bundle.traffic
            self.evidence_name = "sample_5g_benign.pcap"
            self.provenance = "SYNTHETIC BENIGN BASELINE"
        elif mode == "sample_csv":
            self.traffic = load_traffic_csv(ROOT / "data" / "sample_traffic.csv")
            self.events = load_events_csv(ROOT / "data" / "sample_events.csv")
            self.evidence_name = "sample_traffic.csv + sample_events.csv"
            self.provenance = "SYNTHETIC CSV DATASET"
        else:
            raise ValueError(f"Unsupported sample dataset mode: {mode}")

        self._recompute()

    def _acquire_once(self, filename: str, raw: bytes, desc: str) -> str:
        digest = sha256_bytes(raw)
        if digest not in self._acquired_hashes:
            rec = self.evidence_mgr.acquire_bytes(filename, raw, desc)
            self._acquired_hashes[digest] = rec.evidence_id
        return self._acquired_hashes[digest]

    def ingest_upload(
        self,
        *,
        pcap_bytes: tuple[str, bytes] | None = None,
        traffic_csv_bytes: tuple[str, bytes] | None = None,
        event_csv_bytes: tuple[str, bytes] | None = None,
        log_bytes: tuple[str, bytes] | None = None,
        preserve: bool = True,
    ) -> list[str]:
        preserved_names: list[str] = []
        self.dataset_mode = "custom"
        self.provenance = "USER-IMPORTED EVIDENCE"
        names: list[str] = []

        if pcap_bytes:
            fname, raw = pcap_bytes
            names.append(fname)
            if preserve:
                self.session_evidence_ids.append(self._acquire_once(fname, raw, "Uploaded PCAP/PCAPNG"))
                preserved_names.append(fname)
            suffix = Path(fname).suffix or ".pcap"
            with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
                tmp.write(raw)
                tmp_path = Path(tmp.name)
            try:
                self.bundle = parse_pcap_bundle(tmp_path)
                self.traffic = self.bundle.traffic
            finally:
                tmp_path.unlink(missing_ok=True)
        elif traffic_csv_bytes:
            fname, raw = traffic_csv_bytes
            names.append(fname)
            if preserve:
                self.session_evidence_ids.append(self._acquire_once(fname, raw, "Uploaded traffic CSV"))
                preserved_names.append(fname)
            with tempfile.NamedTemporaryFile(delete=False, suffix=".csv") as tmp:
                tmp.write(raw)
                tmp_path = Path(tmp.name)
            try:
                self.bundle = None
                self.traffic = load_traffic_csv(tmp_path)
            finally:
                tmp_path.unlink(missing_ok=True)

        if event_csv_bytes:
            fname, raw = event_csv_bytes
            names.append(fname)
            if preserve:
                self.session_evidence_ids.append(self._acquire_once(fname, raw, "Uploaded event CSV"))
                preserved_names.append(fname)
            with tempfile.NamedTemporaryFile(delete=False, suffix=".csv") as tmp:
                tmp.write(raw)
                tmp_path = Path(tmp.name)
            try:
                self.events = load_events_csv(tmp_path)
            finally:
                tmp_path.unlink(missing_ok=True)
        elif log_bytes:
            fname, raw = log_bytes
            names.append(fname)
            if preserve:
                self.session_evidence_ids.append(self._acquire_once(fname, raw, "Uploaded Open5GS/UERANSIM log"))
                preserved_names.append(fname)
            with tempfile.NamedTemporaryFile(delete=False, suffix=".log") as tmp:
                tmp.write(raw)
                tmp_path = Path(tmp.name)
            try:
                self.events = load_open5gs_log(tmp_path)
            finally:
                tmp_path.unlink(missing_ok=True)

        if names:
            self.evidence_name = " + ".join(names)
        self._recompute()
        return preserved_names

    def serialize_state(self) -> dict[str, Any]:
        manifest = self.evidence_mgr.load_manifest()
        metrics = compute_dashboard_metrics(self.traffic, self.events, self.findings, manifest)
        tshark_bin = find_tshark()
        wsl_ok = bool(shutil.which("wsl"))
        docker_ok = bool(shutil.which("docker"))

        gtpu_df = self.bundle.gtpu if self.bundle is not None else pd.DataFrame()
        sctp_df = self.bundle.sctp if self.bundle is not None else pd.DataFrame()
        ngap_df = self.bundle.ngap if self.bundle is not None else pd.DataFrame()
        nas_df = self.bundle.nas if self.bundle is not None else pd.DataFrame()

        lab_files = {}
        for rel in [
            "integrations/open5gs/amf_sample.yaml",
            "integrations/open5gs/upf_sample.yaml",
            "integrations/ueransim/gnb.yaml",
            "integrations/ueransim/ue.yaml",
        ]:
            p = ROOT / rel
            if p.exists():
                lab_files[rel] = p.read_text(encoding="utf-8")

        return {
            "case": {
                "case_id": self.case_id,
                "case_name": self.case_name,
                "analysis_scope": self.analysis_scope,
                "dataset_mode": self.dataset_mode,
                "evidence_name": self.evidence_name,
                "provenance": self.provenance,
            },
            "diagnostics": {
                "tshark_active": bool(tshark_bin),
                "tshark_path": tshark_bin or "Not detected (Scapy fallback)",
                "wsl_available": wsl_ok,
                "docker_available": docker_ok,
                "open5gs_status": "CONFIGURED_OFFLINE_BLOCKED_ON_WINDOWS_HOST",
                "rules_active": 10,
            },
            "metrics": metrics,
            "classification": (
                self.bundle.classification_summary
                if self.bundle is not None
                else {
                    "total_packets": len(self.traffic),
                    "generic_ip_packets": len(self.traffic),
                    "fiveg_related_packets": 0,
                    "parsed_5g_messages": 0,
                    "encrypted_nas_messages": 0,
                    "unclassified_packets": 0,
                }
            ),
            "summaries": {
                "gtpu": summarize_gtpu(gtpu_df),
                "sctp": summarize_sctp(sctp_df),
                "ngap": summarize_ngap(ngap_df),
                "nas": summarize_nas(nas_df),
            },
            "traffic": _df_records(self.traffic, limit=1000),
            "events": _df_records(self.events, limit=500),
            "gtpu": _df_records(gtpu_df, limit=500),
            "sctp": _df_records(sctp_df, limit=500),
            "ngap": _df_records(ngap_df, limit=500),
            "nas": _df_records(nas_df, limit=500),
            "findings": [f.to_dict() for f in self.findings],
            "timeline": _df_records(self.timeline, limit=600),
            "incidents": [i.to_dict() for i in self.incidents],
            "evidence_manifest": manifest,
            "analysis_history": self.evidence_mgr.load_analysis_history(),
            "last_reports": self.last_reports,
            "config": self.config.to_dict(),
            "lab_configs": lab_files,
        }


def _df_records(df: pd.DataFrame | None, limit: int = 500) -> list[dict[str, Any]]:
    if df is None or df.empty:
        return []
    clean = df.head(limit).copy()
    return json.loads(clean.to_json(orient="records"))


SESSION = TraceCoreSession()


async def index_page(request) -> Response:
    return FileResponse(WEB_DIR / "index.html")


async def api_state(request) -> JSONResponse:
    return JSONResponse(SESSION.serialize_state())


async def api_dataset(request) -> JSONResponse:
    body = await request.json()
    if "case_id" in body and str(body["case_id"]).strip():
        SESSION.case_id = str(body["case_id"]).strip()
    if "case_name" in body and str(body["case_name"]).strip():
        SESSION.case_name = str(body["case_name"]).strip()
    if "analysis_scope" in body and str(body["analysis_scope"]).strip():
        SESSION.analysis_scope = str(body["analysis_scope"]).strip()
    mode = body.get("dataset_mode")
    if mode and mode != "custom":
        try:
            SESSION.load_sample_dataset(mode)
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)
    else:
        SESSION._recompute()
    return JSONResponse(SESSION.serialize_state())


async def api_upload(request) -> JSONResponse:
    form = await request.form()
    preserve = str(form.get("preserve", "true")).lower() != "false"

    async def _read(field: str) -> tuple[str, bytes] | None:
        item = form.get(field)
        if item is not None and hasattr(item, "read"):
            raw = await item.read()
            if raw:
                return (item.filename or field, raw)
        return None

    pcap_data = await _read("pcap")
    tcsv_data = await _read("traffic_csv")
    ecsv_data = await _read("event_csv")
    log_data = await _read("log_file")

    if not any([pcap_data, tcsv_data, ecsv_data, log_data]):
        return JSONResponse({"error": "No non-empty evidence files provided."}, status_code=400)

    try:
        preserved = SESSION.ingest_upload(
            pcap_bytes=pcap_data,
            traffic_csv_bytes=tcsv_data,
            event_csv_bytes=ecsv_data,
            log_bytes=log_data,
            preserve=preserve,
        )
    except Exception as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)

    payload = SESSION.serialize_state()
    payload["preserved_files"] = preserved
    return JSONResponse(payload)


async def api_verify_evidence(request) -> JSONResponse:
    results = SESSION.evidence_mgr.verify_all()
    payload = SESSION.serialize_state()
    payload["verification_results"] = results
    return JSONResponse(payload)


async def api_export_reports(request) -> JSONResponse:
    body = await request.json() if (await request.body()) else {}
    analyst_notes = str(body.get("analyst_notes", ""))
    ts_slug = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    out_dir = SESSION.evidence_mgr.reports_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    manifest = SESSION.evidence_mgr.load_manifest()
    ev_inv = (
        [m for m in manifest if m.get("evidence_id") in SESSION.session_evidence_ids]
        if SESSION.session_evidence_ids
        else manifest[-5:]
    )
    proto_sum = SESSION.bundle.classification_summary if SESSION.bundle is not None else {}
    corr_dicts = [i.to_dict() for i in SESSION.incidents]

    safe_case = "".join(c if (c.isalnum() or c in "-_") else "_" for c in SESSION.case_id) or "CASE"
    pdf_path = export_pdf(
        out_dir / f"{safe_case}_{ts_slug}.pdf",
        SESSION.findings,
        SESSION.timeline,
        len(SESSION.traffic),
        len(SESSION.events),
        case_name=SESSION.case_name,
        case_id=SESSION.case_id,
        analysis_scope=SESSION.analysis_scope,
        evidence_inventory=ev_inv,
        protocol_summary=proto_sum,
        correlated_incidents=corr_dicts,
        analyst_notes=analyst_notes,
    )
    html_path = export_html(
        out_dir / f"{safe_case}_{ts_slug}.html",
        SESSION.findings,
        SESSION.timeline,
        len(SESSION.traffic),
        len(SESSION.events),
        case_name=SESSION.case_name,
        case_id=SESSION.case_id,
        analysis_scope=SESSION.analysis_scope,
        evidence_inventory=ev_inv,
        protocol_summary=proto_sum,
        correlated_incidents=corr_dicts,
        analyst_notes=analyst_notes,
    )
    json_path = export_json(
        out_dir / f"{safe_case}_{ts_slug}.json",
        SESSION.findings,
        len(SESSION.traffic),
        len(SESSION.events),
        case_name=SESSION.case_name,
        case_id=SESSION.case_id,
        analysis_scope=SESSION.analysis_scope,
        evidence_inventory=ev_inv,
        protocol_summary=proto_sum,
        correlated_incidents=corr_dicts,
        timeline=SESSION.timeline,
        analyst_notes=analyst_notes,
    )
    summary = generate_case_summary(SESSION.findings, len(SESSION.traffic), len(SESSION.events))
    SESSION.evidence_mgr.record_analysis_run(SESSION.case_id, SESSION.case_name, summary, SESSION.session_evidence_ids)
    SESSION.last_reports = [
        {"format": "PDF", "filename": pdf_path.name, "url": f"/api/reports/download/{pdf_path.name}"},
        {"format": "HTML", "filename": html_path.name, "url": f"/api/reports/download/{html_path.name}"},
        {"format": "JSON", "filename": json_path.name, "url": f"/api/reports/download/{json_path.name}"},
    ]
    return JSONResponse({"reports": SESSION.last_reports, "state": SESSION.serialize_state()})


async def api_download_report(request) -> Response:
    fname = Path(request.path_params["filename"]).name
    target = (SESSION.evidence_mgr.reports_dir / fname).resolve()
    reports_root = SESSION.evidence_mgr.reports_dir.resolve()
    if reports_root not in target.parents or not target.exists():
        return JSONResponse({"error": "Report not found"}, status_code=404)
    media = (
        "application/pdf"
        if target.suffix == ".pdf"
        else ("text/html" if target.suffix == ".html" else "application/json")
    )
    return FileResponse(target, media_type=media, filename=fname)


async def api_export_csv(request) -> Response:
    kind = request.path_params["kind"]
    if kind == "traffic":
        csv_bytes = SESSION.traffic.to_csv(index=False).encode("utf-8")
        return Response(
            csv_bytes,
            media_type="text/csv",
            headers={"Content-Disposition": 'attachment; filename="tracecore_traffic.csv"'},
        )
    if kind == "timeline":
        csv_bytes = SESSION.timeline.to_csv(index=False).encode("utf-8")
        return Response(
            csv_bytes,
            media_type="text/csv",
            headers={"Content-Disposition": 'attachment; filename="tracecore_timeline.csv"'},
        )
    return JSONResponse({"error": "Unknown CSV export kind"}, status_code=404)


async def api_update_config(request) -> JSONResponse:
    body = await request.json()
    raw = json.loads(CONFIG_PATH.read_text(encoding="utf-8")) if CONFIG_PATH.exists() else {}
    det = raw.setdefault("detection", {})
    int_keys = [
        "net_001_syn_threshold",
        "net_003_mtu_threshold",
        "net_003_min_large_packets",
        "fiveg_002_gtpu_unique_teid_threshold",
        "fiveg_003_sctp_abort_threshold",
        "fiveg_004_ngap_error_threshold",
        "fiveg_005_nas_auth_failure_threshold",
        "correlation_window_seconds",
    ]
    for k in int_keys:
        if k in body:
            det[k] = max(1, int(body[k]))
    for bkey in ["net_003_per_source", "fiveg_001_gtpu_zero_teid_alert", "fiveg_006_cleartext_identity_alert"]:
        if bkey in body:
            det[bkey] = bool(body[bkey])

    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    CONFIG_PATH.write_text(json.dumps(raw, indent=2), encoding="utf-8")
    SESSION.config = DetectionConfig.from_file(CONFIG_PATH)
    SESSION._recompute()
    return JSONResponse(SESSION.serialize_state())


routes = [
    Route("/", index_page),
    Route("/api/state", api_state),
    Route("/api/dataset", api_dataset, methods=["POST"]),
    Route("/api/upload", api_upload, methods=["POST"]),
    Route("/api/evidence/verify", api_verify_evidence, methods=["POST"]),
    Route("/api/reports/export", api_export_reports, methods=["POST"]),
    Route("/api/reports/download/{filename}", api_download_report),
    Route("/api/export/csv/{kind}", api_export_csv),
    Route("/api/config", api_update_config, methods=["POST"]),
]
if WEB_DIR.exists():
    routes.append(Mount("/assets", StaticFiles(directory=str(WEB_DIR)), name="assets"))

app = Starlette(routes=routes)


def run_server(host: str = "127.0.0.1", port: int = 8501) -> None:
    uvicorn.run(app, host=host, port=port, log_level="info")


if __name__ == "__main__":
    run_server()
