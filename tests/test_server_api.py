from pathlib import Path
import json
from starlette.testclient import TestClient

from server import SESSION, app, CONFIG_PATH


def test_spa_assets_and_api_state():
    client = TestClient(app)
    r_idx = client.get("/")
    assert r_idx.status_code == 200
    assert "TRACECORE 5G" in r_idx.text
    assert "5G Signal Intelligence &amp; Digital Forensics" in r_idx.text

    assert client.get("/assets/styles.css").status_code == 200
    assert client.get("/assets/app.js").status_code == 200
    assert client.get("/assets/topology.js").status_code == 200
    assert client.get("/assets/charts.js").status_code == 200
    assert client.get("/assets/vendor/echarts.min.js").status_code == 200

    st = client.get("/api/state")
    assert st.status_code == 200
    data = st.json()
    assert data["metrics"]["total_packets"] > 0
    assert data["metrics"]["total_findings"] > 0
    assert "sample_5g_lab" == data["case"]["dataset_mode"]


def test_dataset_switching_and_benign_control():
    client = TestClient(app)
    r = client.post(
        "/api/dataset",
        json={"dataset_mode": "sample_5g_benign", "case_id": "CASE-BENIGN"},
    )
    assert r.status_code == 200
    assert r.json()["metrics"]["total_findings"] == 0
    assert r.json()["case"]["case_id"] == "CASE-BENIGN"

    # Restore default lab dataset & case ID
    r2 = client.post(
        "/api/dataset",
        json={"dataset_mode": "sample_5g_lab", "case_id": "CASE-5G-001"},
    )
    assert r2.status_code == 200
    assert r2.json()["metrics"]["total_findings"] > 0


def test_upload_verify_export_and_csv_endpoints(tmp_path: Path):
    client = TestClient(app)
    # Use a temporary EvidenceManager directory during test so repo manifest stays clean
    orig_mgr = SESSION.evidence_mgr
    from forensic_engine import EvidenceManager

    SESSION.evidence_mgr = EvidenceManager(tmp_path / "evidence", tmp_path / "reports")
    SESSION._acquired_hashes.clear()
    try:
        pcap_bytes = Path("data/sample_5g_benign.pcap").read_bytes()
        r_up = client.post(
            "/api/upload",
            files={"pcap": ("benign_upload.pcap", pcap_bytes, "application/octet-stream")},
            data={"preserve": "true"},
        )
        assert r_up.status_code == 200
        up_json = r_up.json()
        assert up_json["case"]["provenance"] == "USER-IMPORTED EVIDENCE"
        assert len(up_json["evidence_manifest"]) == 1

        r_ver = client.post("/api/evidence/verify")
        assert r_ver.status_code == 200
        assert r_ver.json()["evidence_manifest"][0]["integrity_status"] == "VERIFIED"

        r_exp = client.post("/api/reports/export", json={"analyst_notes": "API verified"})
        assert r_exp.status_code == 200
        reports = r_exp.json()["reports"]
        assert len(reports) == 3
        for rep in reports:
            dl = client.get(rep["url"])
            assert dl.status_code == 200

        # Path traversal block check
        assert client.get("/api/reports/download/..%2Fserver.py").status_code == 404

        assert client.get("/api/export/csv/traffic").status_code == 200
        assert client.get("/api/export/csv/timeline").status_code == 200
    finally:
        SESSION.evidence_mgr = orig_mgr
        SESSION._acquired_hashes.clear()
        SESSION.load_sample_dataset("sample_5g_lab")


def test_config_update_restored():
    client = TestClient(app)
    orig_text = CONFIG_PATH.read_text(encoding="utf-8")
    try:
        r = client.post("/api/config", json={"net_001_syn_threshold": 50})
        assert r.status_code == 200
        assert r.json()["config"]["net_001_syn_threshold"] == 50
    finally:
        CONFIG_PATH.write_text(orig_text, encoding="utf-8")
        from forensic_engine import DetectionConfig

        SESSION.config = DetectionConfig.from_file(CONFIG_PATH)
        SESSION._recompute()
