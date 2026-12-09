"""Pruebas unitarias para el árbol de decisión determinista SSVC (core/ssvc.py, ADR-0027)."""
from core.ssvc import evaluate_ssvc, ssvc_priority


def test_kev_critical_yields_act():
    res = evaluate_ssvc(
        is_cisa_kev=True,
        epss_score=0.92,
        effective_severity="CRITICAL",
        cve_id="CVE-2021-44228",
        scan_engine="sca-native",
        asset_criticality="high",
        reachability_status="REACHABLE",
    )
    assert res["decision"] == "ACT"
    assert res["exploitation"] == "active"
    assert res["technical_impact"] == "total"
    assert "CISA KEV" in res["rationale"]


def test_kev_low_severity_supportive_yields_attend():
    res = evaluate_ssvc(
        is_cisa_kev=True,
        epss_score=0.05,
        effective_severity="LOW",
        cve_id="CVE-2024-0001",
        scan_engine="manual",
        asset_criticality="medium",
    )
    assert res["decision"] == "ATTEND"
    assert res["exploitation"] == "active"
    assert res["technical_impact"] == "partial"


def test_high_epss_critical_essential_yields_act():
    res = evaluate_ssvc(
        is_cisa_kev=False,
        epss_score=0.72,
        effective_severity="CRITICAL",
        cve_id="CVE-2024-3094",
        scan_engine="sca-native",
        asset_criticality="critical",
        reachability_status="REACHABLE",
    )
    assert res["decision"] == "ACT"
    assert res["exploitation"] == "poc"
    assert res["automatability"] == "yes"
    assert res["mission_prevalence"] == "essential"


def test_poc_medium_supportive_yields_track_star():
    res = evaluate_ssvc(
        is_cisa_kev=False,
        epss_score=0.60,
        effective_severity="MEDIUM",
        cve_id="CVE-2024-1234",
        scan_engine="nuclei",
        asset_criticality="medium",
    )
    assert res["decision"] == "TRACK_STAR"


def test_unreachable_reduces_automatability_and_impact():
    res = evaluate_ssvc(
        is_cisa_kev=False,
        epss_score=0.01,
        effective_severity="HIGH",
        cve_id="SCA-CVE-2024-29041",
        scan_engine="sca-native",
        asset_criticality="high",
        reachability_status="UNREACHABLE",
    )
    assert res["automatability"] == "no"
    assert res["technical_impact"] == "partial"
    assert res["decision"] == "TRACK"
    assert "UNREACHABLE" in res["rationale"]


def test_non_cve_critical_essential_yields_attend():
    res = evaluate_ssvc(
        is_cisa_kev=False,
        epss_score=0.0,
        effective_severity="CRITICAL",
        cve_id="HARDCODED-SECRET",
        scan_engine="sast-native",
        asset_criticality="high",
        reachability_status="REACHABLE",
    )
    assert res["decision"] == "ATTEND"
    assert ssvc_priority(res["decision"]) > ssvc_priority("TRACK_STAR") > ssvc_priority("TRACK")


def test_missing_epss_is_declared_and_not_treated_as_poc():
    # Regresión 2026-12-08: /api/remediation rellenaba EPSS con 0.15, y un CRITICAL sin dato salía como explotación «poc».
    res = evaluate_ssvc(is_cisa_kev=False, epss_score=None, effective_severity="CRITICAL", cve_id="CVE-2025-0001")
    assert res["exploitation"] == "none"
    assert res["epss_known"] is False
    assert "EPSS sin dato" in res["rationale"]
    fabricated = evaluate_ssvc(is_cisa_kev=False, epss_score=0.15, effective_severity="CRITICAL", cve_id="CVE-2025-0001")
    assert fabricated["exploitation"] == "poc"          # lo que producía el valor inventado
    assert evaluate_ssvc(False, "no-number", "HIGH")["epss_known"] is False
