"""
pytest unit tests for the Validator Fleet Operational Readiness Audit Framework.

All threshold values are anchored to M5 Validator Telemetry and Health Scoring
Framework (Section 2.1, Appendix A.1) and M3 Routing Logic:

  NODE_HEARTBEAT gap trigger:     90s (3 missed 30s cycles)
  NODE_LATENCY_P95 critical:      400ms (M5 A.1; M3 CRS failover)
  NODE_CEREMONY_SUCCESS critical: below 95% (0.95 minimum)
  NODE_SLOT_PARTICIPATION critical: below 90% (0.90 minimum)
  NODE_RESOURCE CPU ceiling:      80%
  NODE_FRESHNESS readiness gate:  last payload within 60s (multiplier=1.0)
    -> stale: 60-90s (multiplier=0.5) = FAIL
    -> offline: >90s (multiplier=0.0) = FAIL
"""

import json
import pytest
from fleet_readiness_audit import (
    AuditConfig,
    FleetReadinessAuditor,
    TelemetrySnapshot,
    freshness_multiplier,
    FRESHNESS_FULL_THRESHOLD_SECONDS,
    FRESHNESS_STALE_THRESHOLD_SECONDS,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def make_manifest_entry(
    wallet_address="rTest1",
    software_version="2.1.0",
    operator_id="op-A",
) -> dict:
    return {
        "wallet_address": wallet_address,
        "software_version": software_version,
        "operator_id": operator_id,
        "expected_telemetry_channels": [
            "NODE_HEARTBEAT", "NODE_LATENCY_P95", "NODE_CEREMONY_SUCCESS",
            "NODE_SLOT_PARTICIPATION", "NODE_RESOURCE", "NODE_INTEGRITY",
            "NODE_FRESHNESS",
        ],
        "deployment_metadata": {
            "environment": "mainnet",
            "region": "us-east-1",
            "deploy_timestamp": "2026-03-25T00:00:00Z",
        },
    }


def make_healthy_telemetry(wallet_address="rTest1") -> TelemetrySnapshot:
    """
    Builds a telemetry snapshot that passes all six dimensions.

    Values chosen relative to M5-anchored thresholds:
    - heartbeat: 30s  (gap trigger: 90s)
    - latency:   180ms (critical: 400ms)
    - ceremony:  0.98  (critical: below 0.95)
    - slot part: 0.96  (critical: below 0.90)
    - resource:  62%   (CPU ceiling: 80%)
    - integrity: True
    - freshness: 45s   (within 60s -> multiplier=1.0)
    """
    return TelemetrySnapshot(
        wallet_address=wallet_address,
        heartbeat_age_seconds=30.0,
        latency_p95_ms=180.0,
        ceremony_success_rate=0.98,
        slot_participation_rate=0.96,
        resource_utilization_pct=62.0,
        integrity_pass=True,
        freshness_age_seconds=45.0,
    )


DEFAULT_CONFIG = AuditConfig()  # M5-anchored defaults


# ---------------------------------------------------------------------------
# NODE_FRESHNESS multiplier unit tests (M5 Tel/Health Section 3.1)
# ---------------------------------------------------------------------------
def test_freshness_multiplier_full():
    """Payload within 60s -> multiplier 1.0."""
    assert freshness_multiplier(0.0) == 1.0
    assert freshness_multiplier(59.9) == 1.0
    assert freshness_multiplier(60.0) == 1.0


def test_freshness_multiplier_stale():
    """Payload 60-90s ago -> multiplier 0.5 (stale)."""
    assert freshness_multiplier(60.1) == 0.5
    assert freshness_multiplier(75.0) == 0.5
    assert freshness_multiplier(90.0) == 0.5


def test_freshness_multiplier_offline():
    """Payload older than 90s -> multiplier 0.0 (offline)."""
    assert freshness_multiplier(90.1) == 0.0
    assert freshness_multiplier(200.0) == 0.0
    assert freshness_multiplier(float("inf")) == 0.0


# ---------------------------------------------------------------------------
# Test 1: All validators passing
# ---------------------------------------------------------------------------
def test_all_validators_passing():
    """Fleet of 3 healthy validators across 3 operators should yield PASS."""
    manifest = [
        make_manifest_entry("rA", operator_id="op-A"),
        make_manifest_entry("rB", operator_id="op-B"),
        make_manifest_entry("rC", operator_id="op-C"),
    ]
    telemetry = {
        "rA": make_healthy_telemetry("rA"),
        "rB": make_healthy_telemetry("rB"),
        "rC": make_healthy_telemetry("rC"),
    }
    auditor = FleetReadinessAuditor(DEFAULT_CONFIG)
    report = auditor.audit(manifest, telemetry)

    assert report.fleet_verdict == "PASS"
    assert report.total_validators == 3
    assert report.passing_count == 3
    assert report.failing_count == 0
    assert report.healthy_fraction == 1.0
    for v in report.validators:
        assert v.overall_passed is True
        assert v.composite_score > 0.0


# ---------------------------------------------------------------------------
# Test 2: Single validator failing integrity (score floors to zero)
# ---------------------------------------------------------------------------
def test_integrity_failure_floors_score_to_zero():
    """
    NODE_INTEGRITY=False must floor composite_score to 0.0 and
    short-circuit all other dimension checks (only integrity dimension present).
    Source: M5 Tel/Health 2.1 - 'any fail = immediate node score floor at 0'.
    """
    manifest = [make_manifest_entry("rBad", operator_id="op-A")]
    bad_tel = make_healthy_telemetry("rBad")
    bad_tel.integrity_pass = False
    telemetry = {"rBad": bad_tel}

    auditor = FleetReadinessAuditor(DEFAULT_CONFIG)
    report = auditor.audit(manifest, telemetry)

    v = report.validators[0]
    assert v.composite_score == 0.0
    assert v.overall_passed is False
    # Short-circuit: only integrity dimension evaluated
    assert [d.dimension for d in v.dimensions] == ["integrity"]


# ---------------------------------------------------------------------------
# Test 3: Multiple validators with stale heartbeats
# ---------------------------------------------------------------------------
def test_stale_heartbeats_fail_liveness():
    """
    NODE_HEARTBEAT age above 90s must fail liveness.
    Gap trigger = 90s (3 missed 30s cycles). Source: M5 A.1.
    """
    manifest = [
        make_manifest_entry("rS1", operator_id="op-A"),
        make_manifest_entry("rS2", operator_id="op-B"),
    ]

    def stale(addr):
        t = make_healthy_telemetry(addr)
        t.heartbeat_age_seconds = 120.0  # above 90s gap trigger
        return t

    telemetry = {"rS1": stale("rS1"), "rS2": stale("rS2")}
    auditor = FleetReadinessAuditor(DEFAULT_CONFIG)
    report = auditor.audit(manifest, telemetry)

    for v in report.validators:
        liveness = next(d for d in v.dimensions if d.dimension == "liveness")
        assert liveness.passed is False
        assert v.overall_passed is False

    assert report.fleet_verdict == "FAIL"


# ---------------------------------------------------------------------------
# Test 4: Latency threshold breach (400ms critical per M5 A.1 / M3)
# ---------------------------------------------------------------------------
def test_latency_breach_fails_dimension():
    """
    NODE_LATENCY_P95 above 400ms must fail the latency dimension.
    Source: M5 A.1 - 'p95 latency critical threshold: 400ms; consistent
    with M3 CRS failover trigger'.
    """
    manifest = [make_manifest_entry("rLat", operator_id="op-A")]
    t = make_healthy_telemetry("rLat")
    t.latency_p95_ms = 450.0  # above 400ms critical threshold
    telemetry = {"rLat": t}

    auditor = FleetReadinessAuditor(DEFAULT_CONFIG)
    report = auditor.audit(manifest, telemetry)

    v = report.validators[0]
    lat_dim = next(d for d in v.dimensions if d.dimension == "latency")
    assert lat_dim.passed is False
    assert v.overall_passed is False

    # Confirm a value below 400ms passes
    t2 = make_healthy_telemetry("rLat")
    t2.latency_p95_ms = 395.0
    report2 = auditor.audit(manifest, {"rLat": t2})
    lat_dim2 = next(d for d in report2.validators[0].dimensions if d.dimension == "latency")
    assert lat_dim2.passed is True


# ---------------------------------------------------------------------------
# Test 5: Ceremony participation below minimum
# ---------------------------------------------------------------------------
def test_ceremony_participation_below_minimum():
    """
    NODE_CEREMONY_SUCCESS below 0.95 must fail ceremony dimension.
    Critical threshold: below 95%. Source: M5 Tel/Health 2.1.
    """
    manifest = [make_manifest_entry("rCer", operator_id="op-A")]
    t = make_healthy_telemetry("rCer")
    t.ceremony_success_rate = 0.93  # below 0.95 critical threshold
    telemetry = {"rCer": t}

    auditor = FleetReadinessAuditor(DEFAULT_CONFIG)
    report = auditor.audit(manifest, telemetry)

    v = report.validators[0]
    cer_dim = next(d for d in v.dimensions if d.dimension == "ceremony")
    assert cer_dim.passed is False
    assert v.overall_passed is False


def test_slot_participation_below_minimum():
    """
    NODE_SLOT_PARTICIPATION below 0.90 must fail ceremony dimension.
    Critical threshold: below 90%. Source: M5 Tel/Health 2.1.
    """
    manifest = [make_manifest_entry("rSlot", operator_id="op-A")]
    t = make_healthy_telemetry("rSlot")
    t.slot_participation_rate = 0.88  # below 0.90 critical threshold
    telemetry = {"rSlot": t}

    auditor = FleetReadinessAuditor(DEFAULT_CONFIG)
    report = auditor.audit(manifest, telemetry)

    v = report.validators[0]
    cer_dim = next(d for d in v.dimensions if d.dimension == "ceremony")
    assert cer_dim.passed is False


# ---------------------------------------------------------------------------
# Test 6: Resource utilization exceeding ceiling (80% CPU per M5 2.1)
# ---------------------------------------------------------------------------
def test_resource_utilization_exceeds_ceiling():
    """
    NODE_RESOURCE above 80% must fail the resource dimension.
    CPU healthy ceiling: 80%. Source: M5 Tel/Health 2.1.
    """
    manifest = [make_manifest_entry("rRes", operator_id="op-A")]
    t = make_healthy_telemetry("rRes")
    t.resource_utilization_pct = 83.0  # above 80% CPU ceiling
    telemetry = {"rRes": t}

    auditor = FleetReadinessAuditor(DEFAULT_CONFIG)
    report = auditor.audit(manifest, telemetry)

    v = report.validators[0]
    res_dim = next(d for d in v.dimensions if d.dimension == "resource")
    assert res_dim.passed is False
    assert v.overall_passed is False


# ---------------------------------------------------------------------------
# Test 7: Mixed fleet with partial readiness
# ---------------------------------------------------------------------------
def test_mixed_fleet_partial_readiness():
    """
    With 80% min_healthy_fraction:
    - 4/5 passing (0.80) -> PASS (at threshold)
    - 3/5 passing (0.60) -> FAIL (below threshold)
    """
    manifest = [
        make_manifest_entry(f"rV{i}", operator_id=f"op-{i % 3}") for i in range(5)
    ]

    # 4 healthy, 1 with integrity failure
    tel_4 = {}
    for i in range(5):
        t = make_healthy_telemetry(f"rV{i}")
        if i == 4:
            t.integrity_pass = False
        tel_4[f"rV{i}"] = t

    auditor = FleetReadinessAuditor(DEFAULT_CONFIG)
    report_4 = auditor.audit(manifest, tel_4)
    assert report_4.passing_count == 4
    assert report_4.failing_count == 1
    assert report_4.fleet_verdict == "PASS"

    # 3 healthy, 2 with integrity failure
    tel_3 = {}
    for i in range(5):
        t = make_healthy_telemetry(f"rV{i}")
        if i >= 3:
            t.integrity_pass = False
        tel_3[f"rV{i}"] = t

    report_3 = auditor.audit(manifest, tel_3)
    assert report_3.passing_count == 3
    assert report_3.fleet_verdict == "FAIL"


# ---------------------------------------------------------------------------
# Test 8: Empty fleet manifest
# ---------------------------------------------------------------------------
def test_empty_fleet_manifest():
    """Empty manifest must produce FAIL verdict with zero validators."""
    auditor = FleetReadinessAuditor(DEFAULT_CONFIG)
    report = auditor.audit([], {})

    assert report.fleet_verdict == "FAIL"
    assert report.total_validators == 0
    assert report.passing_count == 0
    assert len(report.validators) == 0


# ---------------------------------------------------------------------------
# Test 9: Malformed manifest rejection
# ---------------------------------------------------------------------------
def test_malformed_manifest_rejected_missing_field():
    """Manifest entry missing required fields must raise ValueError."""
    bad_entry = {"wallet_address": "rBad"}
    auditor = FleetReadinessAuditor(DEFAULT_CONFIG)
    with pytest.raises(ValueError, match="missing required fields"):
        auditor.audit([bad_entry], {})


def test_malformed_manifest_rejected_not_list():
    """Manifest that is not a list must raise ValueError."""
    auditor = FleetReadinessAuditor(DEFAULT_CONFIG)
    with pytest.raises(ValueError, match="must be a JSON array"):
        auditor.audit({"wallet_address": "rX"}, {})


def test_malformed_manifest_rejected_bad_metadata():
    """Manifest entry with incomplete deployment_metadata must raise ValueError."""
    bad_entry = make_manifest_entry("rBad")
    bad_entry["deployment_metadata"] = {"environment": "mainnet"}  # missing region, deploy_timestamp
    auditor = FleetReadinessAuditor(DEFAULT_CONFIG)
    with pytest.raises(ValueError, match="deployment_metadata missing required fields"):
        auditor.audit([bad_entry], {})


# ---------------------------------------------------------------------------
# Test 10: Fleet verdict correctly reflects configurable min_healthy_fraction
# ---------------------------------------------------------------------------
def test_fleet_verdict_respects_min_healthy_fraction():
    """
    Fleet verdict gates on the configurable min_healthy_fraction threshold.
    Same fleet (7/10 healthy = 0.70) should FAIL at 0.80 and PASS at 0.65.
    """
    manifest = [
        make_manifest_entry(f"rV{i}", operator_id=f"op-{i % 3}") for i in range(10)
    ]

    telemetry = {}
    for i in range(10):
        t = make_healthy_telemetry(f"rV{i}")
        if i >= 7:
            t.integrity_pass = False  # 3 validators fail
        telemetry[f"rV{i}"] = t

    # Strict: 80% required, 70% healthy -> FAIL
    config_strict = AuditConfig(min_healthy_fraction=0.80, min_distinct_operators=2)
    report_strict = FleetReadinessAuditor(config_strict).audit(manifest, telemetry)
    assert report_strict.healthy_fraction == 0.7
    assert report_strict.fleet_verdict == "FAIL"

    # Lenient: 65% required, 70% healthy -> PASS
    config_lenient = AuditConfig(min_healthy_fraction=0.65, min_distinct_operators=2)
    report_lenient = FleetReadinessAuditor(config_lenient).audit(manifest, telemetry)
    assert report_lenient.fleet_verdict == "PASS"


# ---------------------------------------------------------------------------
# Additional: NODE_FRESHNESS staleness fails the staleness dimension
# ---------------------------------------------------------------------------
def test_stale_freshness_fails_dimension():
    """
    NODE_FRESHNESS age 60-90s (stale, multiplier=0.5) must fail staleness.
    NODE_FRESHNESS age >90s (offline, multiplier=0.0) must fail staleness.
    Source: M5 Tel/Health 2.1 and 3.1.
    """
    manifest = [make_manifest_entry("rFresh", operator_id="op-A")]
    auditor = FleetReadinessAuditor(DEFAULT_CONFIG)

    # Stale: 75s
    t_stale = make_healthy_telemetry("rFresh")
    t_stale.freshness_age_seconds = 75.0
    report_stale = auditor.audit(manifest, {"rFresh": t_stale})
    fresh_dim = next(d for d in report_stale.validators[0].dimensions if d.dimension == "staleness")
    assert fresh_dim.passed is False

    # Offline: 120s
    t_offline = make_healthy_telemetry("rFresh")
    t_offline.freshness_age_seconds = 120.0
    report_offline = auditor.audit(manifest, {"rFresh": t_offline})
    fresh_dim2 = next(d for d in report_offline.validators[0].dimensions if d.dimension == "staleness")
    assert fresh_dim2.passed is False

    # Fresh: 45s -> passes
    t_fresh = make_healthy_telemetry("rFresh")
    t_fresh.freshness_age_seconds = 45.0
    report_fresh = auditor.audit(manifest, {"rFresh": t_fresh})
    fresh_dim3 = next(d for d in report_fresh.validators[0].dimensions if d.dimension == "staleness")
    assert fresh_dim3.passed is True


# ---------------------------------------------------------------------------
# Additional: JSON serialization roundtrip
# ---------------------------------------------------------------------------
def test_report_json_serialization():
    """Report must serialize to valid JSON and preserve all key fields."""
    manifest = [
        make_manifest_entry("rA", operator_id="op-A"),
        make_manifest_entry("rB", operator_id="op-B"),
    ]
    telemetry = {
        "rA": make_healthy_telemetry("rA"),
        "rB": make_healthy_telemetry("rB"),
    }
    report = FleetReadinessAuditor(DEFAULT_CONFIG).audit(manifest, telemetry)
    parsed = json.loads(report.to_json())

    assert parsed["fleet_verdict"] == report.fleet_verdict
    assert parsed["total_validators"] == 2
    assert len(parsed["validators"]) == 2
    assert parsed["validators"][0]["composite_score"] > 0.0


# ---------------------------------------------------------------------------
# Additional: Operator diversity gate (M3 / M5 2-operator minimum)
# ---------------------------------------------------------------------------
def test_operator_diversity_gate():
    """
    Fleet where all validators share one operator_id must fail diversity gate.
    OCP enforces 2-operator minimum (M3 Routing Logic; M5 Val Ops ERR_FLEET_MIN_VIOLATION).
    """
    manifest = [
        make_manifest_entry("rA", operator_id="op-SAME"),
        make_manifest_entry("rB", operator_id="op-SAME"),
        make_manifest_entry("rC", operator_id="op-SAME"),
    ]
    telemetry = {k: make_healthy_telemetry(k) for k in ["rA", "rB", "rC"]}

    config = AuditConfig(min_healthy_fraction=0.80, min_distinct_operators=2)
    report = FleetReadinessAuditor(config).audit(manifest, telemetry)

    assert report.operator_diversity_passed is False
    assert report.distinct_operators == 1
    assert report.fleet_verdict == "FAIL"


# ---------------------------------------------------------------------------
# Additional: Latency below critical threshold passes (boundary check)
# ---------------------------------------------------------------------------
def test_latency_boundary_at_400ms():
    """
    NODE_LATENCY_P95 at exactly 400ms should pass (threshold is <= 400ms).
    Above 400ms should fail.
    """
    manifest = [make_manifest_entry("rBound", operator_id="op-A")]
    auditor = FleetReadinessAuditor(DEFAULT_CONFIG)

    t_at = make_healthy_telemetry("rBound")
    t_at.latency_p95_ms = 400.0
    report_at = auditor.audit(manifest, {"rBound": t_at})
    lat_dim = next(d for d in report_at.validators[0].dimensions if d.dimension == "latency")
    assert lat_dim.passed is True

    t_above = make_healthy_telemetry("rBound")
    t_above.latency_p95_ms = 400.1
    report_above = auditor.audit(manifest, {"rBound": t_above})
    lat_dim2 = next(d for d in report_above.validators[0].dimensions if d.dimension == "latency")
    assert lat_dim2.passed is False
