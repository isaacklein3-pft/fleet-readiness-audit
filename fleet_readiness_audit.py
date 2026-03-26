"""
Validator Fleet Operational Readiness Audit Framework
======================================================

Evaluates whether a fleet of validators meets production-grade deployment
criteria before going live on the Superstructure platform.

The audit engine consumes a fleet manifest and telemetry snapshot, evaluates
readiness across six dimensions, and produces a structured JSON readiness
verdict with per-validator detail and fleet-level pass/fail.

Six Evaluation Dimensions
-------------------------
All thresholds sourced from M5 Validator Telemetry and Health Scoring
Framework, Section 2.1 (Node Layer Signals) and Appendix A.1.

1. Liveness (NODE_HEARTBEAT)
   Healthy: 0 gaps in 30-minute window. OCP gap trigger at 90 seconds
   (3 missed 30-second heartbeat cycles). Source: M5 Tel/Health A.1,
   M3 Routing Logic.

2. Integrity (NODE_INTEGRITY)
   Binary pass/fail. Any fail immediately floors the node score to 0
   and short-circuits remaining dimension checks. Source: M5 Tel/Health 2.1.

3. Ceremony (NODE_CEREMONY_SUCCESS + NODE_SLOT_PARTICIPATION)
   Ceremony success: healthy above 99%; warning below 97%; critical below 95%.
   Slot participation: healthy above 98%; warning below 95%; critical below 90%.
   Pre-production readiness gate applies the critical threshold as the minimum.
   Source: M5 Tel/Health 2.1.

4. Latency (NODE_LATENCY_P95)
   Healthy below 200ms; warning above 300ms; critical above 400ms.
   Pre-production readiness gate uses 400ms as the ceiling, consistent with
   M3 CRS failover trigger and M5 Tel/Health A.1. Source: M5 Tel/Health 2.1
   and A.1.

5. Resource (NODE_RESOURCE)
   CPU: healthy below 80%; memory: healthy below 85%. The readiness gate
   applies the more conservative CPU ceiling (80%) as the default scalar
   threshold. Operators with heterogeneous resource profiles may configure
   the ceiling explicitly. Source: M5 Tel/Health 2.1.

6. Staleness (NODE_FRESHNESS)
   OCP treats freshness as a three-band multiplier: 1.0 if payload within
   60 seconds; 0.5 if payload 60-90 seconds ago; 0.0 (offline) if older
   than 90 seconds. The readiness gate requires a multiplier of 1.0 for
   PASS (last payload within 60 seconds). A multiplier of 0.5 (stale) or
   0.0 (offline) fails this dimension. Source: M5 Tel/Health 2.1 and 3.1.

Fleet-Level Gate
----------------
The fleet PASS verdict requires:
  - Healthy fraction at or above min_healthy_fraction (default 0.80).
  - At least min_distinct_operators distinct operator IDs (default 2,
    consistent with the 2-operator minimum enforced by OCP per M3 and M5).

Integration with One-Click Deployment Pipeline
-----------------------------------------------
This module runs as a pre-routing gate in the Superstructure deployment
pipeline. Before any validator is admitted to the Orchestration Control
Plane routing table, the audit engine evaluates the full fleet manifest
against live telemetry. A fleet-level FAIL verdict blocks deployment and
surfaces per-validator remediation detail to the operator console.

Example invocation:

    from fleet_readiness_audit import FleetReadinessAuditor, AuditConfig

    config = AuditConfig()  # uses M5-anchored defaults
    auditor = FleetReadinessAuditor(config)
    report = auditor.audit(manifest, telemetry_snapshot)
    print(report.to_json())

Sample output excerpt:

    {
      "fleet_verdict": "PASS",
      "total_validators": 5,
      "passing_count": 5,
      "failing_count": 0,
      "healthy_fraction": 1.0,
      "validators": [...]
    }
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field, asdict
from typing import Any

# ---------------------------------------------------------------------------
# Telemetry signal IDs (M5 standard identifiers)
# ---------------------------------------------------------------------------
SIGNAL_HEARTBEAT = "NODE_HEARTBEAT"
SIGNAL_LATENCY_P95 = "NODE_LATENCY_P95"
SIGNAL_CEREMONY_SUCCESS = "NODE_CEREMONY_SUCCESS"
SIGNAL_SLOT_PARTICIPATION = "NODE_SLOT_PARTICIPATION"
SIGNAL_RESOURCE = "NODE_RESOURCE"
SIGNAL_INTEGRITY = "NODE_INTEGRITY"
SIGNAL_FRESHNESS = "NODE_FRESHNESS"

# NODE_FRESHNESS multiplier bands (M5 Tel/Health Section 3.1)
FRESHNESS_FULL_THRESHOLD_SECONDS = 60.0    # multiplier = 1.0 below this age
FRESHNESS_STALE_THRESHOLD_SECONDS = 90.0   # multiplier = 0.5 between 60-90s; 0.0 above 90s

# ---------------------------------------------------------------------------
# Required manifest fields
# ---------------------------------------------------------------------------
MANIFEST_REQUIRED_FIELDS = {
    "wallet_address",
    "software_version",
    "operator_id",
    "expected_telemetry_channels",
    "deployment_metadata",
}

DEPLOYMENT_METADATA_REQUIRED_FIELDS = {"environment", "region", "deploy_timestamp"}


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
@dataclass
class AuditConfig:
    """
    Configurable thresholds for the six readiness dimensions.

    Defaults are anchored to M5 Validator Telemetry and Health Scoring
    Framework (Section 2.1 and Appendix A.1) and M3 Routing Logic.
    """

    # Liveness: NODE_HEARTBEAT gap trigger at 90s (3 missed 30s cycles).
    # Source: M5 Tel/Health A.1; M3 Routing Logic.
    heartbeat_staleness_max_seconds: float = 90.0

    # Latency: NODE_LATENCY_P95 critical threshold is 400ms.
    # Source: M5 Tel/Health A.1 ("p95 latency critical threshold: 400ms;
    # consistent with M3 CRS failover trigger").
    latency_p95_max_ms: float = 400.0

    # Ceremony: NODE_CEREMONY_SUCCESS critical threshold is below 95%.
    # Readiness gate uses 0.95 as the minimum acceptable rate.
    # Source: M5 Tel/Health 2.1.
    ceremony_success_min_rate: float = 0.95

    # Slot participation: NODE_SLOT_PARTICIPATION critical threshold is below 90%.
    # Readiness gate uses 0.90 as the minimum acceptable rate.
    # Source: M5 Tel/Health 2.1.
    slot_participation_min_rate: float = 0.90

    # Resource: NODE_RESOURCE CPU healthy ceiling is 80%.
    # Memory healthy ceiling is 85%; the more conservative CPU value is the default.
    # Source: M5 Tel/Health 2.1 ("CPU below 80%; memory below 85%").
    resource_utilization_max_pct: float = 80.0

    # Freshness: NODE_FRESHNESS readiness gate requires multiplier = 1.0,
    # meaning the last payload must be within 60 seconds.
    # A stale payload (60-90s) or offline (>90s) fails this dimension.
    # Source: M5 Tel/Health 2.1 and 3.1.
    freshness_max_age_seconds: float = 60.0

    # Fleet gate: fraction of validators that must be healthy for fleet PASS.
    min_healthy_fraction: float = 0.80

    # Operator diversity: minimum distinct operator IDs required.
    # Consistent with OCP 2-operator minimum (M3, M5 Val Ops).
    min_distinct_operators: int = 2


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------
@dataclass
class ValidatorManifestEntry:
    wallet_address: str
    software_version: str
    operator_id: str
    expected_telemetry_channels: list[str]
    deployment_metadata: dict[str, Any]

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ValidatorManifestEntry":
        missing = MANIFEST_REQUIRED_FIELDS - data.keys()
        if missing:
            raise ValueError(f"Manifest entry missing required fields: {missing}")
        meta = data["deployment_metadata"]
        if not isinstance(meta, dict):
            raise ValueError("deployment_metadata must be a dict")
        missing_meta = DEPLOYMENT_METADATA_REQUIRED_FIELDS - meta.keys()
        if missing_meta:
            raise ValueError(
                f"deployment_metadata missing required fields: {missing_meta}"
            )
        if not isinstance(data["expected_telemetry_channels"], list):
            raise ValueError("expected_telemetry_channels must be a list")
        return cls(
            wallet_address=str(data["wallet_address"]),
            software_version=str(data["software_version"]),
            operator_id=str(data["operator_id"]),
            expected_telemetry_channels=list(data["expected_telemetry_channels"]),
            deployment_metadata=dict(meta),
        )


@dataclass
class TelemetrySnapshot:
    """
    One validator's telemetry at audit time.

    Field notes:
    - heartbeat_age_seconds: seconds since last NODE_HEARTBEAT received by OCP.
      Gap trigger at 90s (M5 A.1).
    - latency_p95_ms: NODE_LATENCY_P95 in milliseconds. Critical above 400ms (M5 2.1).
    - ceremony_success_rate: NODE_CEREMONY_SUCCESS as 0.0-1.0. Critical below 0.95 (M5 2.1).
    - slot_participation_rate: NODE_SLOT_PARTICIPATION as 0.0-1.0. Critical below 0.90 (M5 2.1).
    - resource_utilization_pct: NODE_RESOURCE as 0.0-100.0. CPU healthy below 80% (M5 2.1).
    - integrity_pass: NODE_INTEGRITY boolean. Any fail floors node score to 0 (M5 2.1).
    - freshness_age_seconds: NODE_FRESHNESS age in seconds. OCP computes this from
      time-since-last-valid-payload. Multiplier = 1.0 below 60s; 0.5 at 60-90s;
      0.0 above 90s. Readiness gate requires multiplier = 1.0 (M5 2.1, 3.1).
    """
    wallet_address: str
    heartbeat_age_seconds: float
    latency_p95_ms: float
    ceremony_success_rate: float
    slot_participation_rate: float
    resource_utilization_pct: float
    integrity_pass: bool
    freshness_age_seconds: float


def freshness_multiplier(age_seconds: float) -> float:
    """
    Compute NODE_FRESHNESS multiplier per M5 Tel/Health Section 3.1.

    1.0  if last payload within 60 seconds
    0.5  if last payload 60-90 seconds ago (stale)
    0.0  if last payload older than 90 seconds (offline)
    """
    if age_seconds <= FRESHNESS_FULL_THRESHOLD_SECONDS:
        return 1.0
    elif age_seconds <= FRESHNESS_STALE_THRESHOLD_SECONDS:
        return 0.5
    else:
        return 0.0


@dataclass
class DimensionResult:
    dimension: str
    passed: bool
    score: float  # 1.0 = pass, 0.0 = fail; integrity fail floors entire validator to 0
    detail: str


@dataclass
class ValidatorReadinessResult:
    wallet_address: str
    operator_id: str
    overall_passed: bool
    composite_score: float  # 0.0 if integrity fails, else mean of dimension scores
    dimensions: list[DimensionResult] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "wallet_address": self.wallet_address,
            "operator_id": self.operator_id,
            "overall_passed": self.overall_passed,
            "composite_score": self.composite_score,
            "dimensions": [asdict(d) for d in self.dimensions],
        }


@dataclass
class FleetReadinessReport:
    fleet_verdict: str  # "PASS" or "FAIL"
    total_validators: int
    passing_count: int
    failing_count: int
    healthy_fraction: float
    min_healthy_fraction_required: float
    distinct_operators: int
    min_distinct_operators_required: int
    operator_diversity_passed: bool
    audit_timestamp: float
    validators: list[ValidatorReadinessResult] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "fleet_verdict": self.fleet_verdict,
            "total_validators": self.total_validators,
            "passing_count": self.passing_count,
            "failing_count": self.failing_count,
            "healthy_fraction": self.healthy_fraction,
            "min_healthy_fraction_required": self.min_healthy_fraction_required,
            "distinct_operators": self.distinct_operators,
            "min_distinct_operators_required": self.min_distinct_operators_required,
            "operator_diversity_passed": self.operator_diversity_passed,
            "audit_timestamp": self.audit_timestamp,
            "validators": [v.to_dict() for v in self.validators],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)


# ---------------------------------------------------------------------------
# Core audit engine
# ---------------------------------------------------------------------------
class FleetReadinessAuditor:
    """
    Consumes a fleet manifest and telemetry snapshot, evaluates each validator
    across six readiness dimensions, and produces a structured JSON verdict.

    Threshold defaults are anchored to M5 Validator Telemetry and Health
    Scoring Framework (Section 2.1, Appendix A.1) and M3 Routing Logic.
    All thresholds are configurable via AuditConfig.
    """

    def __init__(self, config: AuditConfig | None = None) -> None:
        self.config = config or AuditConfig()

    # ------------------------------------------------------------------
    # Manifest ingestion
    # ------------------------------------------------------------------
    def ingest_manifest(
        self, raw: list[dict[str, Any]]
    ) -> list[ValidatorManifestEntry]:
        if not isinstance(raw, list):
            raise ValueError("Fleet manifest must be a JSON array")
        entries = []
        for i, item in enumerate(raw):
            if not isinstance(item, dict):
                raise ValueError(f"Manifest entry {i} is not a dict")
            try:
                entries.append(ValidatorManifestEntry.from_dict(item))
            except ValueError as exc:
                raise ValueError(f"Manifest entry {i} invalid: {exc}") from exc
        return entries

    # ------------------------------------------------------------------
    # Six-dimension evaluator
    # ------------------------------------------------------------------
    def evaluate_validator(
        self,
        manifest_entry: ValidatorManifestEntry,
        telemetry: TelemetrySnapshot,
    ) -> ValidatorReadinessResult:
        cfg = self.config
        dimensions: list[DimensionResult] = []

        # Dimension 1: Integrity (NODE_INTEGRITY)
        # Evaluated first. Failure immediately floors composite score to 0
        # and short-circuits all remaining dimensions.
        # Source: M5 Tel/Health 2.1 - "any fail = immediate node score floor at 0"
        integrity_passed = telemetry.integrity_pass
        dimensions.append(
            DimensionResult(
                dimension="integrity",
                passed=integrity_passed,
                score=1.0 if integrity_passed else 0.0,
                detail=(
                    "NODE_INTEGRITY check passed"
                    if integrity_passed
                    else "NODE_INTEGRITY check FAILED: composite score floored to 0 (M5 2.1)"
                ),
            )
        )

        if not integrity_passed:
            return ValidatorReadinessResult(
                wallet_address=manifest_entry.wallet_address,
                operator_id=manifest_entry.operator_id,
                overall_passed=False,
                composite_score=0.0,
                dimensions=dimensions,
            )

        # Dimension 2: Liveness (NODE_HEARTBEAT)
        # Gap trigger at 90 seconds (3 missed 30-second cycles).
        # Source: M5 Tel/Health A.1; M3 Routing Logic.
        liveness_ok = (
            telemetry.heartbeat_age_seconds <= cfg.heartbeat_staleness_max_seconds
        )
        dimensions.append(
            DimensionResult(
                dimension="liveness",
                passed=liveness_ok,
                score=1.0 if liveness_ok else 0.0,
                detail=(
                    f"NODE_HEARTBEAT age {telemetry.heartbeat_age_seconds:.1f}s "
                    f"vs gap trigger {cfg.heartbeat_staleness_max_seconds}s "
                    f"(M5 A.1: 90s = 3 missed 30s cycles)"
                ),
            )
        )

        # Dimension 3: Latency (NODE_LATENCY_P95)
        # Critical threshold: above 400ms. Consistent with M3 CRS failover trigger.
        # Source: M5 Tel/Health 2.1 and A.1.
        latency_ok = telemetry.latency_p95_ms <= cfg.latency_p95_max_ms
        dimensions.append(
            DimensionResult(
                dimension="latency",
                passed=latency_ok,
                score=1.0 if latency_ok else 0.0,
                detail=(
                    f"NODE_LATENCY_P95 {telemetry.latency_p95_ms:.1f}ms "
                    f"vs critical threshold {cfg.latency_p95_max_ms}ms "
                    f"(M5 A.1: 400ms consistent with M3 CRS failover)"
                ),
            )
        )

        # Dimension 4: Ceremony (NODE_CEREMONY_SUCCESS + NODE_SLOT_PARTICIPATION)
        # Ceremony: critical below 95%. Slot participation: critical below 90%.
        # Source: M5 Tel/Health 2.1.
        ceremony_ok = (
            telemetry.ceremony_success_rate >= cfg.ceremony_success_min_rate
            and telemetry.slot_participation_rate >= cfg.slot_participation_min_rate
        )
        dimensions.append(
            DimensionResult(
                dimension="ceremony",
                passed=ceremony_ok,
                score=1.0 if ceremony_ok else 0.0,
                detail=(
                    f"NODE_CEREMONY_SUCCESS {telemetry.ceremony_success_rate:.3f} "
                    f"(min {cfg.ceremony_success_min_rate}, critical below 0.95 per M5 2.1), "
                    f"NODE_SLOT_PARTICIPATION {telemetry.slot_participation_rate:.3f} "
                    f"(min {cfg.slot_participation_min_rate}, critical below 0.90 per M5 2.1)"
                ),
            )
        )

        # Dimension 5: Resource utilization (NODE_RESOURCE)
        # CPU healthy below 80%; memory healthy below 85%.
        # Default ceiling uses CPU threshold (more conservative).
        # Source: M5 Tel/Health 2.1.
        resource_ok = (
            telemetry.resource_utilization_pct <= cfg.resource_utilization_max_pct
        )
        dimensions.append(
            DimensionResult(
                dimension="resource",
                passed=resource_ok,
                score=1.0 if resource_ok else 0.0,
                detail=(
                    f"NODE_RESOURCE {telemetry.resource_utilization_pct:.1f}% "
                    f"vs ceiling {cfg.resource_utilization_max_pct}% "
                    f"(M5 2.1: CPU below 80%, memory below 85%)"
                ),
            )
        )

        # Dimension 6: Staleness compliance (NODE_FRESHNESS)
        # OCP computes NODE_FRESHNESS as a three-band multiplier:
        #   1.0  payload within 60s  -> PASS
        #   0.5  payload 60-90s ago  -> FAIL (stale)
        #   0.0  payload >90s ago    -> FAIL (offline)
        # Readiness gate requires multiplier = 1.0 (last payload within 60s).
        # Source: M5 Tel/Health 2.1 and 3.1.
        fm = freshness_multiplier(telemetry.freshness_age_seconds)
        freshness_ok = fm == 1.0
        band = (
            "FRESH (within 60s)" if fm == 1.0
            else "STALE (60-90s, multiplier=0.5)" if fm == 0.5
            else "OFFLINE (>90s, multiplier=0.0)"
        )
        dimensions.append(
            DimensionResult(
                dimension="staleness",
                passed=freshness_ok,
                score=1.0 if freshness_ok else 0.0,
                detail=(
                    f"NODE_FRESHNESS age {telemetry.freshness_age_seconds:.1f}s "
                    f"-> {band} "
                    f"(M5 3.1: readiness gate requires multiplier=1.0)"
                ),
            )
        )

        all_passed = all(d.passed for d in dimensions)
        composite = sum(d.score for d in dimensions) / len(dimensions)

        return ValidatorReadinessResult(
            wallet_address=manifest_entry.wallet_address,
            operator_id=manifest_entry.operator_id,
            overall_passed=all_passed,
            composite_score=round(composite, 4),
            dimensions=dimensions,
        )

    # ------------------------------------------------------------------
    # Fleet-level audit
    # ------------------------------------------------------------------
    def audit(
        self,
        raw_manifest: list[dict[str, Any]],
        telemetry_map: dict[str, TelemetrySnapshot],
    ) -> FleetReadinessReport:
        """
        Run the full fleet readiness audit.

        Parameters
        ----------
        raw_manifest:
            List of raw manifest dicts (validated on ingestion).
        telemetry_map:
            Dict mapping wallet_address -> TelemetrySnapshot.

        Returns
        -------
        FleetReadinessReport with per-validator detail and fleet-level verdict.
        """
        manifest_entries = self.ingest_manifest(raw_manifest)

        if len(manifest_entries) == 0:
            return FleetReadinessReport(
                fleet_verdict="FAIL",
                total_validators=0,
                passing_count=0,
                failing_count=0,
                healthy_fraction=0.0,
                min_healthy_fraction_required=self.config.min_healthy_fraction,
                distinct_operators=0,
                min_distinct_operators_required=self.config.min_distinct_operators,
                operator_diversity_passed=False,
                audit_timestamp=time.time(),
                validators=[],
            )

        results: list[ValidatorReadinessResult] = []
        for entry in manifest_entries:
            telemetry = telemetry_map.get(entry.wallet_address)
            if telemetry is None:
                # Missing telemetry treated as integrity + liveness failure
                telemetry = TelemetrySnapshot(
                    wallet_address=entry.wallet_address,
                    heartbeat_age_seconds=float("inf"),
                    latency_p95_ms=0.0,
                    ceremony_success_rate=0.0,
                    slot_participation_rate=0.0,
                    resource_utilization_pct=0.0,
                    integrity_pass=False,
                    freshness_age_seconds=float("inf"),
                )
            results.append(self.evaluate_validator(entry, telemetry))

        passing = sum(1 for r in results if r.overall_passed)
        failing = len(results) - passing
        healthy_fraction = passing / len(results)

        distinct_operators = len({r.operator_id for r in results})
        operator_diversity_passed = (
            distinct_operators >= self.config.min_distinct_operators
        )

        fleet_pass = (
            healthy_fraction >= self.config.min_healthy_fraction
            and operator_diversity_passed
        )

        return FleetReadinessReport(
            fleet_verdict="PASS" if fleet_pass else "FAIL",
            total_validators=len(results),
            passing_count=passing,
            failing_count=failing,
            healthy_fraction=round(healthy_fraction, 4),
            min_healthy_fraction_required=self.config.min_healthy_fraction,
            distinct_operators=distinct_operators,
            min_distinct_operators_required=self.config.min_distinct_operators,
            operator_diversity_passed=operator_diversity_passed,
            audit_timestamp=time.time(),
            validators=results,
        )


# ---------------------------------------------------------------------------
# CLI entry point (demonstration)
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    DEMO_MANIFEST = [
        {
            "wallet_address": "rAlpha1",
            "software_version": "2.1.0",
            "operator_id": "op-A",
            "expected_telemetry_channels": [
                SIGNAL_HEARTBEAT, SIGNAL_LATENCY_P95,
                SIGNAL_CEREMONY_SUCCESS, SIGNAL_SLOT_PARTICIPATION,
                SIGNAL_RESOURCE, SIGNAL_INTEGRITY, SIGNAL_FRESHNESS,
            ],
            "deployment_metadata": {
                "environment": "mainnet",
                "region": "us-east-1",
                "deploy_timestamp": "2026-03-25T00:00:00Z",
            },
        },
        {
            "wallet_address": "rBeta2",
            "software_version": "2.1.0",
            "operator_id": "op-B",
            "expected_telemetry_channels": [
                SIGNAL_HEARTBEAT, SIGNAL_LATENCY_P95,
                SIGNAL_CEREMONY_SUCCESS, SIGNAL_SLOT_PARTICIPATION,
                SIGNAL_RESOURCE, SIGNAL_INTEGRITY, SIGNAL_FRESHNESS,
            ],
            "deployment_metadata": {
                "environment": "mainnet",
                "region": "eu-west-1",
                "deploy_timestamp": "2026-03-25T00:00:00Z",
            },
        },
    ]

    DEMO_TELEMETRY = {
        "rAlpha1": TelemetrySnapshot(
            wallet_address="rAlpha1",
            heartbeat_age_seconds=30.0,
            latency_p95_ms=180.0,       # below 400ms critical threshold
            ceremony_success_rate=0.98,  # above 0.95 minimum
            slot_participation_rate=0.97,
            resource_utilization_pct=62.0,  # below 80% CPU ceiling
            integrity_pass=True,
            freshness_age_seconds=45.0,  # within 60s -> multiplier=1.0
        ),
        "rBeta2": TelemetrySnapshot(
            wallet_address="rBeta2",
            heartbeat_age_seconds=25.0,
            latency_p95_ms=220.0,
            ceremony_success_rate=0.99,
            slot_participation_rate=0.95,
            resource_utilization_pct=55.0,
            integrity_pass=True,
            freshness_age_seconds=50.0,
        ),
    }

    auditor = FleetReadinessAuditor()
    report = auditor.audit(DEMO_MANIFEST, DEMO_TELEMETRY)
    print(report.to_json())
