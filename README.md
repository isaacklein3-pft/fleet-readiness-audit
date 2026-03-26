# Validator Fleet Operational Readiness Audit Framework

Pre-routing gate for the Superstructure Validator Platform. Runs before any validator enters production routing and blocks degraded nodes from reaching the Orchestration Control Plane.

All threshold defaults are sourced directly from the M5 Validator Telemetry and Health Scoring Framework (Section 2.1, Appendix A.1) and M3 Routing Logic. No values are fabricated.

## Six Evaluation Dimensions

| Dimension | Signal ID | Threshold | Source |
|---|---|---|---|
| Liveness | `NODE_HEARTBEAT` | Gap trigger at 90s (3 missed 30s cycles) | M5 A.1, M3 |
| Integrity | `NODE_INTEGRITY` | Binary pass/fail; fail floors score to 0 | M5 2.1 |
| Ceremony | `NODE_CEREMONY_SUCCESS` | Critical below 95% (min rate 0.95) | M5 2.1 |
| Ceremony | `NODE_SLOT_PARTICIPATION` | Critical below 90% (min rate 0.90) | M5 2.1 |
| Latency | `NODE_LATENCY_P95` | Critical above 400ms (consistent with M3 CRS failover) | M5 A.1, M3 |
| Resource | `NODE_RESOURCE` | CPU healthy below 80% | M5 2.1 |
| Staleness | `NODE_FRESHNESS` | Multiplier=1.0 required (last payload within 60s); 60-90s = stale (0.5) = FAIL; >90s = offline (0.0) = FAIL | M5 2.1, 3.1 |

NODE_FRESHNESS is implemented as a three-band multiplier per M5 Section 3.1, not a simple binary threshold.

The fleet-level PASS requires:
- Healthy fraction at or above `min_healthy_fraction` (default 0.80)
- At least `min_distinct_operators` distinct operator IDs (default 2, consistent with OCP 2-operator minimum from M3 and M5 Val Ops)

## Invocation

```python
from fleet_readiness_audit import FleetReadinessAuditor, AuditConfig

# Use M5-anchored defaults
auditor = FleetReadinessAuditor()
report = auditor.audit(raw_manifest, telemetry_map)
print(report.to_json())

# Or configure explicitly
config = AuditConfig(
    heartbeat_staleness_max_seconds=90,   # M5 A.1
    latency_p95_max_ms=400.0,             # M5 A.1 / M3
    ceremony_success_min_rate=0.95,       # M5 2.1
    slot_participation_min_rate=0.90,     # M5 2.1
    resource_utilization_max_pct=80.0,    # M5 2.1 (CPU ceiling)
    freshness_max_age_seconds=60.0,       # M5 3.1 (multiplier=1.0 threshold)
    min_healthy_fraction=0.80,
    min_distinct_operators=2,             # M3 / M5 Val Ops
)
auditor = FleetReadinessAuditor(config)
report = auditor.audit(raw_manifest, telemetry_map)
```

## Manifest Schema

Each entry requires:

```json
{
  "wallet_address": "rXXXX",
  "software_version": "2.1.0",
  "operator_id": "op-A",
  "expected_telemetry_channels": ["NODE_HEARTBEAT", "NODE_LATENCY_P95", "..."],
  "deployment_metadata": {
    "environment": "mainnet",
    "region": "us-east-1",
    "deploy_timestamp": "2026-03-25T00:00:00Z"
  }
}
```

Missing required fields raise `ValueError` and block the audit from running.

## Sample Output

```json
{
  "fleet_verdict": "PASS",
  "total_validators": 2,
  "passing_count": 2,
  "failing_count": 0,
  "healthy_fraction": 1.0,
  "min_healthy_fraction_required": 0.8,
  "distinct_operators": 2,
  "min_distinct_operators_required": 2,
  "operator_diversity_passed": true,
  "audit_timestamp": 1774495622.3,
  "validators": [
    {
      "wallet_address": "rAlpha1",
      "operator_id": "op-A",
      "overall_passed": true,
      "composite_score": 1.0,
      "dimensions": [
        { "dimension": "integrity", "passed": true, "score": 1.0, "detail": "NODE_INTEGRITY check passed" },
        { "dimension": "liveness", "passed": true, "score": 1.0, "detail": "NODE_HEARTBEAT age 30.0s vs gap trigger 90.0s (M5 A.1: 90s = 3 missed 30s cycles)" },
        { "dimension": "latency", "passed": true, "score": 1.0, "detail": "NODE_LATENCY_P95 180.0ms vs critical threshold 400.0ms (M5 A.1 / M3 CRS failover)" },
        { "dimension": "ceremony", "passed": true, "score": 1.0, "detail": "NODE_CEREMONY_SUCCESS 0.980 (min 0.95), NODE_SLOT_PARTICIPATION 0.970 (min 0.90)" },
        { "dimension": "resource", "passed": true, "score": 1.0, "detail": "NODE_RESOURCE 62.0% vs ceiling 80.0% (M5 2.1: CPU below 80%)" },
        { "dimension": "staleness", "passed": true, "score": 1.0, "detail": "NODE_FRESHNESS age 45.0s -> FRESH (within 60s) (M5 3.1: readiness gate requires multiplier=1.0)" }
      ]
    }
  ]
}
```

## Pipeline Integration

Drop as a blocking step before the OCP routing weight table is updated:

```
[Manifest + Telemetry available]
        |
        v
FleetReadinessAuditor.audit()
        |
  fleet_verdict == "PASS"?
     /         \
   YES           NO
    |             |
[Proceed to     [Block deployment,
 OCP routing]    surface per-validator
                 dimension detail to
                 operator console]
```

A FAIL verdict at fleet level means either the healthy fraction fell below the minimum, or all passing validators share a single operator (diversity gate, consistent with OCP ERR_FLEET_MIN_VIOLATION in M5 Val Ops).

## Running Tests

```
pytest test_fleet_readiness_audit.py -v
```

20 tests, 0 failures expected. Covers all 10 required scenarios plus freshness multiplier unit tests, slot participation boundary, latency boundary at 400ms, and operator diversity gate.
