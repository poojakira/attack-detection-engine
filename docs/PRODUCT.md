# Product Brief: Attack Detection Engine | Aegis HealthSec

*Reviewed December 25, 2026 against `main` (`b6abda9`). Independent product, not commercially released. Latest reviewed release assessment: **PARTIAL**. Synthetic data only.*

## Problem

Security analysts receive events from many sources in different shapes. To investigate, they need findings that say which rule fired on which events, related findings grouped into one case, and a record of what the analyst decided and why. In healthcare, they must do this without copying patient record content into security tooling.

## Intended users

| Persona | Job to be done |
| --- | --- |
| SOC analyst | Turn a burst of access events into one case, review the evidence, record a decision |
| Healthcare privacy officer | See whether a clinician's access pattern matches their assigned patients, without seeing record content |
| Read-only auditor | Review cases and decisions without changing them |

Intended users only. **No clinical validation, hospital use, regulatory certification or production SOC adoption** is claimed or evidenced.

## Analyst workflow (verified December 25, 2026)

`tests/test_platform_api_e2e.py::test_full_investigation_workflow` runs the whole flow through the real FastAPI app against a real PostgreSQL database:

| Step | API | Verified result |
| --- | --- | --- |
| 1. Ingest synthetic telemetry | `POST /api/v1/events` | 40 synthetic clinical-access events accepted |
| 2. Generate findings | (same call) | Healthcare access rules (`HC-ACCESS-*`) fire on bulk access to unassigned patients |
| 3. Correlate related events | (same call) | Findings grouped into one incident |
| 4. Open the case | `GET /api/v1/incidents/{id}` | Status `NEW`, severity set |
| 5. Inspect evidence | `GET .../evidence` | Findings with rule IDs; **no patient name in evidence** |
| 6. Record a decision | `assign`, `notes`, `PATCH status`, `disposition`, `close` | `true_positive` with summary; closed as `remediated` |
| 7. Audit trail | `GET .../timeline`, `GET .../history` | Timeline separates findings from analyst actions; history lists every action |
| 8. Persistence | New app instance after engine restart | Case still `CLOSED` with reason and history |

The same test file also checks:

- **Authentication:** unauthenticated requests get 401.
- **Organization isolation:** another organization gets 404 for the case.
- **Auditor role:** a read-only auditor cannot modify a case (403).
- **Deduplication:** a duplicate batch is deduplicated.
- **Validation:** invalid events are rejected.
- **State machine:** invalid status transitions return 409.

## Measured (local, December 25, 2026)

| Run | Result |
| --- | --- |
| Without PostgreSQL | 225 passed, 71 skipped (database, API and web tests skip) |
| With a disposable local `postgres:15` on 127.0.0.1:55432 | **296 passed, 0 skipped**, 84.54% coverage (gate 53%) |

The two figures are different runs of the same commit. Use 296 only when the database is present.

## Blocker: GitHub Actions is disabled for this repository

Repository settings report `actions.enabled = false`. Five `workflow_dispatch` CI runs from October 3 to November 19, 2026 are still queued, including run 44431212087, which the profile evidence index links to as "queued / NOT VERIFIED". The last runs that executed (September 30) failed. **No pull request here can receive CI results until the owner re-enables Actions.** Every result above is local.

## Requirements

| ID | Requirement | Status |
| --- | --- | --- |
| F1 | Reject malformed or unknown events | Met (tested) |
| F2 | Rule findings that cite their evidence | Met |
| F3 | Group related findings into a case | Met |
| F4 | Analyst actions recorded with actor and time | Met |
| S1 | Organization-scoped data access | Met (cross-org test) |
| S2 | Role-based write access | Met (auditor test) |
| S3 | No clinical record content in evidence | Met for the tested batch |
| R1 | Hard time limits on parsers and detectors | Not met (release assessment) |
| R2 | Full FHIR conformance | Not met; bounded AuditEvent subset only |

## Roadmap

| Item | State | Rationale |
| --- | --- | --- |
| Re-enable GitHub Actions | **Blocked: owner action** | Nothing can be verified in CI until then |
| Run DB-backed tests in CI with a service container | Planned | Otherwise CI reports the 71-skip result |
| Parser and detector time limits | Planned | Release blocker in the assessment |
| More connectors (CloudTrail, Sysmon) | Planned, not verified | Only FHIR AuditEvent is verified |
| Clinical validation with a hospital partner | Out of scope for this project | Needs a partner and data agreements |

## Feedback

Open an issue with synthetic examples only. **Never include patient data, record identifiers or real clinician names.** Report vulnerabilities privately as described in [SECURITY.md](../SECURITY.md).
