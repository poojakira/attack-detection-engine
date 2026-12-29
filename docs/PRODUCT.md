# Product Brief: Attack Detection Engine | Aegis HealthSec

**A finding should be explainable even when the analyst disagrees with it.** One synthetic investigation produced one finding at a threshold of 25 and zero at 40. The team reviewing a threshold change needs to see which signal disappeared before accepting a quieter queue.

This proposal remains on hold for release. [Release readiness](../RELEASE_READINESS.md) covers this branch. The November PARTIAL assessment and the December 25 local results on [main at b6abda9](https://github.com/poojakira/attack-detection-engine/tree/b6abda999dbfdfc2777f817ea4b3046f0516cf7f) have separate scopes.

## Challenge the bulk-read rule

The question was whether the finding changed because of the event data or the rule setting. The comparison changes only the threshold and keeps the input fixed. [The fixture](../detection_engine/platform/sample.py) contains 30 successful reads by the same synthetic practitioner, each for a distinct patient reference.

| Threshold | Events accepted / rejected | Bulk findings | Correlated incidents |
| --- | --- | --- | --- |
| 25 | 30 / 0 | 1 | 1 |
| 40 | 30 / 0 | 0 | 0 |

[The detector](../detection_engine/healthcare/detector.py) counts distinct patient references per actor within the supplied batch. A count equal to the threshold qualifies. Moving the threshold to 40 suppresses this rule for counts from 25 through 39. The missed cases might include both ordinary work and activity that deserves investigation. No authorization, malicious intent or detection improvement follows from either output.

To reproduce the local comparison at [source 776ca43](https://github.com/poojakira/attack-detection-engine/tree/776ca43bce164e11fda51494ff54402e0980f1bb), run these commands from that checkout in a fresh Python 3.12 environment.

```sh
python -m pip install -r demo/requirements-notebook.txt
python -I demo/notebook_runner.py compare
```

The [adapter](../demo/adapter.py) normalizes the supported FHIR R4 AuditEvent subset, calls the detector and correlates findings. Both input hashes must equal `95b0f00eef1b670d98b871f64eebf8c01ff4991969565082cf2e7a09342de7c6`. Expect one `HC-ACCESS-BULK` finding removed. Compare the input and rule results, since report timestamps and generated IDs can vary. The notebook runner is stateless.

## Decide whether to change the rule

Keep reruns local to one case while evaluating thresholds. Raising the global default would suppress signals in other cases without evidence. Before changing it, compare labeled synthetic scenarios near both cutoffs, including repeated reads of the same record, and review missed signals alongside analyst effort.

The [authenticated workbench](WORKBENCH.md) checks token claims against the current database identity and role. It scopes case access to the organization, locks a case for a rerun and checks the expected run ID. A read-only reviewer cannot change the threshold. The correlation key groups findings by organization, identity or fallback resource, and time bucket. Workbench incident keys also include the case and run. A bulk-read finding has no automatic ATT&CK attribution.

[Stored reports](../detection_engine/platform/workbench.py) retain the source, normalized observations, configuration, evidence links and a comparison with the prior run. The browser checks exported bytes against the server checksum. Anyone controlling both the data and the checksum remains inside the trust boundary. Use synthetic inputs only because the original JSON is retained.

[Workbench acceptance tests](../tests/test_workbench.py) exercise foreign-organization denial, read-only rejection, stale reruns, export, rollback and restart. [Failure tests](../tests/test_platform_failure_injection.py) cover database and detector failures. Application restart does not establish disaster recovery. Process-level deadlines, privacy review and operational recovery remain open.

**Proposed measures** include time to investigate and explain a finding, evidence completeness, the share of runs with reproducible decisions, manual review volume and false-positive and missed-detection rates on labeled data. The comparison above measures none of these field outcomes.

## Investigation acceptance criteria

[Analyst workflow](journey.svg) · [Source for the comparison](https://github.com/poojakira/attack-detection-engine/blob/27292b6ea933bac02b9087dec3f9cee4eb727a91/docs/PRODUCT.md)

| Decision | Accept when | Stop and investigate |
| --- | --- | --- |
| Compare batches | [Connector tests](../tests/test_connector_fhir.py) preserve valid neighbors and report rejected indexes | An invalid offset could shift timestamps and correlation windows. Reject minutes above 59 and offsets beyond ±14 hours before parsing. The item ceiling bounds traversal, not total process memory. |
| Record a finding | Analyst reviews actor, rule and emergency context | A break-glass event can be legitimate. A bulk count alone cannot establish malicious intent. |
| Export a rerun | [Workbench tests](../tests/test_workbench.py) exercise case scope, expected run and export | If input hashes differ, stop the comparison. Keep reports access controlled even when pseudonymous. |

Platform administrators should gate connector expansion on tenant isolation, privacy review, bounded execution and a restore drill. These checks cost integration effort but apply to every future source. A new connector adds another parser and support burden before those safeguards are established.

For each proposed rule change, the detection owner should review blinded synthetic cases with analysts. Compare median time to a reasoned disposition and missed labeled events divided by all labeled positives, recording unresolved cases separately. Baseline **Not measured**. Set a target after a pilot. Reject tuning that hides critical labeled events. Synthetic labels cannot estimate clinical prevalence.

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

`tests/test_platform_api_e2e.py::TestEndToEndAcceptance::test_full_investigation_workflow` runs the whole flow through the real FastAPI app against a real PostgreSQL database:

| Step | API | Verified result |
| --- | --- | --- |
| 1. Ingest synthetic telemetry | `POST /api/v1/events` | 40 synthetic clinical-access events accepted |
| 2. Generate findings | (same call) | Healthcare access rules (`HC-ACCESS-*`) fire on bulk access to unassigned patients |
| 3. Correlate related events | (same call) | At least one incident returned, with the first selected for review |
| 4. Open the case | `GET /api/v1/incidents/{id}` | Status `NEW`, severity set |
| 5. Inspect evidence | `GET .../evidence` | Findings with rule IDs; no `patient_name` key in the checked evidence |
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

These are historical runs at `b6abda9`. The 40-event API test is separate from the 30-event threshold comparison.

## Hosted verification

The December 25 review reported Actions disabled and five manual runs queued. That report cannot establish current settings. This branch configures a PostgreSQL service and requires the analyst workflow to run in [CI](../.github/workflows/ci.yml). Require a successful run on the exact review commit before merge.

## Requirements

| ID | Requirement | Status |
| --- | --- | --- |
| F1 | Reject malformed or unknown events | Met (tested) |
| F2 | Rule findings that cite their evidence | Met |
| F3 | Group related findings into a case | Met |
| F4 | Analyst actions recorded with actor and time | Met |
| S1 | Organization-scoped data access | Met (cross-org test) |
| S2 | Role-based write access | Met (auditor test) |
| S3 | Check the evidence for a patient name field | Tested field only, no general privacy assurance |
| R1 | Hard time limits on parsers and detectors | Not met (release assessment) |
| R2 | Full FHIR conformance | Not met; bounded AuditEvent subset only |

## Roadmap

| Item | State | Rationale |
| --- | --- | --- |
| Confirm hosted CI availability | Pending | A workflow file alone cannot establish execution |
| Run DB-backed tests in CI with a service container | Configured, hosted verification pending | Missing database coverage leaves the workflow untested |
| Parser and detector time limits | Planned | Release blocker in the assessment |
| More connectors (CloudTrail, Sysmon) | Planned, not verified | Only FHIR AuditEvent is verified |
| Clinical validation with a hospital partner | Out of scope for this project | Needs a partner and data agreements |

## Feedback

Open an issue with synthetic examples only. **Never include patient data, record identifiers or real clinician names.** Report vulnerabilities privately as described in [SECURITY.md](../SECURITY.md).
