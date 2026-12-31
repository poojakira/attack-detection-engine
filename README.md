> **READ THIS LICENSE BEFORE COPYING, USING, OR MODIFYING ANY MATERIAL.** This repository's owner-controlled original content is proprietary and **All Rights Reserved**. There is no permission to copy, modify, distribute, or reuse it without prior written authorization, subject to existing third-party rights, any prior valid licenses, GitHub's Terms, and applicable law. See [LICENSE](LICENSE).

# Attack Detection Engine | Aegis HealthSec

**Security analysts need findings they can trace, challenge and reproduce.** Attack Detection Engine connects a rule to the events behind a finding. Aegis HealthSec lets an analyst investigate it, record a decision and compare reruns.

**One rule, two outcomes.** In the review branch, 30 synthetic reads by one actor generated one bulk-access finding at a threshold of 25 and none at 40. The input stayed the same. A quieter queue can also hide activity worth reviewing.

[Reproduce the comparison](docs/PRODUCT.md#challenge-the-bulk-read-rule) · [Follow the investigation](docs/WORKBENCH.md) · [Release constraints](RELEASE_READINESS.md)

This is a local evaluation using synthetic access events. Clinical validation, hospital use and production readiness remain outside the evidence.

[Architecture](#system-architecture) · [Quick start](#quick-start) · [Verification](#verification) · [Documentation](#documentation) · [License](LICENSE)

Maintainer: [Pooja Kiran](https://github.com/poojakira) · [Security product portfolio](https://poojakira.github.io/Pooja_Kiran_Portfolio_Website/)

![Should we raise the threshold?](docs/journey.svg)

## Design principles

| Layer | Responsibility |
| --- | --- |
| Ingestion | Validate supported telemetry envelopes; reject malformed or unknown sources. |
| Detection | Evaluate input-specific rules and retain evidence. |
| Interpretation | Attach ATT&CK mappings only where justified; preserve uncertainty. |
| Investigation | Correlate and persist findings in organization-scoped cases. |
| Evidence | Record analyst actions and support review of the underlying data. |

## System architecture

```text
Logs / traffic / process behavior / EDR / code
Synthetic clinical access / offline embedded inputs
                    |
                    v
          Validated telemetry envelope
                    |
                    v
           DetectionPipeline.run()
                    |
                    v
      Findings + justified ATT&CK mappings
                    |
                    v
   Aegis platform: correlate -> persist -> investigate -> audit
```

The workbench on this review branch supports bounded synthetic FHIR AuditEvent imports, retained datasets, threshold challenges and same-dataset reruns with checksummed reports. See the [immutable release assessment](https://github.com/poojakira/attack-detection-engine/blob/875299dd6a7ed061df792d1150371c688383fc05/release-evidence/RELEASE_ASSESSMENT.md) for the earlier November candidate. Use [the current runbook](RUNBOOK.md) for this checkout.

## Quick start

Python 3.10 or later. Use an isolated environment to avoid dependency drift.

```bash
git clone https://github.com/poojakira/attack-detection-engine.git
cd attack-detection-engine
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev,platform]"
python -m attack_v19_core.download
```

The project pins its ATT&CK-core dependency to an immutable Git commit. Platform integration tests require the documented PostgreSQL environment. See [Platform setup](PLATFORM.md) and [dependency baseline repair](BASELINE_REPAIR_2026-10-27.md) before running the test suite.

### How It Works

You pass a dictionary of telemetry to `DetectionPipeline.run()`. Each key corresponds to a detector:

```python
from attack_v19_core import ATTACKLoader, ATTACKIndex
from detection_engine import DetectionPipeline

loader = ATTACKLoader()
index = ATTACKIndex(loader)
pipeline = DetectionPipeline(index)

telemetry = {
    "logs": [{"event_id": 4688, "message": "powershell.exe -enc ...", "host": "HOST1", "timestamp": "...", "source_type": "windows", "fields": {"Image": "powershell.exe"}}],
    "traffic": [{"record_type": "dns", "query": "longrandomstring.c2.com", "src_ip": "10.0.0.5", "timestamp": 1000.0}],
    "behaviors": [{"process_tree": {}, "api_calls": []}],
    "events": [{"source": "crowdstrike", "event": {}}],
    "code": [{"source_code": "eval(base64.b64decode(...))", "language": "python"}],
}

findings = pipeline.run(telemetry)
for f in findings:
    print(f"{f.rule_name} [{f.severity}] -> {[m.technique_id for m in f.mappings]}")
```

You can omit any supported key you do not have data for. Supported keys are exactly `logs`, `traffic`, `behaviors`, `events`, `code`, `automotive_can`, `firmware`, `arm_binary`, and `clinical_access`. Unknown source keys, non-list source values, non-object records, and batches above the configured per-source ceiling fail loudly instead of being silently ignored.

### Output Format

Each finding contains:
- `rule_id` / `rule_name` — which rule triggered
- `severity` — CRITICAL, HIGH, MEDIUM, LOW, or INFO
- `confidence` — float between 0 and 1
- `source_type` — log, traffic, behavior, event, or code
- `mappings` — list of ATT&CK technique mappings (technique ID + confidence)
- `raw_evidence` — the input data that triggered the rule

Use `pipeline.run_and_serialize(telemetry)` to get dict output instead of dataclass objects.

## Engineering reference

### Detectors

There are five original ATT&CK-oriented detectors and three additional offline lab analysis sources:

| Detector | Input | What It Detects |
|----------|-------|-----------------|
| `LogDetector` | Windows/Linux event logs | Credential dumping (T1003), RDP logons (T1021), WMI execution (T1047), scheduled tasks (T1053), PowerShell/cmd execution (T1059), log clearing (T1685.005), brute force (T1078/T1110), discovery commands (T1082/T1083), tool download (T1105), account creation (T1136), service creation (T1543), Defender disabled (T1685), phishing indicators (T1566) |
| `TrafficDetector` | Network records (Zeek/Suricata/NetFlow style) | C2 beaconing (T1071), DNS tunneling (T1048), port anomalies (T1571), proxy/tunnel use (T1090/T1572), DDoS patterns (T1498) |
| `BehaviorDetector` | Process trees and API call sequences | Process injection (T1055), suspicious parent-child chains (T1059), API abuse (T1106) |
| `EventDetector` | EDR/SIEM events (CrowdStrike, etc.) | Generic records require an explicit top-level `technique_id` of T1003 or T1685. These relay the source classification. Named vendor adapters use their own event fields. |
| `CodeDetector` | Source code files | Obfuscated code (T1027), eval/exec patterns (T1059), masquerading (T1036), indirect execution (T1202), signed binary abuse (T1218), permission changes (T1222), sandbox evasion (T1497), code signing bypass (T1553), reflective loading (T1620) |

An unclassified generic heartbeat must emit no finding. [The contract tests](tests/test_product_contract.py) pair this control with a positive case for each supported generic ID. Missing source labels can hide relevant behavior. A mapped label does not independently confirm the upstream alert.

#### Additional offline embedded-security inputs (implemented October 2026)

| Input source | Implementation | Evidence and limitations |
|---|---|---|
| `automotive_can` | `AutomotiveCANDetector` checks decoded frame ID allowlists and per-ID rate limits | Synthetic timestamped candump fixtures only; no real bus capture, replay attribution, or live blocking |
| `firmware` | `FirmwareAuditor` flags selected C/C++ string and format hazards | Regex-based CWE *candidates*, not proof of exploitability or full static analysis |
| `arm_binary` | `ARMBinaryAnalyzer` checks ARM ELF32 structures and risky W+X/stack flags | Reproducible cross-compiled Cortex-M3 example; not instruction disassembly, real ECU extraction, or reverse engineering |

The extra sources keep the pipeline finding contract but **do not invent ATT&CK technique mappings** for unrelated firmware or CAN findings. See [AUTOMOTIVE_SECURITY.md](AUTOMOTIVE_SECURITY.md) for compiler commands, evidence fixtures, scoped assessment and repeatable tests.

#### Healthcare clinical-access detection (added October 2026)

The engine also accepts a `clinical_access` source: a modular healthcare
detection component that shares the pipeline but is code-decoupled from the
automotive detectors (it lives under `detection_engine/healthcare/`).

| Component | What it does |
|---|---|
| `ClinicalAccessEvent` schema | Normalized, UTC, correlation-ready clinical-access event. Rejects extra fields and selected identifier patterns. Normalization cannot establish anonymity. The workbench retains original JSON, so use synthetic inputs only. Includes a FHIR R4 `AuditEvent` normalizer. |
| `PatientAccessDetector` | Seven deterministic, explainable rules: bulk patient access, off-shift unassigned access, unassigned-access review, break-glass review, repeated-denial-then-success, service-account scope violation, and bulk export. Some rules consider assignments, scopes and shifts. The bulk rule counts distinct successful reads even when access is legitimate. Review context before drawing a conclusion. |
| Synthetic generator | Seed-deterministic, clearly labeled **synthetic** benign and attack scenarios. Fictional — not real incidents, not derived from any patient dataset. |
| MIMIC-IV Demo adapter | Verifies the ODbL demo dataset against published SHA256 sums and records documented `provider → patient` **care relationships** from real admissions. An admission link is modelled as a mitigating context signal, **not** as access authorization. De-identified clinical data is used only for benign context and is kept strictly separate from synthetic security events. |

ATT&CK is attached only where justified (bulk export → **T1567**); access-pattern
anomalies emit no invented mapping. This is a detection component, not a
compliance tool — **no HIPAA certification or production-readiness is claimed.**
See **[HEALTHCARE_SECURITY.md](HEALTHCARE_SECURITY.md)** for the rule table,
privacy properties, a runnable end-to-end example, limitations, and verified test
evidence, and **[PROVENANCE.md](PROVENANCE.md)** for MIMIC-IV attribution.

### Investigation platform

The FastAPI / React / PostgreSQL investigation platform is built around normalization, canonical detection, deterministic correlation, persisted incidents, organization-scoped access and auditable analyst actions. The local candidate adds retained-case comparison and report export.

- [Platform architecture and deployment](PLATFORM.md)
- [Healthcare rules and FHIR scope](HEALTHCARE_SECURITY.md)
- [Embedded and automotive laboratory analysis](AUTOMOTIVE_SECURITY.md)

### Connector boundaries

The reviewed candidate supports a bounded synthetic FHIR R4 AuditEvent import workflow. The native clinical-access schema is also supported by the platform. CloudTrail, Sysmon and auditd platform connectors were documented as planned rather than implemented in the earlier milestone record. Existing regex code checks are not mature language-specific SAST.

### Development

```bash
make lint       # ruff check
make format     # ruff format
make test       # pytest; parametrized cases exceed source function counts
make build      # build wheel
make security   # bandit + pip-audit
make verify     # all of the above in sequence
```

## Verification

### December 1, 2026 hosted regression

The [hosted regression workflow](https://github.com/poojakira/Pooja_Kiran_Portfolio_Website/actions/runs/46730578320) completed all three Aegis test jobs successfully: reviewed candidate, main snapshot and separate auth-review proposal. The reviewed candidate reproduced **332 passing tests / 82.47% coverage** against its pinned source. This is a separate hosted reproduction of the November candidate. The main snapshot was a separate job at [source `5ce20ca25ac2`](https://github.com/poojakira/attack-detection-engine/tree/5ce20ca25ac288baee43eea127a4cf6b56e583ba).

### November 18 reviewed candidate

**Aegis HealthSec reviewed local candidate (not default branch): 332 passed, 0 skipped, 82.47% local line coverage; release decision PARTIAL.** Source: [`aa45efd2f9f7`](https://github.com/poojakira/attack-detection-engine/tree/aa45efd2f9f7e229a0ae7b7f8d77adac18d96e83) · [assessment](https://github.com/poojakira/attack-detection-engine/blob/875299dd6a7ed061df792d1150371c688383fc05/release-evidence/RELEASE_ASSESSMENT.md) · [manifest](https://github.com/poojakira/attack-detection-engine/blob/875299dd6a7ed061df792d1150371c688383fc05/release-evidence/manifest.json) · [draft review #58](https://github.com/poojakira/attack-detection-engine/pull/58).

The initial November review did not have a verified hosted run; the December 1 reproduction above is a later, separate observation.

### Earlier evidence

The original detector inventory is a dated source inspection, distinct from the platform regression results.

| Metric | Current documented state |
|---|---:|
| Original ATT&CK-oriented detectors | 5 (log, traffic, behavior, event, code) — verified: 5 detector modules present |
| ATT&CK mapping | v19 via `attack-v19-core` dependency |
| Detection rules | 42, reproduced directly from `detection_engine/pattern_library.py`: 15 log + 7 traffic + 3 behavior + 2 event + 5 code + 10 AI-specific patterns |

> The 42-rule count is source-reproduced without importing the sibling package; runtime ATT&CK-ID resolution still depends on the pinned `attack-v19-core` dependency.

Historical October detector, automotive, firmware and healthcare milestone test counts are preserved in the [original README](https://github.com/poojakira/attack-detection-engine/blob/5ce20ca25ac288baee43eea127a4cf6b56e583ba/README.md).

## Integration boundaries

- Synthetic security inputs only for healthcare investigation; not continuous monitoring or proof of malicious intent.
- No complete FHIR conformance, clinical effectiveness or HIPAA certification.
- Offline embedded analysis does not constitute physical ECU testing or exploitability proof.
- Hard process isolation, production privacy, recovery, load and deployment acceptance remain open.
- The proposed CI workflow covers pull requests, pushes to main and manual dispatch. The December 1 regression ran separately through the portfolio workflow.

## Documentation

[Platform](PLATFORM.md) · [Healthcare](HEALTHCARE_SECURITY.md) · [Automotive](AUTOMOTIVE_SECURITY.md) · [Product validation](PRODUCT_VALIDATION.md) · [Threat model](THREAT_MODEL.md) · [Runbook](RUNBOOK.md)

- [Reviewed-candidate evidence graphic](poster/reviewed-candidate-evidence.svg) — archived visual evidence.
- [Complete historical README at its original commit](https://github.com/poojakira/attack-detection-engine/blob/5ce20ca25ac288baee43eea127a4cf6b56e583ba/README.md) — all prior milestones, test evidence and maintenance notes.
- [Security policy](SECURITY.md) · [Contribution guidance](CONTRIBUTING.md)

## Security and credentials

Use authorized synthetic inputs and your own local credentials. Keep real secrets in ignored environment files or a secret manager. Revoke or rotate exposed credentials at the provider before removing them from Git. Do not place patient records or sensitive production data into demonstration workflows.

## License

Proprietary / All Rights Reserved. See [LICENSE](LICENSE).
