# TDP AI Handoff Integrity Monitor

Open-source project by The Digital Phenix (TDP).

## Purpose

A deterministic integrity monitor for multi-agent AI handoffs. Its objective is to identify missing, altered, stale, or unexpectedly replaced artifacts and requirements across agent and workflow boundaries, using independently observable evidence whenever available.

## Design principles

- Compare **sent** and **received** manifests against explicit, versioned handoff contracts.
- Track stable artifact identities, version identities, provenance, allowed transformations, rejections, and replacements.
- Support multimodal files and structured data through type-specific validators.
- Return **PASS**, **ALERT**, **UNKNOWN**, or optional **BLOCK**; never treat unavailable evidence as proof of success.
- Keep raw customer data and secrets out of logs and public demos.
- Prefer deterministic, local checks; avoid mandatory paid APIs or LLM judges.

## Project status

**Lots 1–5 completed for the implemented V0 technical validation scope.** Lot 5 passed the three-runner A → B → V synthetic transfer/signature/adversarial checks (GitHub Actions run [46703841184](https://github.com/TDP-ops/tdp-ai-handoff-integrity-monitor/actions/runs/46703841184)) and the GitHub OIDC/Sigstore workflow-origin and report-integrity verification (run [46877978466](https://github.com/TDP-ops/tdp-ai-handoff-integrity-monitor/actions/runs/46877978466)). These results do not establish an independently administered external organization's receiver identity or a general production SLA. The deterministic engine has a verified 155-case synthetic adversarial evaluation and an opt-in DAG mode with bounded declared retries. This is **not** a production-ready authenticated end-to-end receipt system. The comparator can verify caller-provided local bytes and flag manifest and contract inconsistencies, but it cannot independently prove that a remote AI agent received an artifact.

Schema-first public Python entrypoints (recommended for untrusted manifest input):

```python
from handoff_monitor import (
    compare_handoff_complete_validated,
    compare_journey_complete_validated,
)

# Preferred single-hop entrypoint: local integrity + available format checks.
single = compare_handoff_complete_validated(
    plan, sent, received,
    sender_files=sender_paths, receiver_files=receiver_paths)

# Recommended multi-hop entrypoint: validated linear/DAG graph plus
# format observations on each handoff, keyed by handoff_id.
journey = compare_journey_complete_validated(
    plan, handoffs,
    file_evidence=evidence_by_handoff_id)
```

For verified per-hop receiver-local outcomes, the same recommended journey
entrypoint also accepts opt-in `outcome_reports_by_handoff` (signed reports
keyed by handoff ID and artifact ID), `receiver_registry` (verifier-owned
trusted keys/replay protection) and `receiver_ids_by_handoff` (expected B/C
identity separately pinned for each hop). It reuses
`compare_handoff_with_custody` without replacing existing receiver checks.
`receiver_edge_results[handoff_id].delivery_status` is `RECEIVED` when
B signed matching observed local bytes, `NOT_RECEIVED` when B signed
that the file was absent, `RECEIVER_FAILURE` for a distinct verified
failure, or `UNKNOWN` without sufficient verified evidence. The aggregate
`receiver_journey_status` summarizes these statuses. These are statements
about B's signed **local observation**; they do not independently prove
physical remote transport or upgrade global journey verdict to `PASS`.

`compare_handoff_complete_validated` runs the validated core comparator plus
scoped local diagnostics for supported formats, including PDF, DOCX and XLSX;
a verified format defect may trigger `ALERT`, but a scoped check cannot
authenticate remote receipt or turn missing evidence into `PASS`.
`compare_handoff_with_custody` now uses this enriched single-hop evaluation
before considering signed receiver evidence. Historical `compare_handoff_validated` and `compare_journey_validated`,
the frozen benchmark, and independent signed-policy workflows retain
their original semantics and are **not silently migrated**. The new
`compare_journey_complete_validated` is a separately validated wrapper:
it keeps original journey graph checks, then evaluates available local
format bytes at each edge. Neither wrapper authenticates remote custody;
missing observations remain `UNKNOWN`. External consumers must choose
the new entrypoint explicitly.

`jsonschema==4.23.0` is required to call these validated entrypoints (installed by the repository CI). `compare_handoff` and `compare_journey` remain available for callers that separately enforce the canonical schema; **do not use them directly with untrusted manifests**. The `PASS` verdict of a local single-handoff byte check is not proof of independent remote receiver custody, and a coherent multi-hop journey remains `UNKNOWN` without that proof. Validated API input checks also do not authenticate caller-supplied histories, policy grants or file paths.

Lot 5's receiver evidence adapters, signed outcomes, verifier registry and GitHub/Sigstore technical acceptance tests are **implemented and validated for the defined synthetic multi-runner V0 scope**. The available custody verdict still distinguishes independently approved receiver trust from mere workflow provenance; the technical test is not an external-organization identity certification. See [Lot 5 receiver evidence and trust boundary](docs/lot5-receiver-evidence.md) and [Lot 4 scoped Exit Gate](docs/lot4-exit-gate.md), [Lot 3 implementation boundaries](docs/lot3-engine-initial.md) and [canonical JSON Schema](schemas/handoff-v0.schema.json).

The planned development sequence is:
1. Contract and schema definition
2. Selective review of reusable open-source components and licenses
3. Deterministic engine
4. Adversarial synthetic regression suite and measured test coverage
5. Receiver-side evidence adapters
6. Static Hugging Face demonstration


## Native workflow observation

The native Python integration uses `TransferRun`, `ObservedSender` and
`ObservedReceiver` from `handoff_monitor.transport_adapter`. It captures
instructions independently at the sending and receiving boundaries and
associates them with the existing artifact and transfer evidence. The
integration does not require operators to prepare plan or manifest JSON
files manually; validated internal manifests remain part of the engine.

- The host workflow supplies its steps, routes or explicit contracts, and
  verifier-side participant identities. Generated route references and
  observed version identities do not authorize transformations.
- Each boundary binds its own native resolver and transport callback.
  Instruction snapshots distinguish observed content (including empty
  content), explicitly observed absence, and unavailable observations.
- Instruction fingerprints are included in the existing signed dispatch
  and arrival reports. The verifier checks signatures against independently
  enrolled trust keys and correlates evidence with the exact transfer.
- The existing instruction registry tracks authenticated transfer evidence
  and contract references separately from signed policy authorizations.
  Capturing an instruction does not establish its authority, semantic
  correctness, or successful execution.
- `verify_collected_transfers(run, sources=..., registry=...,
  related_runs=...)` assembles internal manifests from connected native
  observations and uses the existing verification engine. The host must
  provide authorized evidence sources and the verifier's trust registry.

A transport exception leaves the corresponding transfer outcome
indeterminate; it is not proof of rejection or non-delivery. The current
dispatch and arrival reports use generic outcome codes in this case and
do not retain the original exception message.

Native integration is validated in the synthetic regression suite
([CI run 53136882234](https://github.com/TDP-ops/tdp-ai-handoff-integrity-monitor/actions/runs/53136882234)).
It requires explicit integration with the host workflow and does not
automatically intercept arbitrary agents or certify production deployment.
Raw instruction snapshots may contain sensitive data and must remain
within the authorized observation boundary; do not publish them or commit
them to this repository.

### Connecting a host workflow

1. Bind the run to the host's actual workflow metadata. Use the same run
   identity, plan version and contract declarations at each boundary.
   Supply explicit routes for DAG workflows.
2. Wrap the host's existing send and receive operations with the native
   adapters. The sender resolver supplies the local artifact path,
   destination and original instructions. The receiver resolver supplies
   the received transfer metadata and independently observed instructions.
   Omit the instruction field when observation is unavailable; use
   `None` only for explicitly observed absence.
3. Carry the adapter-generated `context["transfer"]` alongside the
   artifact through the host transport. The receiver callback returns
   actual received bytes, `False` for an explicit negative result, or
   `None` for an indeterminate result. The sender callback returns
   `True` only for confirmed transport acceptance, not remote receipt.
4. Enroll participant keys and authorized signed-report sources in the
   verifier-owned `ReceiverTrustRegistry`. Keep private signing keys
   at their respective boundaries. Persist signed reports using the
   existing collector's supported log formats.
5. Call `verify_collected_transfers` with the native run, related runs,
   authorized sources and trust registry. Inspect both the transfer
   outcome and instruction-integrity findings. Supply independently
   authenticated policy approvals when checking authorized changes.

### Integration example

The following binding pattern uses host-provided callbacks and keys.
It is not a standalone transport implementation.

```python
from handoff_monitor.transport_adapter import (
    TransferRun, ObservedSender, ObservedReceiver,
)
from handoff_monitor import verify_collected_transfers

# Host-provided workflow identities and independently provisioned keys.
run_a = TransferRun(steps=["A", "B"],
                    participant_ids={"A": "S", "B": "R"})
run_b = TransferRun(steps=["A", "B"], run_id=run_a.run_id,
                    plan_version=run_a.plan_version)

sender = ObservedSender(
    send=host_send, sender_id="S", key_id="KS",
    private_key=sender_key,
    resolve=lambda request: dict(run=run_a, **request),
)
receiver = ObservedReceiver(
    receive=host_receive, receiver_id="R", key_id="KR",
    private_key=receiver_key,
    resolve=lambda message: dict(
        run=run_b, transfer=message["transfer"],
        instructions=message["instructions"],
    ),
)

# host_send(data, context, request) carries context["transfer"].
# host_receive(context, message) returns locally observed bytes.
outgoing = sender.send(dict(
    from_step="A", to_step="B", file_path=source_path,
    artifact={"kind": "text"}, instructions=original_instructions,
))
# The host obtains received_message through its own transport.
data, incoming = receiver.receive(received_message)

# The host persists outgoing["dispatch"] and incoming in enrolled
# report sources before verification.
result = verify_collected_transfers(
    run_a, related_runs=[run_b], sources=authorized_sources,
    registry=trust_registry,
)
```

For a complete executable synthetic example, including temporary files,
key enrollment, report-source enrollment and verification assertions, see
[`test_native_run_feeds_existing_verifier_without_manifest_files`](tests/test_native_transfer_context.py)
in the native integration regression suite. The test can be run from the
repository root with:

```sh
python -m unittest discover -s tests -p test_native_transfer_context.py
```

Use the repository's CI dependencies for this test. The synthetic example
generates ephemeral keys locally; production integrations must establish
participant trust independently and must not use synthetic key enrollment
as evidence of external identity.

## Scoped summary integrity (experimental, Lot 5)

A separate, optional local adapter is available:

```python
from handoff_monitor import compare_handoff_with_summary_validated

result = compare_handoff_with_summary_validated(
    plan, sent, received,
    summary_review={
        "source_text": "The budget is 120000 EUR.",
        "summary_text": "Budget: €120,000.",
        "contract_requirements": [],
        "user_highlights": [],  # Optional user-selected priorities
        "numeric_facts": [
            {"id": "budget", "subject": "budget",
             "value": 120000, "currency": "EUR"}
        ],
    },
)
```

Optional `claims=[{"id":"c1","text":"...","required":true}]` can retrieve
local candidate passages for summary assertions, including verifiable start/end
offsets. Candidates are lexical retrieval evidence, **not semantic entailment**.
Paraphrases, conditions, negations, contradiction detection outside narrow numeric
facts, unsupported languages and obligations remain `UNKNOWN` until a proven
entailment evaluator is integrated. No independent receiver custody is claimed.

The deterministic numeric verifier supports narrow subject/value/currency observations. It recognizes some formatting changes without requiring the original sentence verbatim, detects directly observed contradictions and missing *contracted* money facts, and abstains on ambiguous wording or evidence. These are **not general-purpose semantic understanding or factual-completeness checks**. An arbitrary `check_semantics` callback is advisory and cannot create a trusted PASS or ALERT. Exact-contract phrases that are absent verbatim need semantic review rather than automatic violation.

An exact-value match produces at most `PASS_SCOPED` inside `summary_review`; the overall handoff remains `UNKNOWN` without separately authenticated full-content and receiver evidence. A demonstrated scoped contradiction can add `SUMMARY_REQUIREMENT_VIOLATION` and promote the overall handoff to `ALERT`. In every case the existing handoff validation and findings remain in force.

**Trust boundary:** source/summary strings, user highlights, and asserted contract requirements are currently caller-supplied. The adapter does not authenticate these against the approved contract, independent receiver observations or actual operation of an agent. General semantic entailment, contextual omission testing, live-agent integration, benchmarked false-positive/false-negative rates and runtime latency/cost measurements remain open. No external model/API or user-data transfer is introduced by this adapter.

## Hugging Face demo (Lot 6)

The [Static Space demo](docs/lot6-hugging-face-demo.md) is **published** at [Hugging Face](https://huggingface.co/spaces/TheDigitalPhenix/tdp-ai-handoff-integrity-monitor) and generated from real CI synthetic results. The manual `Publish static demo to Hugging Face (manual)` workflow was reported successful and the simplified public interface visually verified on 1 December 2026. It presents aggregate-only results and does not execute the Python engine. A user-executable monitor and eventual website integration are separate delivery tasks, not claims already proven by this static Space.

## Open-source attribution

Upstream projects are being evaluated; **no third-party source code has been copied into this repository**. Any future reuse must be reviewed for license compliance, dependency cost, and test coverage.

## Security

Do not commit API keys, environment files, private traces, client files, credentials, or production artifacts. Use synthetic test fixtures only.

## License

Licensed under the [Apache License, Version 2.0](LICENSE). Third-party components, if incorporated later, will retain their applicable licenses and attribution notices.
