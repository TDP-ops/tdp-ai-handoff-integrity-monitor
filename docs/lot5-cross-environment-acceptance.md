# Lot 5 — Cross-environment acceptance protocol

**Lot 5 V0 technical delivery: CLOSED (2 December 2026).** Verified GitHub Actions runs [46703841184](https://github.com/TDP-ops/tdp-ai-handoff-integrity-monitor/actions/runs/46703841184) (A → B → V signed transfer and adversarial outcomes) and [46877978466](https://github.com/TDP-ops/tdp-ai-handoff-integrity-monitor/actions/runs/46877978466) (GitHub OIDC/Sigstore attestation and verification of four report digests, tamper rejection). This is the **operational V0 technical scope**; no more CI or independent-organization test is required to complete this specific engineering lot. The additional external-admin acceptance protocol below is retained as a **separate, stronger optional deployment assurance requirement**, not as a blocking unfinished engineering test. It has not been executed and must not be claimed as proven.

**Optional external-organization assurance protocol:** NOT EXECUTED across separately administered organizations. This is not the exit criterion for the completed V0 technical lot. It applies only if a future deployment explicitly requires independent organizational trust.

## Prerequisites

- **Receiver environment R:** controlled by the receiving operator; only R has the Ed25519 private key and access to the actual receiver-side file.
- **Verifier environment V:** controlled by a **different administrative authority**; only V controls its SQLite trust registry and independent expected-context record.
- Both environments run the same reviewed version of the TDP monitor, Python and pinned `cryptography` dependency. No new cloud service or paid account is required if R and V already exist.
- Synthetic test artefact only. Use a transport channel approved by both administrators; do not place private keys, real customer data or secrets in this public repository, CI artifacts or chat.
- Before accepting the public key, V obtains the receiver identity and SHA-256 fingerprint through an **independently authenticated** channel. Copying a fingerprint from the same untrusted package as its public key is not independent verification.
- V creates a trusted `expected.json` with receiver ID, hash, byte length, run, handoff, contract, contract version, from/to steps, sender/receiver event IDs, artefact ID/version and attempt number **from its own approved run policy and sender observation**, not by copying the receipt under test. An operator must approve the expected context before the receipt arrives.

## Role R — receiver (commands run only on R)

Install Python requirements locally and keep a receiver-only working directory with restrictive permissions.

```bash
python3 -m pip install -r requirements-receiver-evidence.txt
umask 077
python3 -m handoff_monitor.receiver_cli receiver-init \
  --private-key /receiver-private/ed25519.key \
  --public-key /receiver-public/ed25519.pub
```

R independently gives V the public key and separately authenticates the **public-key fingerprint** through the trusted enrollment procedure. The private key remains on R. No pre-existing key is overwritten by `receiver-init`.

After the transferred synthetic file has actually arrived at R and R has produced its own recipient observation and manifests:

```bash
python3 -m handoff_monitor.receiver_cli receiver-sign \
  --private-key /receiver-private/ed25519.key \
  --plan /receiver-input/run-plan.json \
  --sent /receiver-input/sent.json \
  --received /receiver-input/received.json \
  --artifact-id ART-001 \
  --file /receiver-data/observed.bin \
  --receiver-id RECEIVER-B --key-id KEY-B-01 \
  --output /receiver-out/receipt.json
```

R transfers **only** the signed `receipt.json` and authorized public metadata to V. Preserve an operator-visible record of when and how the receipt was sent. **No built-in transport** or network-service authentication is provided by the CLI.

## Role V — verifier (commands run only on V)

V establishes its approved fingerprint independently before enrollment. The variable below represents the **previously approved value**, never the value copied from an untrusted receipt.

```bash
python3 -m pip install -r requirements-receiver-evidence.txt
umask 077
python3 -m handoff_monitor.receiver_cli verifier-enroll \
  --registry /verifier-private/trust.sqlite \
  --public-key /verifier-in/ed25519.pub \
  --receiver-id RECEIVER-B --key-id KEY-B-01 \
  --approved-fingerprint "$APPROVED_RECEIVER_KEY_SHA256"
```

Only after V has independently established `expected.json` should it check the receipt:

```bash
python3 -m handoff_monitor.receiver_cli verifier-verify \
  --registry /verifier-private/trust.sqlite \
  --receipt /verifier-in/receipt.json \
  --expected /verifier-private/expected.json
```

If V also holds a separately observed copy of the file, pass `--observed-file /verifier-observed/observed.bin`. **Do not claim that the file was independently observed by V when it was merely copied from an untrusted receipt.**

## Required acceptance checks

| Scenario | Expected observation | Evidence required |
| --- | --- | --- |
| Receiver signs exact received bytes with its own private key | `VERIFIED_SIGNATURE` with independently pinned key + expected context | Separate R and V execution records, receiver key-protection evidence, approved pin record |
| V receives a different public key under same receiver identity | Enrollment rejects fingerprint mismatch | Verifier-side enrollment log |
| Receipt contents/signature tampered with | `ALERT` | Signed original and tampered test receipt, verifier outcome |
| Different bytes / handoff ID / receiver ID | `ALERT` | Independent expected-context snapshot and verifier outcome |
| Receipt replay after verifier restart | `ALERT` | Persistent registry and second verifier outcome |
| Receiver key revoked | `ALERT` for new receipts | Revocation record and verifier outcome |
| Expected context or independent pin unavailable | `UNKNOWN` or enrollment rejection | Verifier outcome |
| No actual receiver file to inspect | No signed receipt; cannot assert delivery | Receiver-side failure record |

**Stop/rollback:** on any unexpected `VERIFIED_SIGNATURE`, registry corruption, private-key exposure or inability to confirm pin independence, stop the acceptance run, preserve nonsecret evidence and keep the Lot 5 Exit Gate **OPEN**.

## Exit Gate decision

Closing a **future independent-organization deployment assurance gate**, if required, would need actual proof that:
1. R and V are independently administered and run the adapter / registry on separate environments; the private key never reaches V or GitHub.
2. R signs bytes observed at its real receiving boundary, not sender-declared bytes alone.
3. V independently approves key ownership/pin and expected sender/run context before trusting R's receipt.
4. Approved and adversarial scenarios above execute with recorded results, including persistence, revocation and replays.
5. `compare_handoff_with_custody` continues to distinguish local integrity, `VERIFIED_SIGNATURES`, and unproven remote transport; **there is no automatic global `PASS` upgrade**.

The current CLI/tests establish the underlying mechanics, not the actual independent administrative trust boundary. **No environment R/V or real cross-host run is represented as available or completed here.**

**Next necessary operator input:** identify an existing receiving environment R and an independent verifying environment V (without sharing credentials or private keys). Once these are identified, execute the approved synthetic protocol and record proof. If these two environments do not exist, defer the real Exit Gate instead of creating unnecessary infrastructure.


## Trust-boundary decision after successful three-runner test (1 December 2026)

**Verified execution:** [GitHub Actions run 46703841184](https://github.com/TDP-ops/tdp-ai-handoff-integrity-monitor/actions/runs/46703841184) at commit `79eb0dca3974e34d86da2feb1b87f6948ab47e7f`: A, B, and V jobs all successful; four signed receiver-side synthetic outcomes and five adversarial verifier checks passed. This establishes functioning artifacts transferred between distinct ephemeral runners, signed receiver-side observation, verifier-side rejection of unauthorized data/signatures and revoked keys. It **does not** establish cross-administrator identity or independently authenticated sender context.

**Specific remaining gap (not a software failure):** `scripts/lot5_ci_transfer.py` sets `pin = hashlib.sha256(public.read_bytes()).hexdigest()` inside V using the public key delivered from B. The pinned-key comparator correctly verifies equality but cannot establish the real-world owner of this key when the expected fingerprint comes from the same transfer. The V runner also loads sender expectation JSON from the sender artifact; no independently approved sender policy was supplied.

### Minimum real-world enrollment ceremony

1. Identify the actual receiver operator R and verifier operator V; they must have separately controlled administrative boundaries. A second GitHub job under the same repository administration is insufficient.
2. R provisions and protects its Ed25519 private key inside R's environment and exports only the raw 32-byte public key. Record intended `receiver_id` and `key_id`.
3. **Before receipt verification**, V obtains the receiver's approved identity and public-key SHA-256 fingerprint through a separately authenticated procedure (e.g., direct trusted organizational verification). The source, approver, date and receiver identity are recorded in V-owned evidence; the exact method must be approved before running. Never derive this approved value from the public-key file or receipt arriving in the test channel.
4. V receives R's public-key file via the chosen channel and uses the existing `receiver_cli verifier-enroll --approved-fingerprint <trusted-pin>`. Any mismatch must reject the key. No private key crosses from R to V.
5. V separately approves `expected.json` from an authorized sender observation/run policy **before** using B's signed receipt; V runs `verifier-verify` or `verifier-check-report` with its own protected registry.
6. Execute a clean and an adversarial transfer, verify restart/replay and revocation, and retain only nonsecret execution evidence. The receiver and verifier must attest which administrative boundary controlled each stage.

**Acceptance** requires recorded independently approved fingerprint, approved expected sender context, exact receiver signature and verifier outcomes, separation-of-control evidence, and adversarial rejection. Missing any one => **external-organization assurance not demonstrated**; the V0 technical lot remains CLOSED. A second runner and a second successful GitHub workflow do not close it. Do not ask the user to share private keys or purchase any service to simulate this condition.

### Practical immediate next decision

With the current GitHub runners plus the static Hugging Face Space, no second independently administered receiving operator is demonstrated. The accepted engineering sub-test is complete; the remaining exit gate is **external operational authorization**, not further implementation of the same crypto verifier. Do not conflate the optional external-organization gate with the completed V0 technical lot, and do not fabricate independent identity by moving code to another process or platform.
