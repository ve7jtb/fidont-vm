# Proposal for a Negative Tests panel

Keep the standard Conformance Tests tab and its release gate unchanged. Add a separate **Negative Tests** tab for checking whether a test detects a known fault. Show a clear distinction between the target of a live relying-party test and the disposable authenticator used by the built-in runners.

## Suggested controls

- **Server behavior** would host the current ECDSA encoding controls from `pi-runner/src/control.rs`. Keep DER as the startup default, the RP-specific next-assertion option, the confirmed all-RP option, the expiry and restart behavior, and the global **Restore DER** warning. Display which signatures are affected, including the ECDSA component of composite signatures. Keep certificate and secure-channel signatures unchanged. A browser tab change must never silently arm a fault.
- **Runner verification** would let the operator select a reviewed scenario, inspect the affected cases and supported profiles, choose the runner and transport, and run a baseline, a faulted attempt and a clean recovery check. Use new disposable state for each phase. Show the original verdict, the detection verdict and a redacted event timeline. Disable this action during another dashboard job or when a live signature override is armed. Automated jobs should run without dialog prompts and should never arm a live override.
- **Results** would summarize detected, missed, wrong failure, blocked and invalid runs. Allow filtering by runner, fault, bus and case. Color a detected fault as a negative-test success only. Show the actual failing assertion next to it. Keep normal suite pass counts and release qualifications separate.

## Where to introduce faults

Avoid one mutable OpenSK setting per case. A single protocol invariant can have many tests, and some tests already send invalid inputs that the authenticator must reject. Classify each case by whether the expected response can be changed safely and observed reliably. Use an explicit unsupported classification for cases without a suitable fault. Do not weaken authorization, user presence, persistence or actual PIN enforcement.

| Scenario | Injection point | Evidence required |
|---|---|---|
| Raw ECDSA instead of DER | Existing signature output hook in the disposable process | Baseline succeeds, selected WebAuthn signature changes format, and the verifier rejects its encoding |
| Missing advertised option | Fixture copy of the GetInfo response | A targeted required-field assertion fails under its declared preconditions |
| Incorrect CTAP error code | Fixture response after the command has already been rejected | The matching case reports the expected status-code mismatch |
| Malformed continuation or missing final HID report | Simulated transport test with a dedicated transport oracle | A sequence error or incomplete report count is observed. No protocol test gets credit for timing out |
| Persistent state, authorization or physical presence | Dedicated mock or unit test | No live fault switch. Use an isolated oracle for the invariant |

Prefer a test-only adapter at the response boundary in FIDOnt. Introduce a narrowly typed OpenSK test hook only when a property must be set before signing. A change after signing can cause an unrelated signature error and invalidate the experiment. Compile new hooks only into a dedicated fixture binary. Require a disposable store, local simulated bus, matching session and a single-use trigger. Clear the plan on use, cancellation, timeout or restart. Do not carry faults in factory configuration, persistent credentials, active GPIO settings or the public production binary.

## Correlation and reports

Maintain a versioned scenario registry beside the private correlation data. Bind each scenario to a stable case ID, reviewed source and handler hashes, runner, profile, bus, command, occurrence, expected assertion ID and expected error class. Track applicability in both directions. Enumerate all cases as mapped, already negative, unsupported or pending review. Invalidate stale mappings when source, preconditions, handler or oracle changes. Do not infer the expected result from the failure observed in that run.

Use separate result records for the three phases. Retain the immutable normal case status, session, build and configuration digests, raw report hash, scenario ID, trigger count, mutation receipt, assertion ID, failure class and cleanup result. Record only protocol metadata. A fault must be confirmed by the fixture independently of the runner. Require both runners to evaluate the same scenario independently before comparing detection.

| Observation | Negative-test result |
|---|---|
| Baseline and recovery pass, one confirmed mutation, exact expected failure, clean restoration and no collateral failures | Pass, fault detected |
| Fault confirmed but the target still succeeds | Fail, fault missed |
| Wrong assertion, unexpected failure or another case affected | Fail, wrong failure |
| Unsupported capability or skipped target | Blocked, no pass credit |
| Baseline failure, missing or duplicate trigger, crash, infrastructure timeout, stale identity or failed cleanup | Invalid, no pass credit |

Add a new report type and endpoint. Do not rewrite `fullRows`, bypass `verify-dashboard.cjs`, or pass a negative report to the release gate. Validate a separate schema with explicit runner-specific oracle IDs and bind its summary to signed or hashed raw evidence. A plain boolean flag or a substring in a log is insufficient. For example, a raw signature rejected because the key is unknown is a wrong failure. A transport fault cannot count as an encoding rejection.

## Pilot and acceptance criteria

Start with a single disposable raw ECDSA assertion and a clean DER control. Require a typed verifier outcome from each runner before awarding detection. Follow with a metadata omission and a rejected-command status substitution. Test missed faults, mismatched IDs, wrong reasons, duplicate triggers, unrelated failures, stale plans, skipped cases, cancellation and failed restoration. Prove that a negative receipt cannot be imported as normal qualification. Run on both architectures and both simulated transports. Expand coverage after these controls are reliable.

## Guard against false positives

The HID development matrix exposed a specific reporting risk. A guest journal recorded a helper panic during GetAssertion while the dashboard listed no failed cases. The discarded run illustrates why checking only the final case count can miss infrastructure failures. Record helper exit status and a transaction identifier at the transport boundary. Propagate any abnormal exit to a session-level invalid flag, even if a test catches the exception. Require a matching terminal event for every started exchange. The dashboard console has a finite history, so use a separate complete receipt for this check. Test explicitly that a helper panic cannot satisfy an expected rejection. A negative HID transport scenario may accept a typed transport error only in its own isolated harness.
