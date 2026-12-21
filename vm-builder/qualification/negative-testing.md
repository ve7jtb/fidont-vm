# Negative Tests

Choose **Negative Tests** in the dashboard. These controls test client rejection of a deliberately incorrect authenticator response. They run in the FIDOnt Linux daemon and use the existing OpenSK response callback. Nordic firmware needs no change.

| Control | Target | Evidence for a built-in detection |
|---|---|---|
| Omit versions | GetInfo field 1 | The validator rejects the missing field and accepts the response after restoring only that field |
| Omit AAGUID | GetInfo field 3 | The validator identifies the missing AAGUID and the remaining fields match |
| Raw ECDSA | GetAssertion | Strict ES256 verification rejects the encoding and the same signature verifies as a raw pair |

## Built-in checks

Select a VM runner and transport and choose **Verify selected fault** or **Verify all three**. Public images offer Rust. Private images also offer ECMAScript. The dashboard temporarily pauses USB sharing. Select Factory or Current configuration. Each scenario checks a baseline, one-shot detection, automatic recovery, two repeat detections and explicit clearing in one process. The final clean probe runs after restarting the daemon with the same disposable store. Raw ES256 checks remain blocked when ES256 is disabled. With Always UV, the local fixture sets a random disposable PIN over HID and requests RP-scoped authorization for registration and assertion. Both operations must return the UV flag on the selected transport in all seven phases. The temporary PIN stays in the private runtime directory until scenario teardown. No original PIN is used. Other checks continue, and the overall job remains unqualified. Use the Conformance Tests view to monitor progress and download the report. Each successful row records the original rejection and the clean checks around it. A missing, unexpected or out-of-order phase, helper error, failed cleanup or failed restoration prevents a successful session. These targeted checks have their own modes and do not change the full suite or count toward release qualification.

For unattended use, the existing conformance endpoint accepts the modes `negative`, `negversions`, `negaaguid` and `negraw` with the usual dashboard origin, start intent, unique session, runner, bus and profile (factory or current). A normal conformance run and an external disposable session are mutually exclusive.

## External-only profiles

The **Fault** selector adds four external USB options. They require a disposable external session and are not part of **Verify all three**. Only a matching successful response containing the required field consumes a trigger. For example, an assertion without a credential descriptor does not consume the descriptor trigger.

| External fault | Change |
|---|---|
| GetInfo option (`option`) | Return the Boolean rk option as text |
| GetInfo algorithm (`duplicate`) | Append a copy of the first algorithm to a nonempty unique list |
| GetAssertion (`descriptor`) | Return credential.id as text instead of bytes |
| MakeCredential (`authdata`) | Return authData as text instead of bytes |

Under **External metadata**, choose schema, upv or protocolFamily, then **Prepare pair**. Download the clean and changed JSON from the same snapshot. Import clean → changed → clean in the external tool. The changed file substitutes the string "3", an empty list or "uaf", respectively. Nothing is written to the metadata endpoint. Remove the test file from the external tool afterward.

Under **External client verdict**, select the USB event or prepared metadata pair, record the independent client outcome and cite the tool, case and report reference. Record clean baseline and recovery separately. Export before stopping the session or replacing the pair. The JSON is a manual observation, not an independently verified detection or release evidence. A USB write alone leaves the verdict unconfirmed. Do not include credentials or PINs.

## External USB

1. Disconnect other clients. Keep the desired physical gadget, VirtualHere or USB/IP transport selected. Choose **Start disposable session** and wait for the disposable-session banner before connecting a test client. Switching stores restarts the service. For automation, send the current GET /api/negative session value in X-FIDOnt-Session with every external control request. Refresh it after a restart. A successful switch returns HTTP 202. Confirm the new session and store state before continuing.
2. Establish a clean baseline. Register temporary credentials in this session for assertion tests. The original credentials and PIN are unavailable here. The panel leaves presence settings alone.
3. Choose the fault and transport. Raw assertions also support an algorithm and optional RP ID filter. **Next match** expires after two minutes. **Repeat until cleared** covers automatic retries. A one-shot trigger shared by both transports is consumed by the first matching response.
4. Inspect the response history and the client's own verdict. The history distinguishes generated, pending, writing, written, failed and cancelled responses. A completed USB write cannot establish client rejection. Clear the fault and verify a clean response.
5. Disconnect the client. Choose **Stop and restore original store** and wait for confirmation. Faults clear on daemon restart. The temporary store remains isolated across a daemon restart and is discarded on explicit stop or reboot. A reboot restores the original store, so disconnect external clients first.

The separate live server controls retain the original DER and raw settings on the original store. The disposable controls do not copy credentials or change OpenSK, GPIO configuration, certificate signatures or secure-channel keys. USB mode changes are independent system configuration changes.

## Further design work

The following original proposal describes additional scenarios and evidence that are outside the three implemented checks.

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
