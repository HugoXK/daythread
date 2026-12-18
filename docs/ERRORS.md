# Error catalogue

Generated from `daythread/errors.py` — do not edit by hand.
Regenerate with `python3 -m daythread.errors`; the contract test fails when
this file is stale, a raised code is missing here, or two classes share a code.

Every user-facing failure carries the fields below; the HTTP surface sends them
as RFC 9457 `application/problem+json` (`type`, `title`, `status`, `detail`,
`code`, `remediation`, `trace_id`), and `dt --json` prints the same document.

| code | status | category | retryable | what to do |
| --- | --- | --- | --- | --- |
| [`ack_failed`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#ack_failed) | 500 | internal | yes | Retry the pull; the relay could not persist the acknowledged snapshot, so GC will not treat it as kept yet. |
| [`approval_scope`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#approval_scope) | 409 | conflict | no | Re-read the approval: it was already consumed, or it is bound to a different session than the one presenting it. |
| [`approval_stale`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#approval_stale) | 409 | conflict | no | Re-read the run and approve the new diff: the plan changed after the approval was recorded. |
| [`backup_error`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#backup_error) | 400 | internal | no | Check the backup path and free space, then run `dt backup --out <dir>` again. |
| [`bench_error`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#bench_error) | 500 | internal | no | Fix the failing bench scenario; `dt --json bench` names the case. |
| [`blob_integrity`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#blob_integrity) | 500 | internal | yes | Retry `dt sync blobs pull --relay <url> --token-env DAYTHREAD_RELAY_TOKEN` to refetch the chunk from the relay; if it still mismatches, the source blob must be re-added. |
| [`blob_store_full`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#blob_store_full) | 507 | internal | no | Free disk space in the local blob store (home/blobs), then retry the blob add or pull; no manifest was written. |
| [`breaker_open`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#breaker_open) | 503 | network | yes | Wait for the probe window or `dt breaker reset <key>` after the upstream recovers. |
| [`budget_charge_failed`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#budget_charge_failed) | 500 | budget | no | The step's own outcome stands; inspect the run and the `budget.charge_failed` audit row, clear disk or lock pressure, then resume the run. |
| [`budget_exceeded`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#budget_exceeded) | 429 | budget | no | Raise the budget for this run or wait for the window to reset, then retry. |
| [`conflict`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#conflict) | 409 | conflict | no | Re-read the object; it changed since it was loaded. |
| [`connector_manifest_invalid`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#connector_manifest_invalid) | 400 | usage | no | Fix the manifest field named in the detail; `dt connector validate <path>` reports the JSON path and the expected shape. |
| [`connector_manifest_unreadable`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#connector_manifest_unreadable) | 500 | internal | yes | Retry when the file or mount is reachable again; if it persists, copy the manifest to local disk and rerun `dt connector validate <path>`. |
| [`crypto_unavailable`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#crypto_unavailable) | 501 | usage | no | Install the optional dependency: pip install 'daythread[crypto]'. |
| [`csrf_failed`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#csrf_failed) | 403 | auth | no | Reload the page so the CSRF token matches, then submit again. |
| [`device_mismatch`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#device_mismatch) | 403 | auth | no | Sign the request with the device named in the request path; the relay binds the signer to that device. |
| [`device_revoked`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#device_revoked) | 403 | auth | no | This device was revoked on the relay; pair a new device identity and use that device id for writes. |
| [`egress_denied`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#egress_denied) | 403 | policy | no | Add the host to the network policy with `dt net allowlist add <host>` if it is intended. |
| [`fencing_rejected`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#fencing_rejected) | 409 | conflict | no | Re-read the run: a newer claim owns it, so this executor must stop without writing. |
| [`internal_error`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#internal_error) | 500 | internal | no | Retry once; if it persists run `dt doctor` and attach the trace id. |
| [`invalid_cursor`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#invalid_cursor) | 400 | usage | no | Resync from the first page: drop `cursor` and walk `limit` again; a cursor is bound to one endpoint, one filter set and one home. |
| [`invalid_decision`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#invalid_decision) | 400 | usage | no | Send a decision of approve or reject for a pending run. |
| [`invalid_host`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#invalid_host) | 400 | usage | no | Request the API through the loopback host printed by `dt serve`. |
| [`invalid_json`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#invalid_json) | 400 | usage | no | Send a JSON object as the request body (`GET /v1/openapi.json` lists shapes). |
| [`invalid_signature`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#invalid_signature) | 401 | auth | no | For a webhook, check the subscription secret matches the sender; for a connector bundle, verify the publisher key and that the manifest and adapter files have not changed, then re-sign with `dt connector sign <bundle> --key <seed>`. |
| [`invalid_webhook_source`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#invalid_webhook_source) | 400 | usage | no | Register the sending provider with `dt webhook sub add <source>` before delivering events. |
| [`key_unavailable`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#key_unavailable) | 503 | internal | yes | Unlock the OS keychain or fix the keychain helper named in the detail, then retry; switch storage deliberately with `dt keys storage --to fallback`. |
| [`keychain_error`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#keychain_error) | 500 | internal | no | Inspect the OS keychain helper named in the detail; no key bytes were read or written. |
| [`lease_lost`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#lease_lost) | 409 | conflict | yes | Another executor owns this run now; re-read the run and continue from its state. |
| [`ledger_corrupt`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#ledger_corrupt) | 500 | internal | no | Restore with `dt backup --out <dir>`, then replace the current ledger with `dt restore <file> --replace`; a corrupted step cannot be replayed. |
| [`mcp_error`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#mcp_error) | 502 | network | yes | Restart the MCP server and retry; check `dt mcp list` for its status. |
| [`metadata_corrupt`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#metadata_corrupt) | 503 | internal | no | The relay devices metadata is unreadable; restore devices.json and retry writes once it parses. |
| [`method_not_allowed`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#method_not_allowed) | 405 | usage | no | Use the documented HTTP method for this path (`GET /v1/openapi.json`). |
| [`migration_drift`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#migration_drift) | 409 | conflict | no | Restore the matching build or run `dt db migrate --accept-drift` deliberately. |
| [`migration_error`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#migration_error) | 500 | internal | no | Run `dt db status`; if the plan fails again, restore from `dt backup --out <dir>`. |
| [`not_found`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#not_found) | 404 | usage | no | Check the identifier or path; `dt --help` lists the objects that exist. |
| [`payload_must_be_object`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#payload_must_be_object) | 400 | usage | no | Wrap the request body in a JSON object; arrays and scalars are rejected. |
| [`policy_denied`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#policy_denied) | 403 | policy | no | Review the policy rule that refused this action and change it deliberately. |
| [`precondition_failed`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#precondition_failed) | 412 | conflict | no | The fact changed since that ETag; `GET /v1/facts/<id>` again and retry with the fresh tag. |
| [`precondition_required`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#precondition_required) | 428 | usage | no | Read the fact and send its ETag in `If-Match`; the API does not accept an unconditional fact write. |
| [`provider_error`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#provider_error) | 502 | network | yes | Reconnect the provider (`dt connector connect <name>`) and retry; rate limits clear on their own. |
| [`quota_exceeded`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#quota_exceeded) | 429 | budget | yes | Wait for the Retry-After window, then retry; raise the device quota in devices.json or spread the upload over time. |
| [`rate_limited`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#rate_limited) | 429 | network | yes | Wait for the Retry-After window, then retry the request. |
| [`recording_error`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#recording_error) | 500 | internal | no | Inspect the run step named in the detail; the response could not be redacted or stored, so replay reports a missing recording instead of using it. |
| [`replay_detected`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#replay_detected) | 409 | conflict | no | Retry with a new nonce; a signed request is single-use and this one was already seen. |
| [`root_key_mismatch`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#root_key_mismatch) | 409 | conflict | no | The OS keychain entry and `master.key` hold different root keys; reconcile them before any encryption or decryption. |
| [`signature_required`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#signature_required) | 401 | auth | no | Sign the relay write with the device identity (`dt device init --name <name>`); v2 bundles and chunk PUTs reject unsigned requests. |
| [`stale_bundle`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#stale_bundle) | 409 | conflict | no | Pull the latest bundle first; the relay refuses a bundle older than the one it already stored. |
| [`stale_request`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#stale_request) | 401 | auth | yes | Retry with a fresh signed request: the request timestamp is outside the relay clock window. |
| [`sync_conflict_gone`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#sync_conflict_gone) | 409 | conflict | no | The entity was erased or the conflict was already resolved; re-read `dt sync conflicts --all` and pick a row that is still open. |
| [`sync_conflict_locked`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#sync_conflict_locked) | 403 | policy | no | Re-read the conflict with the sensitive opt-in (`--include-sensitive`) only if you mean to see and overwrite that value. |
| [`sync_conflict_stale`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#sync_conflict_stale) | 409 | conflict | no | Re-read the sync conflict and retry with the entity's current version; a stale resolve wrote nothing. |
| [`sync_conflict_tombstoned`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#sync_conflict_tombstoned) | 409 | conflict | no | The local row is deleted, so `keep_remote` would resurrect it; close the row with `--mode keep_local` so the peer converges on the deletion. |
| [`token_permission`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#token_permission) | 500 | internal | no | Fix the token file mode or path named in the detail, then restart the API. |
| [`unauthorized`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#unauthorized) | 401 | auth | no | Send the bearer token printed by `dt serve` and retry. |
| [`uncertain_outcome`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#uncertain_outcome) | 409 | conflict | no | Inspect the step result before resuming; a non-idempotent call may have run. |
| [`untrusted_device`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#untrusted_device) | 403 | auth | no | Register the device public key on the relay with `dt relay devices add <id> --public-key <key>` before writing. |
| [`validation_error`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#validation_error) | 400 | usage | no | Fix the input named in the detail and retry; `dt --help` lists accepted values. |
| [`verifier_unavailable`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#verifier_unavailable) | 503 | internal | yes | The relay could not verify signatures (crypto support missing or unreadable); restore it and retry. |
| [`version_conflict`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#version_conflict) | 409 | conflict | no | Re-read the peer's state and retry the sync from the current version. |
| [`webhook_paused`](https://github.com/HugoXK/daythread/blob/main/docs/ERRORS.md#webhook_paused) | 409 | conflict | yes | Resume the subscription with `dt webhook sub resume <id>` and resend the event. |
