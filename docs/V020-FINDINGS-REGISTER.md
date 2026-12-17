# Universal Clipboard — V0.20 Findings Register & Remediation Status

**Remediation Branch:** `v0.20.1-privacy-remediation`  
**Audit Baseline:** `v0.19-reliability-performance` (`f01e1822778ff246a0794e9293fd14c3930ed7f2`)  

> **Audit Artifact Note:** `Universal-Clipboard-V0.20-Audit.zip` contained `Universal-Clipboard-V0.20-Audit.md`; the 5 standalone audit test files referenced in the report (`test_audit_v020.py`, `audit_crypto_v020.mjs`, `audit_benchmark_v020.py`, `audit_lifecycle_v020.py`, `AuditPullV020Test.kt`) were not present in the archive, so H01–H04 were faithfully reproduced in [`tests/test_audit_repro_v0201.py`](../tests/test_audit_repro_v0201.py) before applying fixes.

## 1. High-Severity Findings

| ID | Root Cause | Implemented Remediation | Regression Test Evidence | Remaining Limitations | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **H01** | `_handle_pull_request` used a cached `PairedPeer`, omitted `send_enabled`, `suspended`, and `excluded_apps`, and `SyncEngine` cached pull candidates before pairing. | Centralized `authorize_peer_outbound` in `sync/policy.py`; `_handle_pull_request` re-fetches `trust_store.get(...)`, checks `paired_at_iso` vs `created_at_ms`, tracks `_latest_pull_source_app`, and clears candidate on `send_enabled=False`. | `test_pull_must_respect_policy`, `test_offline_copy_before_pairing_not_retroactive` (`test_audit_repro_v0201.py`). | None on Python host. | **Resolved** |
| **H02** | `WebSocketBridgeServer.broadcast_event` omitted `suspended`, `send_enabled`, and `source_app` exclusions, and `controller._on_outgoing_event` did not pass `source_app`. | Passed `source_app` to `ws_bridge.broadcast_event`; replaced ad-hoc checks with `authorize_peer_outbound` before encryption and closed suspended/revoked/expired WS sessions. | `test_suspended_bridge_does_not_schedule_delivery` (`test_audit_repro_v0201.py`). | WS `is_peer_paused` (temporary TCP pause) remains separate from `trust_store` suspension. | **Resolved** |
| **H03** | `HistoryManager.update_item_metadata` published `hist_meta` (with up to 512-char `preview_text`) for items received from another device, and `TransportManager.broadcast_history_message` did not check `origin_device_id`. | `HistoryManager.update_item_metadata` only publishes `hist_meta` when `updated.origin_device_id == self.local_device_id`; `TransportManager.broadcast_history_message` enforces `item.origin_device_id == self._identity.device_id` as defense-in-depth. | `test_history_edits_do_not_forward_remote_preview` (`test_audit_repro_v0201.py`). | None. | **Resolved** |
| **H04** | `_on_files_staged_locally` and `apply_staged_files_to_clipboard` published `CF_HDROP` to the clipboard without checking `auto_apply_remote`, `local_copy_guard_seconds`, screen lock, or admin lock. | Enforced `auto_apply_remote`, `sync_enabled`, `receive_enabled`, privacy/lock/suspend flags, and `local_copy_guard_seconds` in both `_on_files_staged_locally` and `SyncEngine.apply_staged_files_to_clipboard`. | `test_files_respect_clipboard_policy` (`test_audit_repro_v0201.py`). | Staged files remain in `ready/` when deferred; user UI notification for deferred file apply is preserved for V0.20.2+. | **Resolved** |
| **H05** | Manual TCP pairing persists trust before UI SAS confirmation; ChromeOS SAS timing. | Preserved for **V0.20.2** (Trust & Protocol Lifecycle milestone). | — | — | **Unresolved** (Deferred to V0.20.2) |
| **H06** | Challenge cancellation & WS bridge identity rotation. | Preserved for **V0.20.2**. | — | — | **Unresolved** (Deferred to V0.20.2) |
| **H07** | Relay control plane plain TCP & replayable registration. | Preserved for **V0.20.2**. | — | — | **Unresolved** (Deferred to V0.20.2) |
| **H08** | Android pull protocol mismatch (`available` + event vs `ok` + embedded event). | Preserved for **V0.20.3**. | — | — | **Unresolved** (Deferred to V0.20.3) |
| **H09** | Android `CompanionState` passed `allowOverwriteWhenUnobservable = true` for automatic background receive and unlock, and `ClipboardAccess.writeInBackground` lacked a first-write guard for pre-existing local clips. | Defaulted `allowOverwriteWhenUnobservable = false` for automatic background receive and `onDeviceUnlocked()`, added first-write conflict guard (`lastAppliedAtMs == 0L && desc.mimeTypeCount > 0`) in `ClipboardAccess.kt`, and allowed `allowOverwriteWhenUnobservable = true` only on explicit user-triggered `forceAutoApply`. | `testDebugUnitTest` + `assembleDebug` + existing `ClipboardInstrumentedTest`. | Physical Android phone verification with locked/unfocused/sensitive clips remains pending hardware access. | **Partially Resolved** (Code fixed & unit-tested; physical phone verification pending) |
| **H10** | `cli.py` imports missing `get_best_local_ipv4s`. | Preserved for **V0.20.3**. | — | — | **Unresolved** (Deferred to V0.20.3) |

## 2. Medium & Low Findings (Preserved for V0.20.2–V0.20.4)

| ID | Summary | Status |
| :--- | :--- | :--- |
| **M01–M09, L01** | Origin/profile validation parity, WS binding/bounds, remote fallback wiring, macOS pull/trust gaps, Linux `xsel`/`XFlush`/rich fidelity, capability vs delivery alignment, secret boundaries, release reproducibility/versioning, and long-path staging sensitivity. | **Unresolved** (Tracked for V0.20.2–V0.20.4) |
