# Universal Clipboard V0.9.1 stabilization

The candidate starts from the audited V0.9.0 commit `209f267dafc9d4cf070afd605dd80d99eebc3e61`. V0.9.1 addresses the audit before new milestone work.

- If preferences cannot be validated, the app stops before initializing sync. Preserve the profile. Review the contents of `settings.last-good.json` or another verified copy, restore it as `settings.json`, then restart. A recovery copy may be older than the current policy.
- If history encounters a storage or migration error, preserve the database, sidecars and blob directories. Retry after resolving the storage error. For identified SQLite corruption, the app quarantines the files together. A failed or interrupted quarantine leaves a recovery marker and requires manual inspection before retrying. Schema 3 minimizes retained deletion fields. Back up a profile before upgrading or testing downgrade.
- Encrypted archives require all referenced representations and thumbnails. Restore inserts collections and items in one database transaction and tracks newly written blobs. Imported file entries continue to reference filesystem paths. A damaged source vault can cause an export to fail without replacing a good archive.
- When Privacy Lock protects history, clipboard previews are hidden from Overview, Activity and History, and the Quick History picker clears its contents. The Windows clipboard itself remains under operating system control.
- A backlog of history captures can retain at most 128 captures or 64 MiB of representation bytes. Excess captures are dropped from history and counted in local diagnostics. Live sharing continues according to the configured policy.
- History deletion retains an item identifier and the winning version for seven days. Private local items leave no replication tombstone. The retention window limits protection against stale remote copies.
- The build records exact Python distribution versions and hashes embedded DLLs and Python extensions. A third-party notices archive collects license texts shipped by the pinned wheels. This does not certify native licensing or license fulfillment, origin authenticity, or advisory coverage.

Windows Hello enrollment and two-laptop native clipboard validation require compatible physical hardware. See the candidate validation workbook for the physical gates.
