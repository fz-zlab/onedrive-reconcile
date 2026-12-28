# OneDrive Reconcile

Independent, read-only comparison of a local OneDrive folder and the online drive. A green sync indicator is not proof that the two file inventories agree.

## Quick start (macOS) — v1.4

Requirements: Python 3.10+ and [rclone](https://rclone.org/) (only needed for live cloud listings and staged recovery). Configure a OneDrive remote once with `rclone config`. Choose the intended Microsoft account and drive, and verify the remote and its folder correspond to your local sync root. Prefer read-only OAuth scopes where your rclone version/account permits; the utility itself never uploads, syncs or deletes remote files.

```sh
git clone https://github.com/fz-zlab/onedrive-reconcile.git
cd onedrive-reconcile
python3 -m unittest -v
rclone listremotes
rclone lsd onedrive:
ls "$HOME/Library/CloudStorage"
```

Replace `onedrive:` and the local folder with your actual matching account/root. Create reports **outside** all synced folders and the repository; an external disk is ideal. The run directory must not already exist.

```sh
python3 reconcile.py \
  --local "$HOME/Library/CloudStorage/OneDrive-Personal" \
  --remote onedrive: \
  --out "$HOME/onedrive-audit-$(date +%Y%m%d-%H%M%S)"
```

Start with metadata only. The local scanner runs isolated subprocesses with per-subtree timeouts; if a recursive scan stalls, it retries a shallow enumeration and subdivides within configurable bounds. Tune `--scan-timeout`, `--workers` and `--split-depth` if needed. A timeout at the root or a persistent gap is never interpreted as proof that files are missing. This reads local directory entries and logical sizes, not file contents, and fetches online metadata through rclone. It does not intentionally hydrate files. Review `summary.json`, `discrepancies.tsv`, `long-paths.tsv`, `scan-errors.json`, and `ignored.json`. A return code of 2 means unresolved differences or incomplete verification, not necessarily a crash. A return code of 1 means execution failed. Only 0 means there were no discrepancies or unverified entries in that run's observed scope.

For a second, stronger pass, add `--hash-local` and choose a new output directory. This reads accessible local files but skips files marked with the macOS dataless flag. **Even this may trigger downloads** if the provider does not expose that flag or a file changes state during scanning. Explicitly adding `--hydrate-placeholders` also attempts to read known placeholders; this can consume substantial disk space, bandwidth and time. Do not use it indiscriminately on a large Files On-Demand tree. The tool compares available SHA-256, SHA-1, MD5 and QuickXor hashes. QuickXor, MD5 and SHA-1 are weaker than SHA-256 and do not prove cryptographic identity; verify SHA-256 independently before destructive decisions.

## Reusable external-drive runner

Clone this repository onto the external drive once, then update it with
`git pull --ff-only` when you want the latest release. From any directory:

```sh
bash /path/to/onedrive-reconcile/run_onedrive_audit.sh \
  --ssd "/Volumes/ExternalDrive" --remote onedrive_ro:
```

The runner validates that the selected volume is mounted, creates a timestamped
report directory under its `OneDrive-Reconciliation` directory, and runs a
metadata-only audit using the default macOS OneDrive Personal local root.
Override that root with `--local` as needed. To automatically locate an older
completed reconciliation TSV, add `--baseline-count N` (its historical cloud
record count); conflicting candidates cause the runner to stop. Or pass
`--baseline /path/on/ssd/reconciliation.tsv` explicitly. Baselines must have a
completion marker and are never edited. Exit code 2 means discrepancies or
incomplete verification; review the reports instead of attempting automatic
repair. The runner never resets OneDrive or modifies source files.

## Live progress and inventory checkpoints (v1.2)

Every run creates its private report directory before contacting OneDrive.
A terminal heartbeat (default every 15 seconds, configurable with
`--progress-interval N`) shows elapsed time, cloud file/directory counts,
completed local subtree counts, errors, and seconds since observed progress.
No records arriving does not necessarily mean rclone is stalled; Microsoft
may be enumerating or throttling requests. No percentage or ETA is invented
when the total is unknown.

You can inspect `progress.json` from another terminal without interrupting
the audit. All these files remain in the audit output directory:

- `cloud-listing.partial.json`: incrementally saved raw rclone output.
  It may be incomplete or invalid JSON; never use it as proof of absence.
- `rclone-stderr.log`: private diagnostic log.
- `cloud-listing.json` + `cloud-listing-complete.json`: the complete
  raw listing and SHA-256/count receipt, written only after a successful
  rclone exit and valid inventory.
- `cloud-inventory.json`: normalized listing, saved before local scanning.
- `local-checkpoints.jsonl`: results of completed local subtree tasks,
  including errors; checkpointed as workers finish, not per individual file.
- `local-inventory.json`: assembled local inventory, saved before comparison.

If interrupted, keep the report directory. An incomplete cloud listing or
partial local checkpoint is diagnostic only; it cannot be resumed as a
verified live inventory. If the cloud phase finished, you can reuse the
completed, checksum-verified cloud checkpoint to avoid repeating the online
listing, for example:

```sh
bash run_onedrive_audit.sh --ssd "/Volumes/ExternalDrive" \
  --cloud-json "/Volumes/ExternalDrive/OneDrive-Reconciliation/Audit-EXAMPLE/cloud-listing.json"
```

Add the same baseline options if desired. This is a comparison against a
previous snapshot, **not a fresh live audit**; one-sided entries are marked
uncertain, and no recovery/completion authorization is issued. To certify
current cloud state, run a fresh live listing. Never pull new code into a
repository while an older audit is still running from it.

## Faster online inventory (v1.3)

OneDrive's ordinary recursive listing can require a separate paginated
request sequence for each directory. For a large drive, use the provider's
[delta listing](https://rclone.org/onedrive/#onedrive-delta) with
`--onedrive-delta --fast-list` when supported. It typically reduces API
transactions; it can use more RAM and does not eliminate Microsoft
[throttling](https://learn.microsoft.com/en-us/graph/throttling).

The runner uses `--cloud-list-mode auto` by default. It detects the local
rclone version, remote backend and delta flag without remote requests, selects
delta for an eligible root remote, and otherwise preserves conventional
enumeration. It does not install or upgrade rclone or change its settings.
A remote configured internally to point to a subfolder may still be slower.
Use `--cloud-list-mode walk` for a conventional listing or `--cloud-list-mode
delta` to require supported delta mode. An unsupported explicit request fails
rather than silently ignoring the flag. Check compatibility with
`rclone version` and `rclone help backend onedrive`.

Provider hashes remain enabled. Before accepting a delta checkpoint, a
separate nonrecursive listing verifies the root entries, and the delta tree's
parent directories are checked. Failure preserves the partial listing and
prevents certification; rerun with walk only after investigating. This is not
proof of all deeper descendants: independently verify unexpected absences
before acting. Concurrent edits may invalidate the check.

The audit saves its mode/version in `cloud-strategy.json`, results of the
independent check under `root-validation/`, and enumeration time, validation
time, and observed average entry rate in `cloud-listing-complete.json`.
Use `--cloud-debug` for private diagnostic logs (may contain filenames).
No raw logs, inventories or credentials should be committed. The delta flag
requests a fresh whole-drive listing, not an incremental change-only audit;
no provider delta token is persisted. A previously completed checkpoint can
still be reused offline as described below. Actual speed depends on drive
size, throttling, scope, server responses and rclone version.

## Reuse older inventory snapshots

```sh
python3 reconcile.py --local /path/to/local-or-archive \
  --cloud-tsv /path/to/old-inventory.tsv --out /path/to/new-report
```

TSV columns: `relative_path` and `logical_size`, or `relative_path` and `cloud_logical_size`. Blank cloud sizes in historical reconciliation reports are skipped. Use `--legacy-headerless` for the original two-column inventory with no header. `--expected-cloud-files N` can enforce a known in-scope count, excluding Personal Vault and Finder metadata. Duplicate paths, malformed rows and unsafe paths cause a hard failure. The snapshot mode reports uncertain one-sided items because its coverage and freshness cannot be verified. Alternatively use `--cloud-json` with a saved rclone `lsjson --recursive --hash` array (add `--files-only` if the listing omitted directories).

To compare today's cloud listing with a historical TSV, add `--baseline-tsv /path/to/old-reconciliation.tsv` to the live audit. The resulting `baseline-delta.tsv` reports new paths, missing paths, size changes, and equal-size (unverified) paths. This is especially useful after migrations: intended moves/deletions must be distinguished from unexpected losses.

## What the report means

- `local_only` / `cloud_only`: path present only on that side of the successfully observed inventory. Not permission to delete or upload.
- `uncertain_*`: a local scan gap or imported snapshot means absence cannot be trusted. When a gap has a known subtree, the uncertainty is isolated to that subtree. A root gap affects all paths.
- `same_size_unverified`: matching relative path and size, **not** a verified content match.
- `hash_match` / `hash_conflict`: available comparable checksums match or differ. The report identifies the hash algorithms.
- `local_placeholder_unverified` / `local_placeholder_only`: a known dataless local path is not proof of locally available file bytes; see `placeholders.tsv`.
- `size_conflict`: logical sizes differ; on macOS some placeholders may report misleading sizes. Investigate before repair.
- `name_collision_or_normalization`: different exact names collapse to the same NFC/casefold key. Never automatically combine them. The separate exact-path classification is retained alongside the collision warning; see `name-variants.tsv`.
- `type_conflict`: a path is a directory on one side and a file on the other.
- `long-paths.tsv`: warning threshold (default 350 UTF-16 code units), plus individual UTF-8 component lengths and local absolute path byte counts (1024-byte warning). OneDrive and OS path limits depend on the full root and backend; this is not a definitive compatibility test.
- `duplicate-candidates.tsv`: same-side groups with same available strongest hash and size. Do not delete from this report, particularly when only QuickXor or a weak hash is available.

The completion marker is written last only for an observed complete live run; it confirms report generation, not equality. Empty inventories are rejected or treated as incomplete unless explicitly allowed.

Raw inventory reports retain names, hashes and IDs. Treat them as private; **never commit them or your rclone configuration**. Open TSVs as text/import explicitly as text, not as spreadsheet formulas.

## Safe recovery

First confirm that a missing or conflicting cloud file is the version you want. Only after a complete live audit, stage one selected cloud file to a **new directory outside every sync root**, ideally on external storage:

```sh
python3 recover.py --audit /path/to/audit --remote onedrive: \
  --path 'folder/example.txt' --staging /path/to/new-staging-directory
```

It downloads only the chosen source, verifies it against the audit's size and provider hash, computes SHA-256, and produces `verified-file` and `receipt.json`. It refuses an existing staging directory, ambiguous names, incomplete/snapshot audits, missing hash evidence, or changed content. It never overwrites your original file or changes OneDrive. Inspect the candidate, back up the conflicting local version, then manually restore it only if appropriate. For local-only files, separately preserve them on the external disk before any resync; do not upload blindly. Re-run the audit after each repair batch.

## Scope and limitations

Version 1.1 and later incorporate methods from recovered historical reconciliation scripts, without publishing their account-specific paths or personal filenames: exact relative path and logical size, fail-closed absence classifications, separate normalization checks, dataless detection, bounded subprocess scanning with shallow fallback/subdivision, strict count validation, historical TSV import, a completion marker, and verified recovery staging. The older TSV format is supported. Live cloud listing and local walk are not simultaneous atomic snapshots; avoid editing files during the run and repeat it before decisions. The drive listing may omit inaccessible items or provider-specific content, version histories, recycle bins or shared items; audit only the intended matching scope. Symbolic links and nonregular objects are never followed, and the top-level Personal Vault and Finder .DS_Store files are excluded from comparison. Vault is deliberately outside the audit scope. On a concurrently changing filesystem, enumeration and placeholder status can race; repeat the audit before decisions. No automatic deletion, folder consolidation, rename, upload, or sync is implemented. This is an independent project, not a Microsoft product.

## Preserve discrepant local data before any sync repair

On a mounted separate filesystem, use the metadata-only audit's normalized
inventories to select every local-only file and local file with a conflicting
cloud size or type. The selection uses the inventory independently of any
later analysis labels.

```sh
python3 preserve_discrepancies.py --audit /path/to/existing-audit \
  --local "$HOME/Library/CloudStorage/OneDrive-Personal" \
  --out /path/to/external-drive/new-preservation-directory --execute
```

Omit `--execute` for a dry run. The program refuses an existing backup
directory, a mismatched local root, backup paths inside the sync root, and a
destination on the same mounted filesystem. It skips audited dataless
placeholders; currently dataless candidates, unsafe symlinks and concurrent
changes are rejected. It cannot guarantee that a cloud provider will never
hydrate a file whose metadata misrepresents its download state.

The program reads only candidate files, copies their data forks to numbered
objects, fsyncs and independently reopens those objects for SHA-256 readback,
and saves the original paths, modes, sizes, timestamps and checksums in
`manifest.jsonl`. The object names are intentionally not the original paths,
to avoid path-length or case-insensitive collisions on the backup volume.
Progress is printed every 100 candidates. On failure or interruption,
preserve all objects and the manifest; no retry overwrites a prior backup.
`backup-summary.json` lists completed, skipped and error counts.

This is **not a complete Mac filesystem backup**: resource forks, ACLs,
extended attributes, empty directories, files added since the inventory,
and any scan gaps are not covered. Do not reset/unlink OneDrive or delete
anything based on this output alone. Preserve metadata with a separate
suitable Mac backup before any destructive changes. Fresh inventories and
independent content verification remain necessary.

## Verify historical missing paths against a separate archive (offline)

If you have already prepared path-level cross-reference reports, the
`verify_recovery_evidence.py` helper reads exact historical missing paths
from a known archive root, computes SHA-256 and supported provider hashes,
and compares them to saved current cloud metadata. It also rechecks the
preserved old consolidated-tree objects from the preservation manifest.
Use `--help` for options; specify `--retained-prefix` to separately count
matching candidates inside a retained cloud folder. All sources are read-only;
choose a new output directory under the audit. QuickXor matches are not
cryptographic content verification, and no exact-path archive match does not
establish loss. No live OneDrive calls or repairs are performed.


## File Provider metadata may arrive lazily (v1.4)

A macOS placeholder directory can report a successful empty enumeration
before the provider populates its descendants. A green sync indicator and
a single walk are not proof of completeness. On macOS, the default is now
up to three independent metadata passes, with 30 seconds between them.
Specify `--local-passes 6 --local-retry-delay 30` for a more thorough retry.
The audit stops early when all saved cloud file paths are observed without
errors, or after three identical local inventories; stable missing paths
remain uncertain. Every completed pass has its own inventory, scan-error
report and receipt, and the final inventory is strictly the last pass,
never a union that could conceal disappeared items. The metadata-only
workflow does not intentionally hydrate content. macOS cloud-only paths
are marked uncertain even for single-pass audits.

To repeat just the local inventory using a previously saved normalized
cloud inventory (without any rclone network requests):

```sh
bash run_onedrive_audit.sh --ssd "/Volumes/ExternalDrive" \
  --saved-audit "/Volumes/ExternalDrive/OneDrive-Reconciliation/Audit-EXAMPLE" \
  --local-passes 6 --local-retry-delay 30
```

The saved audit is checked against its original entry and file counts.
A new report directory preserves the original audit and all new checkpoints.
The cloud inventory is historical, so this is not a fresh live verification
and never authorizes repairs or deletions. Provider metadata enumeration may
still cause network requests from OneDrive itself.

## Targeted retry after a local metadata rescan

When an earlier complete report has many unresolved cloud file paths,
`targeted_rescan.py` plans non-overlapping subtrees based on saved cloud
and local inventories and retries only those scopes. Exact-path package
(.pkgf versus local directory) and Unicode/case candidates are reported
separately, not treated as verified content. For example:

```sh
python3 targeted_rescan.py --audit /path/to/saved-audit \
  --local "$HOME/Library/CloudStorage/OneDrive-Personal" \
  --out /path/to/saved-audit/TargetedRetry-EXAMPLE --passes 3
```

Each pass saves a scoped inventory, per-subtree checkpoints, unobserved
paths and newly observed local-only files. These are **partial inventories**,
not an updated full-drive reconciliation. It performs metadata operations
only, may trigger provider metadata population, and makes no intentional
file-content download or modification. Preserve new local-only files before
any repair and confirm all remaining evidence with a final full audit.

For a narrower follow-up, pass the previous completed targeted report under
the same audit and increase the directory planning depth (up to 12):

```sh
python3 targeted_rescan.py --audit /path/to/saved-audit \
  --local "$HOME/Library/CloudStorage/OneDrive-Personal" \
  --retry-from /path/to/saved-audit/TargetedRetry-EXAMPLE \
  --out /path/to/saved-audit/TargetedRetry-FOLLOWUP --depth 8 --passes 3
```

This retries only the previous final unobserved worklist and uses earlier
directory observations as planning hints. It does not reverify previously
seen paths. Both the previous and new reports must be retained; the original
saved full audit remains the comparison basis.

## Verify package and filename representation candidates

Microsoft OneDrive stores macOS packages as cloud files with an appended
`.pkgf` extension while compatible Macs display their expanded directories.
A directory match alone does not prove content equivalence. The verifier
records local descendant counts, placeholder counts, cloud container
sizes/checksums, and ambiguous or unique normalized path candidates.

```sh
python3 verify_representation.py --audit /path/to/saved-audit \
  --local "$HOME/Library/CloudStorage/OneDrive-Personal" \
  --out /path/to/saved-audit/Representation-EXAMPLE
```

By default this uses saved metadata only. Add `--hydrate-normalized` to
explicitly permit on-demand downloads of unique, same-size normalized
file candidates and check their local data against recorded cloud hashes.
Alternatively `--hash-normalized` reads only audit-resident files which
are still non-dataless. No rename or deletion takes place.

Optional `--remote READ_ONLY_REMOTE: --sample-packages 3` downloads up to
three distinct small package container types to the new external report
folder, verifies size and recorded provider hash, and identifies format
hints without extracting or executing them. A sample checksum match
does not verify the expanded local package. No package format is assumed.
All reports and sample objects are private; do not commit them to Git.

When the audit reused a stored cloud inventory rather than listing the
remote directly, supply `--source-audit /path/to/original-live-audit`
for sampling. The verifier requires the original live audit's remote
to match the selected remote, and its entire normalized cloud inventory
to equal the saved snapshot. A missing or conflicting provenance check
stops the run before downloads or hydration.

## Exact-path verification after targeted retries converge

```sh
python3 verify_remaining.py --audit /path/to/saved-audit \
  --local "$HOME/Library/CloudStorage/OneDrive-Personal" \
  --retry-from /path/to/saved-audit/TargetedRetry-EXAMPLE \
  --out /path/to/saved-audit/ExactVerification-EXAMPLE \
  --source-audit /path/to/original-live-audit --remote READ_ONLY_REMOTE:
```

The exact final unobserved worklist is independently checked against the
original audit. The local probe enumerates directory names one level at a
time, does not follow symlinks, and never reads file contents. If a remote
is supplied, each outstanding cloud file is checked by a read-only stat
request against original size, object ID (if available), and checksum.
Use `--expected-count N` to reject the wrong worklist, or omit the remote
for a local-only check. Per-path receipts, error details, summary, and the
confirmed-cloud/local-unobserved worklist stay in the new audit directory.
No repair, reset, upload, or deletion is authorized by these observations.
