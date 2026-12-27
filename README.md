# OneDrive Reconcile

Independent, read-only comparison of a local OneDrive folder and the online drive. A green sync indicator is not proof that the two file inventories agree.

## Quick start (macOS)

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

Start with metadata only. This reads local directory entries and logical sizes, not file contents, and fetches online metadata through rclone. It does not intentionally hydrate files. Review `summary.json`, `discrepancies.tsv`, `long-paths.tsv`, `scan-errors.json`, and `ignored.json`. A return code of 2 means unresolved differences or incomplete verification, not necessarily a crash. A return code of 1 means execution failed. Only 0 means there were no discrepancies or unverified entries in that run's observed scope.

For a second, stronger pass, add `--hash-local` and choose a new output directory. This reads every accessible local file and may **download online-only placeholders**, consume substantial disk space, bandwidth and time. Do not use it indiscriminately on a large Files On-Demand tree. The tool compares available SHA-256, SHA-1, MD5 and QuickXor hashes. QuickXor, MD5 and SHA-1 are weaker than SHA-256 and do not prove cryptographic identity; verify SHA-256 independently before destructive decisions.

## Reuse older inventory snapshots

```sh
python3 reconcile.py --local /path/to/local-or-archive \
  --cloud-tsv /path/to/old-inventory.tsv --out /path/to/new-report
```

TSV columns: `relative_path` and `logical_size`, or `relative_path` and `cloud_logical_size`. Blank cloud sizes in historical reconciliation reports are skipped. The snapshot mode reports uncertain one-sided items because its coverage and freshness cannot be verified. Alternatively use `--cloud-json` with a saved rclone `lsjson --recursive --hash` array (add `--files-only` if the listing omitted directories).

## What the report means

- `local_only` / `cloud_only`: path present only on that side of the successfully observed inventory. Not permission to delete or upload.
- `uncertain_*`: scan failures, skipped nonregular objects, or imported snapshot mean absence cannot be trusted.
- `same_size_unverified`: matching relative path and size, **not** a verified content match.
- `hash_match` / `hash_conflict`: available comparable checksums match or differ. The report identifies the hash algorithms.
- `size_conflict`: logical sizes differ; on macOS some placeholders may report misleading sizes. Investigate before repair.
- `name_collision_or_normalization`: different exact names collapse to the same NFC/casefold key. Never automatically combine them.
- `type_conflict`: a path is a directory on one side and a file on the other.
- `long-paths.tsv`: warning threshold (default 350 UTF-16 code units), plus individual UTF-8 component lengths. OneDrive and OS path limits depend on the full root and backend; this is not a definitive compatibility test.
- `duplicate-candidates.tsv`: same-side groups with same available strongest hash and size. Do not delete from this report, particularly when only QuickXor or a weak hash is available.

Raw inventory reports retain names, hashes and IDs. Treat them as private; **never commit them or your rclone configuration**. Open TSVs as text/import explicitly as text, not as spreadsheet formulas.

## Safe recovery

First confirm that a missing or conflicting cloud file is the version you want. Only after a complete live audit, stage one selected cloud file to a **new directory outside every sync root**, ideally on external storage:

```sh
python3 recover.py --audit /path/to/audit --remote onedrive: \
  --path 'folder/example.txt' --staging /path/to/new-staging-directory
```

It downloads only the chosen source, verifies it against the audit's size and provider hash, computes SHA-256, and produces `verified-file` and `receipt.json`. It refuses an existing staging directory, ambiguous names, incomplete/snapshot audits, missing hash evidence, or changed content. It never overwrites your original file or changes OneDrive. Inspect the candidate, back up the conflicting local version, then manually restore it only if appropriate. For local-only files, separately preserve them on the external disk before any resync; do not upload blindly. Re-run the audit after each repair batch.

## Scope and limitations

The algorithm is based on earlier read-only reconciliation workflows: exact relative path and logical size, fail-closed absence classifications, separate normalization checks, and verified recovery staging. The older TSV format is supported. Live cloud listing and local walk are not simultaneous atomic snapshots; avoid editing files during the run and repeat it before decisions. The drive listing may omit inaccessible items or provider-specific content, version histories, recycle bins or shared items; audit only the intended matching scope. Symbolic links and nonregular objects are never followed, and Finder .DS_Store is excluded. No automatic deletion, folder consolidation, rename, upload, or sync is implemented. This is an independent project, not a Microsoft product.
