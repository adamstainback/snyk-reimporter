# snyk-reimporter

Two small scripts for bulk-importing repos into [Snyk](https://snyk.io) across many
organizations. Step one generates a manifest of every API-importable repo Snyk
already knows about; step two re-imports them concurrently.

This is handy for re-triggering imports after an integration change, refreshing
a large set of orgs, or seeding a fresh group.

## How it works

```
reimporter-manifest-generator.py  ──>  snyk_reimport_manifest.json  ──>  snyk-importer.py
        (read-only discovery)               (the manifest)              (concurrent import)
```

1. **`reimporter-manifest-generator.py`** walks the orgs your token can access,
   reads their targets + projects, filters to API-importable origins (GitHub,
   GitLab, Bitbucket, Azure Repos, container registries, etc.), and writes a
   manifest. It makes **no changes** — pure discovery.
2. **`snyk-importer.py`** reads that manifest and POSTs an import for each entry,
   in parallel, logging every result to a CSV.

## Setup

```bash
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt

export SNYK_TOKEN="<your-snyk-api-token>"
```

## Usage

### 1. Generate the manifest

```bash
# Scope to a single Snyk group (recommended)
export SNYK_GROUP_ID="<your-group-id>"
python reimporter-manifest-generator.py

# Or limit to one org by name (case-insensitive)
python reimporter-manifest-generator.py --org "My Org Name"

# Show every skipped (unsupported-origin) project
python reimporter-manifest-generator.py --verbose
```

> ⚠️ Without `SNYK_GROUP_ID` the generator processes **every org the token can
> see across all groups**. Set the group ID to keep scope contained.

This writes `snyk_reimport_manifest.json`. See
[`snyk_reimport_manifest.example.json`](snyk_reimport_manifest.example.json)
for the schema.

### 2. Run the import

```bash
# Preview without making changes
python snyk-importer.py --dry-run

# Skip repos already imported into the target org
python snyk-importer.py --skip-imported

# Resume an interrupted run — skips repos already marked done in the log
python snyk-importer.py --resume

# Tune concurrency (default 12)
python snyk-importer.py --workers 20
```

Imports retry automatically on rate limits (429) and transient 5xx errors with
exponential backoff. The script exits non-zero if any import fails, so it's safe
to wire into automation.

Results are appended to `repo_import_log.csv`
(`org_name, org_id, repo_name, status, timestamp`).

## Environment variables

| Variable | Used by | Default | Purpose |
|---|---|---|---|
| `SNYK_TOKEN` | both | — (required) | Snyk API token |
| `SNYK_API_BASE` | both | `https://api.snyk.io` | API base — set for EU/AU tenants (`api.eu.snyk.io`, `api.au.snyk.io`) |
| `SNYK_GROUP_ID` | generator | — | Restrict discovery to one group |
| `SNYK_REIMPORT_OUTPUT_FILE` | generator | `snyk_reimport_manifest.json` | Manifest output path |
| `SNYK_IMPORT_INPUT_FILE` | importer | `snyk_reimport_manifest.json` | Manifest input path |
| `SNYK_REPO_LOG_FILE` | importer | `repo_import_log.csv` | Import log path |

## Notes

- The generator only emits **API-importable origins**. Projects imported via the
  CLI or other non-API origins are skipped (counted, or listed with `--verbose`).
- The generated manifest and the import log contain your real org/repo names and
  IDs — both are gitignored and should not be committed.
