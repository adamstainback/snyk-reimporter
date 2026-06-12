"""Import repos into Snyk from a manifest, concurrently.

Reads snyk_reimport_manifest.json, resolves each entry's org + integration, and
POSTs an import. Results are appended to a CSV log. Supports dry-run, skipping
already-imported targets, and resuming from a prior log.
"""

import argparse
import csv
import json
import logging
import os
import sys
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Set, Tuple

from snyk_client import (
    SnykClient,
    configure_logging,
    normalize_org_name,
    normalize_target_name,
    require_token,
    utc_now_iso,
)

log = logging.getLogger("snyk")

INPUT_FILE = os.getenv("SNYK_IMPORT_INPUT_FILE", "snyk_reimport_manifest.json")
LOG_FILE = os.getenv("SNYK_REPO_LOG_FILE", "repo_import_log.csv")

# Statuses that count as "done" when resuming a prior run.
COMPLETED_STATUSES = {"imported", "skipped - already imported"}


class CsvLogger:
    FIELDNAMES = ["org_name", "org_id", "repo_name", "branch", "status", "timestamp"]

    def __init__(self, path: str):
        self.path = path
        self.lock = threading.Lock()
        self.file_handle = None
        self.writer = None

    def __enter__(self):
        file_exists = os.path.isfile(self.path)
        self.file_handle = open(self.path, "a", newline="", encoding="utf-8")
        self.writer = csv.DictWriter(self.file_handle, fieldnames=self.FIELDNAMES)
        if not file_exists:
            self.writer.writeheader()
            self.file_handle.flush()
        return self

    def write(self, row: dict):
        with self.lock:
            self.writer.writerow(row)
            self.file_handle.flush()

    def __exit__(self, exc_type, exc_val, exc_tb):
        if self.file_handle:
            self.file_handle.close()


def load_manifest(path: str) -> List[Dict]:
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        log.error(f"❌ Input file not found: {path}")
        sys.exit(1)
    except json.JSONDecodeError as e:
        log.error(f"❌ Failed to parse JSON input file: {e}")
        sys.exit(1)

    if not isinstance(data, list):
        log.error("❌ Expected manifest to be a JSON array")
        sys.exit(1)
    return data


def dedupe_manifest_entries(repo_list: List[Dict]) -> List[Dict]:
    deduped = []
    seen: Set[Tuple[str, str, str]] = set()
    for entry in repo_list:
        key = (entry.get("org_name", ""), entry.get("repo_name", ""), entry.get("branch", "main"))
        if key in seen:
            continue
        seen.add(key)
        deduped.append(entry)
    return deduped


def load_completed_keys(path: str) -> Set[Tuple[str, str]]:
    """Read a prior log and return (normalized_org, repo_lower) already done.

    Keyed on org+repo (not branch) so it also matches older logs that predate
    the branch column.
    """
    completed: Set[Tuple[str, str]] = set()
    if not os.path.isfile(path):
        return completed
    with open(path, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if (row.get("status") or "").strip() in COMPLETED_STATUSES:
                completed.add((
                    normalize_org_name(row.get("org_name", "")),
                    (row.get("repo_name") or "").strip().lower(),
                ))
    return completed


def build_work_items(repo_list: List[Dict], client: SnykClient, skip_imported: bool,
                     completed: Set[Tuple[str, str]]) -> List[Dict]:
    org_map = client.get_org_map()
    repo_list = dedupe_manifest_entries(repo_list)
    work_items = []

    for entry in repo_list:
        org_name = entry.get("org_name", "")
        normalized_org = normalize_org_name(org_name)
        repo_name = entry.get("repo_name", "").strip()
        owner = entry.get("owner", "").strip()
        branch = entry.get("branch", "main")
        integration_type = entry.get("integration_type")

        if completed and (normalized_org, repo_name.lower()) in completed:
            log.debug(f"⏭️  Resume: already done {repo_name} in {org_name}")
            continue

        if not integration_type:
            log.warning(f"⚠️ No integration type in manifest for {repo_name} ({org_name}), skipping")
            continue

        org_id = org_map.get(normalized_org)
        if not org_id:
            log.error(f"❌ Org not found: {org_name}")
            continue

        try:
            integration_id = client.get_integration_id(org_id, integration_type)
        except Exception as e:
            log.error(f"❌ Failed to read integrations for {org_name}: {e}")
            continue
        if not integration_id:
            log.error(f"❌ Integration '{integration_type}' not found for org {org_name}")
            continue

        if skip_imported:
            try:
                existing = client.get_existing_target_names(org_id)
            except Exception as e:
                log.error(f"❌ Failed to read targets for {org_name}: {e}")
                continue
            if normalize_target_name(owner, repo_name) in existing:
                work_items.append({
                    "org_name": org_name, "org_id": org_id, "repo_name": repo_name,
                    "owner": owner, "branch": branch, "integration_id": integration_id,
                    "status": "skipped - already imported",
                })
                continue

        work_items.append({
            "org_name": org_name, "org_id": org_id, "repo_name": repo_name,
            "owner": owner, "branch": branch, "integration_id": integration_id,
            "status": "ready",
        })

    return work_items


def process_import(item: Dict, client: SnykClient, dry_run: bool) -> Dict:
    base = {
        "org_name": item["org_name"],
        "org_id": item["org_id"],
        "repo_name": item["repo_name"],
        "branch": item["branch"],
        "timestamp": utc_now_iso(),
    }

    if item["status"] == "skipped - already imported":
        return {**base, "status": item["status"]}
    if dry_run:
        return {**base, "status": "dry-run"}

    try:
        status_code, response_text = client.import_repo(
            org_id=item["org_id"],
            integration_id=item["integration_id"],
            owner=item["owner"],
            repo_name=item["repo_name"],
            branch=item["branch"],
        )
        status = "imported" if status_code == 201 else f"error {status_code}"
        return {**base, "status": status, "response_text": response_text[:500]}
    except Exception as e:
        return {**base, "status": f"exception: {e}"}


def run_imports(repo_list: List[Dict], dry_run: bool, skip_imported: bool,
                workers: int, completed: Set[Tuple[str, str]]) -> int:
    """Run all imports and return the number that errored."""
    client = SnykClient(require_token())
    work_items = build_work_items(repo_list, client, skip_imported, completed)
    log.info(f"🚀 Processing {len(work_items)} repos with {workers} workers")
    error_count = 0

    with CsvLogger(LOG_FILE) as logger:
        with ThreadPoolExecutor(max_workers=workers) as executor:
            futures = [executor.submit(process_import, item, client, dry_run) for item in work_items]

            for future in as_completed(futures):
                result = future.result()
                status = result["status"]
                repo_name = result["repo_name"]
                org_name = result["org_name"]

                if status == "imported":
                    log.info(f"✅ Imported {repo_name} into org {org_name}")
                elif status == "dry-run":
                    log.info(f"⚙️ [Dry-run] Would import: {repo_name} to org {org_name}")
                elif status == "skipped - already imported":
                    log.info(f"⚠️ Skipped, already exists in org {org_name}: {repo_name}")
                else:
                    error_count += 1
                    log.error(f"❌ {repo_name} in org {org_name}: {status}")
                    if "response_text" in result:
                        log.error(f"   Response: {result['response_text']}")

                logger.write({
                    "org_name": result["org_name"],
                    "org_id": result["org_id"],
                    "repo_name": result["repo_name"],
                    "branch": result["branch"],
                    "status": result["status"],
                    "timestamp": result["timestamp"],
                })

    return error_count


def main():
    parser = argparse.ArgumentParser(description="Snyk Repo Importer (concurrent)")
    parser.add_argument("--dry-run", action="store_true",
                        help="Preview imports without making changes")
    parser.add_argument("--skip-imported", action="store_true",
                        help="Skip repos that already exist in Snyk")
    parser.add_argument("--resume", action="store_true",
                        help=f"Skip repos already marked done in {LOG_FILE}")
    parser.add_argument("--workers", type=int, default=12,
                        help="Number of concurrent import workers")
    parser.add_argument("--verbose", action="store_true", help="Verbose logging")
    args = parser.parse_args()

    configure_logging(verbose=args.verbose)

    completed = load_completed_keys(LOG_FILE) if args.resume else set()
    if args.resume:
        log.info(f"⏩ Resume: {len(completed)} repos already completed in {LOG_FILE}")

    repo_list = load_manifest(INPUT_FILE)
    errors = run_imports(repo_list, args.dry_run, args.skip_imported, args.workers, completed)

    if errors:
        log.error(f"⚠️  Completed with {errors} failed import(s).")
        sys.exit(1)


if __name__ == "__main__":
    main()
