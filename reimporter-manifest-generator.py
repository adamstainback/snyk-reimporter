"""Generate a Snyk reimport manifest (read-only discovery).

Walks the orgs this token can access, reads their targets + projects, filters to
API-importable origins, and writes a manifest JSON consumed by snyk-importer.py.
Makes no changes to Snyk.
"""

import argparse
import json
import logging
import os
import sys

from snyk_client import SnykClient, configure_logging, require_token, utc_now_iso

log = logging.getLogger("snyk")

OUTPUT_FILE = os.getenv("SNYK_REIMPORT_OUTPUT_FILE", "snyk_reimport_manifest.json")

# Origins that can actually be re-imported through the API (vs CLI/API uploads).
VALID_INTEGRATIONS = {
    "github", "github-cr", "github-enterprise", "github-cloud-app",
    "gitlab", "gitlab-cr",
    "bitbucket-cloud", "bitbucket-connect-app", "bitbucket-server",
    "azure-repos",
    "acr", "ecr", "gcr", "docker-hub",
    "nexus-cr", "quay-cr", "harbor-cr", "artifactory-cr", "digitalocean-cr",
}


def build_manifest(client, orgs):
    """Return (manifest_entries, failed_org_count)."""
    manifest = []
    failures = 0

    for org in orgs:
        org_id = org["id"]
        org_name = org["name"]
        log.info(f"📂 Processing org: {org_name}")

        try:
            targets = client.get_targets_map(org_id)
            projects = client.get_projects(org_id)
        except Exception as e:
            failures += 1
            log.error(f"  ❌ Failed to read org {org_name}: {e}")
            continue

        seen = set()
        count_added = 0
        skipped_origins = {}

        for p in projects:
            tid = p["target_id"]
            if tid not in targets:
                continue  # orphaned project

            repo_display = targets[tid]
            branch = p["branch"] or "main"
            origin = p["origin"] or "unknown"

            if origin not in VALID_INTEGRATIONS:
                skipped_origins[origin] = skipped_origins.get(origin, 0) + 1
                log.debug(f"⚠️  Skipping {origin} project: {repo_display} ({branch})")
                continue

            if "/" in repo_display:
                owner, repo_name = repo_display.split("/", 1)
            else:
                owner, repo_name = "unknown", repo_display

            key = f"{org_name}:{repo_display}:{branch}"
            if key in seen:
                continue
            seen.add(key)

            manifest.append({
                "org_name": org_name,
                "owner": owner,
                "repo_name": repo_name,
                "branch": branch,
                "integration_type": origin,
            })
            count_added += 1

        log.info(f"  ✅ Added {count_added} repos for {org_name}")
        if skipped_origins:
            log.info(f"  ⚠️ Skipped unsupported origins: {skipped_origins}")

    return manifest, failures


def main():
    parser = argparse.ArgumentParser(
        description="Snyk Reimport Manifest Generator (read-only)"
    )
    parser.add_argument("--org", type=str,
                        help="Generate manifest for a specific org name (case-insensitive)")
    parser.add_argument("--verbose", action="store_true",
                        help="Log each skipped (unsupported-origin) project")
    args = parser.parse_args()

    configure_logging(verbose=args.verbose)
    client = SnykClient(require_token())

    group_id = os.getenv("SNYK_GROUP_ID")
    try:
        if group_id:
            log.info(f"🔒 Restricting to Snyk Group ID: {group_id}")
            orgs = client.get_orgs_for_group(group_id)
        else:
            log.warning("⚠️  No SNYK_GROUP_ID set; fetching orgs from ALL groups this token can access.")
            log.warning("   → set SNYK_GROUP_ID=<your-group-id> to limit scope.")
            orgs = client.get_all_orgs()
    except Exception as e:
        log.error(f"❌ Failed to fetch orgs: {e}")
        sys.exit(1)

    if args.org:
        orgs = [o for o in orgs if o["name"].lower() == args.org.lower()]
        if not orgs:
            log.error(f"❌ Org '{args.org}' not found for this token/group.")
            sys.exit(1)
        log.info(f"📦 Generating manifest for org: {args.org}")
    else:
        log.info(f"🔍 Found {len(orgs)} orgs to process.\n")

    manifest, failures = build_manifest(client, orgs)

    log.info(f"\n💾 Writing {len(manifest)} entries to {OUTPUT_FILE}")
    with open(OUTPUT_FILE, "w") as f:
        json.dump(manifest, f, indent=2)
    log.info(f"🕒 Completed at {utc_now_iso()}")

    if failures:
        log.error(f"⚠️  {failures} org(s) failed to process; manifest may be incomplete.")
        sys.exit(1)


if __name__ == "__main__":
    main()
