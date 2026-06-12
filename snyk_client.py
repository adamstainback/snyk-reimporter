"""Shared Snyk API client for the reimporter scripts.

Centralizes auth, pagination, retry/backoff, and timeouts so the manifest
generator and the importer don't each reimplement the same HTTP plumbing.
"""

import logging
import os
import sys
import threading
from datetime import datetime, timezone
from typing import Dict, Iterator, List, Optional, Set, Tuple

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

log = logging.getLogger("snyk")

DEFAULT_API_BASE = "https://api.snyk.io"
ORG_API_VERSION = "2024-10-14"
TARGET_API_VERSION = "2024-10-15"
PROJECT_API_VERSION = "2024-10-14"
REQUEST_TIMEOUT = 60  # seconds


# === Shared helpers ===

def require_token() -> str:
    """Read SNYK_TOKEN or exit with a clear message."""
    token = os.getenv("SNYK_TOKEN")
    if not token:
        log.error("❌ Missing required environment variable: SNYK_TOKEN")
        sys.exit(1)
    return token


def configure_logging(verbose: bool = False, quiet: bool = False) -> None:
    """Route output through the logging module while keeping the plain look."""
    level = logging.WARNING if quiet else logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(level=level, format="%(message)s")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def normalize_org_name(name: str) -> str:
    return name.strip().lower()


def normalize_target_name(owner: str, repo_name: str) -> str:
    return f"{owner.strip()}/{repo_name.strip()}".lower()


# === Client ===

class SnykClient:
    """Thin Snyk REST/V1 client with retries, timeouts, and per-org caches.

    Caches are guarded by locks so the importer can share one client across its
    worker threads.
    """

    def __init__(self, token: str, api_base: Optional[str] = None):
        self.api_base = (api_base or os.getenv("SNYK_API_BASE", DEFAULT_API_BASE)).rstrip("/")
        self.v1_base = f"{self.api_base}/v1"
        self.session = self._build_session(token)

        self._org_map_cache: Optional[Dict[str, str]] = None
        self._integration_cache: Dict[Tuple[str, str], Optional[str]] = {}
        self._targets_cache: Dict[str, List[dict]] = {}

        self._integration_lock = threading.Lock()
        self._targets_lock = threading.Lock()
        self._org_map_lock = threading.Lock()

    @staticmethod
    def _build_session(token: str) -> requests.Session:
        session = requests.Session()
        session.headers.update({"Authorization": f"token {token}"})
        # Retry on rate limits (429) and transient 5xx, honoring Retry-After.
        retry = Retry(
            total=5,
            backoff_factor=0.5,
            status_forcelist=(429, 500, 502, 503, 504),
            allowed_methods=frozenset({"GET", "POST"}),
            respect_retry_after_header=True,
            raise_on_status=False,
        )
        adapter = HTTPAdapter(max_retries=retry, pool_connections=100, pool_maxsize=100)
        session.mount("https://", adapter)
        session.mount("http://", adapter)
        return session

    # --- low-level ---

    def _get(self, url: str) -> requests.Response:
        response = self.session.get(url, timeout=REQUEST_TIMEOUT)
        response.raise_for_status()
        return response

    def _post(self, url: str, json_payload: dict) -> requests.Response:
        return self.session.post(
            url,
            headers={"Content-Type": "application/json"},
            json=json_payload,
            timeout=REQUEST_TIMEOUT,
        )

    def _normalize_next(self, next_url: Optional[str]) -> Optional[str]:
        if not next_url:
            return None
        if next_url.startswith("/"):
            return f"{self.api_base}{next_url}"
        return next_url

    def _paginate(self, url: str) -> Iterator[dict]:
        """Yield every `data` item across all pages of a REST collection."""
        while url:
            data = self._get(url).json()
            for item in data.get("data", []):
                yield item
            url = self._normalize_next(data.get("links", {}).get("next"))

    # --- orgs ---

    def get_all_orgs(self) -> List[Dict[str, str]]:
        """All orgs accessible to this token (across every group)."""
        url = f"{self.api_base}/rest/orgs?version={ORG_API_VERSION}&limit=100"
        return [
            {"id": o["id"], "name": o["attributes"]["name"]}
            for o in self._paginate(url)
        ]

    def get_orgs_for_group(self, group_id: str) -> List[Dict[str, str]]:
        """All orgs within a specific group (scoped, recommended)."""
        url = f"{self.api_base}/rest/groups/{group_id}/orgs?version={ORG_API_VERSION}&limit=100"
        # Probe the first page so a bad group ID gives a friendly error.
        first = self.session.get(url, timeout=REQUEST_TIMEOUT)
        if first.status_code == 404:
            log.error(f"❌ Invalid or inaccessible group ID: {group_id}")
            sys.exit(1)
        first.raise_for_status()

        orgs: List[Dict[str, str]] = []
        data = first.json()
        for o in data.get("data", []):
            orgs.append({"id": o["id"], "name": o["attributes"]["name"]})
        next_url = self._normalize_next(data.get("links", {}).get("next"))
        if next_url:
            orgs += [
                {"id": o["id"], "name": o["attributes"]["name"]}
                for o in self._paginate(next_url)
            ]
        return orgs

    def get_org_map(self) -> Dict[str, str]:
        """{normalized_org_name: org_id}, cached."""
        with self._org_map_lock:
            if self._org_map_cache is not None:
                return self._org_map_cache
        org_map = {normalize_org_name(o["name"]): o["id"] for o in self.get_all_orgs()}
        with self._org_map_lock:
            self._org_map_cache = org_map
        return org_map

    # --- targets ---

    def _fetch_targets(self, org_id: str) -> List[dict]:
        with self._targets_lock:
            if org_id in self._targets_cache:
                return self._targets_cache[org_id]
        url = (
            f"{self.api_base}/rest/orgs/{org_id}/targets"
            f"?version={TARGET_API_VERSION}&exclude_empty=false"
        )
        targets = list(self._paginate(url))
        with self._targets_lock:
            self._targets_cache[org_id] = targets
        return targets

    def get_targets_map(self, org_id: str) -> Dict[str, str]:
        """{target_id: display_name} — used to resolve a project's repo."""
        return {
            t["id"]: t["attributes"].get("display_name", "")
            for t in self._fetch_targets(org_id)
        }

    def get_existing_target_names(self, org_id: str) -> Set[str]:
        """Normalized `owner/repo` names already imported into the org."""
        return {
            t["attributes"]["display_name"].strip().lower()
            for t in self._fetch_targets(org_id)
        }

    # --- projects ---

    def get_projects(self, org_id: str) -> List[Dict[str, str]]:
        """Repo-level projects with their branch + origin."""
        url = f"{self.api_base}/rest/orgs/{org_id}/projects?version={PROJECT_API_VERSION}&limit=100"
        projects = []
        for p in self._paginate(url):
            attrs = p.get("attributes", {})
            target_id = p.get("relationships", {}).get("target", {}).get("data", {}).get("id")
            if not target_id:
                continue
            projects.append({
                "target_id": target_id,
                "branch": attrs.get("target_reference", ""),
                "origin": attrs.get("origin", "unknown"),
            })
        return projects

    # --- integrations / import ---

    def get_integration_id(self, org_id: str, integration_type: str) -> Optional[str]:
        cache_key = (org_id, integration_type)
        with self._integration_lock:
            if cache_key in self._integration_cache:
                return self._integration_cache[cache_key]

        data = self._get(f"{self.v1_base}/org/{org_id}/integrations").json()
        value = data.get(integration_type)
        integration_id = value.get("id") if isinstance(value, dict) else value

        with self._integration_lock:
            self._integration_cache[cache_key] = integration_id
        return integration_id

    def import_repo(self, org_id: str, integration_id: str, owner: str,
                    repo_name: str, branch: str) -> Tuple[int, str]:
        response = self._post(
            f"{self.v1_base}/org/{org_id}/integrations/{integration_id}/import",
            {"target": {"owner": owner, "name": repo_name, "branch": branch}},
        )
        return response.status_code, response.text
