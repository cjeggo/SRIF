"""Compute provider client: SRIF's side of the executor HTTP contract (see executor.py for the contract).

The contract is the provider abstraction (MVP Phase 2, spec 5.6): a Proxmox VM running the SRIF executor today, any other
implementation of the same endpoints later. SRIF holds no Docker socket and no hypervisor credentials.
"""
import httpx

from . import config


class ProviderError(Exception):
    pass


class Executor:
    def __init__(self, url: str = "", token: str = ""):
        url, token = url or config.get("executor.url"), token or config.get("executor.token")
        if not url or not token:
            raise ProviderError("Executor is not configured (Admin > Settings > Dynamic assessment).")
        self.c = httpx.Client(base_url=url.rstrip("/"), headers={"Authorization": f"Bearer {token}"}, timeout=60)

    def _call(self, method: str, path: str, **kw) -> dict:
        try:
            r = self.c.request(method, path, **kw)
        except httpx.HTTPError as e:
            raise ProviderError(f"Executor unreachable: {e}")
        if r.status_code >= 400:
            raise ProviderError(f"Executor refused {method} {path} ({r.status_code}): {r.text[:1500]}")
        return r.json()

    def provision(self, plan: dict, label: str, registries: list[str], base_images: list[str], credentials: list[dict] | None = None, product: str = "") -> dict:
        """product: whose build cache the sandbox may share. credentials: registry logins in scope for this product (name, kind, host, purpose, username, token). Held by the executor in memory for this sandbox only."""
        return self._call("POST", "/environments", json={"plan": plan, "label": label, "registries": registries, "base_images": base_images, "credentials": credentials or [], "product": product})

    def revise(self, env_id: str, plan: dict) -> dict:
        """The next attempt of a run in the same sandbox: a new plan, sources to be uploaded again; what did not change is not rebuilt or restarted."""
        return self._call("POST", f"/environments/{env_id}/revise", json={"plan": plan}, timeout=300)

    def upload(self, env_id: str, archive_path: str) -> dict:
        with open(archive_path, "rb") as fh:
            return self._call("PUT", f"/environments/{env_id}/source", content=fh, headers={"Content-Type": "application/gzip"}, timeout=600)

    def upload_sibling(self, env_id: str, name: str, archive_path: str) -> dict:
        with open(archive_path, "rb") as fh:
            return self._call("PUT", f"/environments/{env_id}/source/{name}", content=fh, headers={"Content-Type": "application/gzip"}, timeout=600)

    def upload_support(self, env_id: str, archive_path: str) -> dict:
        with open(archive_path, "rb") as fh:
            return self._call("PUT", f"/environments/{env_id}/support", content=fh, headers={"Content-Type": "application/gzip"}, timeout=600)

    def start(self, env_id: str, step: str) -> dict:
        return self._call("POST", f"/environments/{env_id}/steps/{step}")

    def status(self, env_id: str) -> dict:
        return self._call("GET", f"/environments/{env_id}")

    def artifacts(self, env_id: str) -> dict:
        return self._call("GET", f"/environments/{env_id}/artifacts")

    def destroy(self, env_id: str) -> dict:
        return self._call("DELETE", f"/environments/{env_id}", timeout=360)

    def registry_check(self, url: str, username: str, token: str, images: bool) -> dict:
        return self._call("POST", "/registry-check", json={"url": url, "username": username, "token": token, "images": images})

    # ---- Strix: targeted exploitability test ----
    def strix_create(self, label: str, llm_env: dict, scan_mode: str, max_budget: float, timeout_minutes: int, base_images: list[str], registries: list[str] | None = None,
                    environment_id: str = "", target_url: str = "", target_urls: list[str] | None = None, live_target: str = "", max_conns: int = 0) -> dict:
        """registries: the one host (its model provider) this run's own container may reach through the egress proxy; nothing when the provider needs no egress (e.g. local)."""
        return self._call("POST", "/strix-runs", json={"label": label, "llm_env": llm_env, "scan_mode": scan_mode, "max_budget": max_budget,
                                                        "timeout_minutes": timeout_minutes, "base_images": base_images, "registries": registries or [],
                                                        "environment_id": environment_id, "target_url": target_url,
                                                        "blackbox": bool(target_urls), "target_urls": target_urls or [], "live_target": live_target, "max_conns": max_conns})

    def reach_check(self, url: str) -> dict:
        """Is a live pentest target reachable over the internet from the execution VM? {ok, host, addr, reason}."""
        return self._call("POST", "/reach-check", json={"url": url}, timeout=30)

    def strix_upload(self, run_id: str, archive_path: str) -> dict:
        with open(archive_path, "rb") as fh:
            return self._call("PUT", f"/strix-runs/{run_id}/source", content=fh, headers={"Content-Type": "application/gzip"}, timeout=600)

    def strix_start(self, run_id: str, instruction: str) -> dict:
        return self._call("POST", f"/strix-runs/{run_id}/start", json={"instruction": instruction})

    def strix_status(self, run_id: str) -> dict:
        return self._call("GET", f"/strix-runs/{run_id}")

    def strix_report(self, run_id: str) -> dict:
        return self._call("GET", f"/strix-runs/{run_id}/report", timeout=60)

    def strix_destroy(self, run_id: str) -> dict:
        return self._call("DELETE", f"/strix-runs/{run_id}", timeout=120)
