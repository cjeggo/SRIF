"""Test identities for the attacker, taken only from what the team's own supporting repositories define: a Keycloak realm export (users with a plain-text password, clients). Nothing is
invented and nothing real is reachable: the sandbox is isolated and thrown away. Placeholders (${...}) and masked values are skipped, so a template yields no credential."""
import json
import os
import re

MAX_BYTES = 2_000_000
LIMIT = 6  # users and clients per realm: enough to cross roles and tenants, not a dump


PH = "@@PH@@"  # where a ${...} placeholder stood: the file is a template, and a value made of one is not a credential


def literal(v) -> bool:
    return isinstance(v, str) and bool(v) and PH not in v and "${" not in v and set(v) != {"*"} and not v.startswith("$")


def realm_of(doc) -> dict | None:
    if not (isinstance(doc, dict) and isinstance(doc.get("realm"), str) and (isinstance(doc.get("users"), list) or isinstance(doc.get("clients"), list))):
        return None
    users = []
    for u in doc.get("users") or []:
        if not (isinstance(u, dict) and literal(u.get("username")) and u.get("enabled", True)):
            continue
        pw = next((c.get("value") for c in u.get("credentials") or [] if isinstance(c, dict) and c.get("type") == "password" and literal(c.get("value"))), "")
        users.append({"username": u["username"], "password": pw, "roles": [r for r in (u.get("realmRoles") or []) if isinstance(r, str)][:6], "temporary": any(c.get("temporary") for c in u.get("credentials") or [] if isinstance(c, dict))})
    clients = [{"client_id": c["clientId"], "public": bool(c.get("publicClient")), "secret": c.get("secret") if literal(c.get("secret")) else "", "password_grant": bool(c.get("directAccessGrantsEnabled")),
                "service_account": bool(c.get("serviceAccountsEnabled"))}
               for c in doc.get("clients") or [] if isinstance(c, dict) and literal(c.get("clientId")) and c.get("enabled", True) and not c["clientId"].endswith(("-realm", "broker", "account", "account-console", "admin-cli", "security-admin-console", "realm-management"))]
    if not users and not clients:
        return None
    return {"realm": doc["realm"], "users": users[:LIMIT], "clients": clients[:LIMIT]}


def find(support_root: str) -> list[dict]:
    """Every realm export in the supporting repositories (any .json file that looks like one), with the file it came from."""
    out = []
    for dp, dn, fs in os.walk(support_root or "."):
        dn[:] = [d for d in dn if d != ".git"]
        for f in sorted(fs):
            path = os.path.join(dp, f)
            if not f.endswith((".json", ".json.template")) or os.path.islink(path) or os.path.getsize(path) > MAX_BYTES:
                continue
            try:
                with open(path, errors="replace") as fh:
                    raw = fh.read()
                try:
                    doc = json.loads(re.sub(r"\$\{[^}]*\}", PH, raw))  # a placeholder inside a string
                except ValueError:
                    doc = json.loads(re.sub(r"\$\{[^}]*\}", f'"{PH}"', raw))  # a placeholder standing alone as a value
                r = realm_of(doc)
            except (ValueError, OSError):
                continue
            if r:
                out.append({**r, "source": os.path.relpath(path, support_root)})
    return out[:6]


def text(realms: list[dict], host: str = "keycloak", port: int = 8080) -> str:
    """The accounts paragraph of the attacker's brief; empty when the team's files define none."""
    parts = []
    for r in realms:
        lines = [f"Identity provider (from the team's own local setup, {r['source']}): realm '{r['realm']}', token endpoint http://{host}:{port}/realms/{r['realm']}/protocol/openid-connect/token (the start-up script decides which realms are loaded: a 404 means this one is not)"]
        for c in r["clients"]:
            lines.append(f"- client '{c['client_id']}'" + (", public" if c["public"] else "") + (f", secret '{c['secret']}'" if c["secret"] else "") + (", password grant allowed" if c["password_grant"] else "") + (", service account" if c["service_account"] else ""))
        for u in r["users"]:
            lines.append(f"- user '{u['username']}'" + (f", password '{u['password']}'" if u["password"] else ", password not in the file") + (f", roles {', '.join(u['roles'])}" if u["roles"] else "") + (" (temporary password)" if u["temporary"] else ""))
        parts.append("\n".join(lines))
    return "\n".join(parts)


def summary(realms: list[dict]) -> str:
    """For the log: names only, never a password."""
    return "; ".join(f"realm {r['realm']}: {len(r['users'])} user(s) ({', '.join(u['username'] for u in r['users'])}), {len(r['clients'])} client(s)" for r in realms)


HELD: dict[int, tuple[str, list]] = {}  # run id -> (the brief's accounts text, [(user, password)]): in memory only, for the life of the run; never in the run's config, log or evidence
WITHHELD = "[sandbox password withheld]"


def pairs(realms: list[dict]) -> list[tuple[str, str]]:
    return [(u["username"], u["password"]) for r in realms for u in r["users"] if u["password"]] + [("client " + c["client_id"], c["secret"]) for r in realms for c in r["clients"] if c["secret"]]


def mask(text: str, held: list[tuple[str, str]]) -> str:
    """What is kept of the run (brief, Strix's reports and log, findings) with the sandbox passwords taken out: wherever a password is written as one (password=..., "password": "...") and,
    if it is not also a user name, wherever it appears. Best effort: a password written some other way, next to its own user name, can survive in Strix's prose."""
    names = {u for u, _ in held}
    for _, pw in held:
        text = re.sub(r"(?i)(pass(?:word|wd)?\W{0,12})" + re.escape(pw), r"\1" + WITHHELD, text)
        if pw not in names:
            text = text.replace(pw, WITHHELD)
    return text
