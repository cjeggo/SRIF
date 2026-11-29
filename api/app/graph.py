"""Path tree for the relationship graph. Pure functions so the colour rules are testable without a database."""

# Rank decides rollup: red > yellow > grey (not assessed) > green. Grey outranks green because
# missing evidence is never "safe" (same rule as the CVE correlator).
RANK = {"green": 0, "grey": 1, "yellow": 2, "red": 3}
LEVEL_COLOUR = {"critical": "red", "high": "red", "medium": "yellow", "low": "green", "informational": "green"}


def worse(a: str, b: str) -> str:
    return a if RANK[a] >= RANK[b] else b


def repo_colour(severities: list[str], has_observations: bool) -> str:
    """severities: one entry per open finding ('' when we could not rate it)."""
    if severities:
        return max((LEVEL_COLOUR.get(s.lower(), "grey") for s in severities), key=RANK.get)
    return "green" if has_observations else "grey"


def build_tree(repos: dict[str, dict], app_risk: dict[str, str], root_name: str = "", hoist: bool = True) -> dict:
    """repos: path -> {colour, counts, application}. app_risk: path -> colour from the application's risk register.

    Every path segment becomes a node; a node's colour is the worst of its own and its children's.
    """
    root = {"name": "", "path": "", "type": "group", "colour": "grey", "counts": {}, "application": None, "children": {}, "repos": []}
    for path, info in repos.items():
        n = root
        for i, seg in enumerate(path.strip("/").split("/")):
            p = "/".join(path.strip("/").split("/")[: i + 1])
            n = n["children"].setdefault(seg, {"name": seg, "path": p, "type": "group", "colour": "grey", "counts": {}, "application": None, "children": {}, "repos": []})
        n.update(type="repository", colour=info["colour"], counts=info["counts"], application=info.get("application"), repos=[info.get("repo", path)])
    for p, c in app_risk.items():  # an application's risk rating applies to the node its path points at
        n = root
        for seg in p.strip("/").split("/"):
            n = n["children"].get(seg)
            if n is None:
                break
        else:
            n["risk_colour"] = c

    def finish(n: dict) -> dict:
        kids = [finish(c) for c in sorted(n["children"].values(), key=lambda c: c["name"])]
        own = worse(n["colour"], n.get("risk_colour", "green")) if n["type"] == "repository" or "risk_colour" in n else None
        cols = [k["colour"] for k in kids] + ([own] if own else [])
        counts: dict[str, int] = dict(n["counts"])
        for k in kids:
            for key, v in k["counts"].items():
                counts[key] = counts.get(key, 0) + v
        n.update(children=kids, counts=counts, repos=n["repos"] + [r for k in kids for r in k["repos"]])  # real repo paths beneath, for the findings list
        if cols:
            n["colour"] = max(cols, key=RANK.get)
        return n

    tree = finish(root)
    if hoist and len(tree["children"]) == 1:  # one top-level group (e.g. my-org) is the root itself
        return tree["children"][0]
    tree["name"] = root_name or "All applications"
    return tree
