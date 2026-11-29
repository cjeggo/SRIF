"""Maven Central POM fetch (cached). Used to resolve versions managed by public parents/BOMs."""
from functools import lru_cache

import httpx

CENTRAL = "https://repo1.maven.org/maven2"


@lru_cache(maxsize=512)
def central_pom(group: str, artifact: str, version: str) -> str | None:
    if not (group and artifact and version) or "${" in group + artifact + version:
        return None
    url = f"{CENTRAL}/{group.replace('.', '/')}/{artifact}/{version}/{artifact}-{version}.pom"
    try:
        r = httpx.get(url, timeout=20)
    except httpx.HTTPError:
        return None
    return r.text if r.status_code == 200 else None
