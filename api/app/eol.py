"""End-of-life check for runtimes, from a small static table (vendor lifecycle pages, checked 2026-11-22).

Rule: a runtime whose last free security update has passed is "end of life"; one not on the table is unknown, never "supported".
Replace the table with the endoflife.date API if it should stay current without a code change.
"""
# name -> versions with no free public security updates any more. Java LTS: 8 (Temurin to 2030), 11, 17, 21, 25 are still supported.
EOL = {
    "Java": {"1", "2", "3", "4", "5", "6", "7", "9", "10", "12", "13", "14", "15", "16", "18", "19", "20", "22", "23", "24"},
    "Node.js": {"10", "12", "14", "16", "18", "20"},
    "Python": {"2.7", "3.5", "3.6", "3.7", "3.8", "3.9", "3.10"},
    ".NET": {"5.0", "6.0", "7.0"},
}
KNOWN = {"Java": {"8", "11", "17", "21", "25"}, "Node.js": {"22", "24"}, "Python": {"3.11", "3.12", "3.13", "3.14"}, ".NET": {"8.0", "9.0", "10.0"}}


def runtime_status(name: str, version: str) -> str:
    """'end_of_life' | 'supported' | 'unknown'."""
    key = ".".join(version.split(".")[: 2 if name in ("Python", ".NET") else 1])
    if key in EOL.get(name, ()):
        return "end_of_life"
    return "supported" if key in KNOWN.get(name, ()) else "unknown"
