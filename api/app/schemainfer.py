"""Infer a database schema from application source when the repository ships no schema script (proof of concept, 2026-12-18, nothing in the build pipeline uses it yet).

Why: a sandbox needs a working database, and some legacy applications keep their schema only in the code that maps to it. This reads JPA / Hibernate annotations (the most common
ORM metadata in Java) without a JVM and emits portable DDL: tables, columns, primary keys, then foreign keys last so order never matters. It is generic: nothing in it knows an
application. The same shape (extractors producing one neutral model, one renderer per engine) fits other ORMs: Django models, SQLAlchemy, TypeORM, Prisma, Entity Framework.

What it cannot know (it says so in `warnings`, and the planner lists them as unknowns): column types the annotations leave to a custom Hibernate type, vendor-specific defaults,
indexes, check constraints, views, stored procedures, and the seed rows the application needs to log in.
"""
import re

JAVA_SQL = {"string": "varchar", "long": "bigint", "integer": "integer", "int": "integer", "short": "smallint", "boolean": "boolean", "double": "double precision",
            "float": "real", "bigdecimal": "numeric", "date": "timestamp", "timestamp": "timestamp", "calendar": "timestamp", "localdate": "date", "localdatetime": "timestamp",
            "instant": "timestamp", "uuid": "varchar(36)", "byte[]": "bytea", "char": "char(1)", "character": "char(1)", "biginteger": "numeric(38)", "time": "time"}
ANN = re.compile(r"@(\w+)\s*(\((?:[^()]|\([^()]*\))*\))?", re.S)


def _args(s: str | None) -> dict:
    """name = value pairs of one annotation at its top level, strings unquoted (a nested annotation stays raw text); a lone value is 'value'."""
    if not s:
        return {}
    body, parts, depth, cur = s[1:-1].strip(), [], 0, ""
    for ch in body:
        depth += {"(": 1, ")": -1, "{": 1, "}": -1}.get(ch, 0)
        if ch == "," and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    parts.append(cur)
    out = {}
    for p in parts:
        k, eq, v = p.partition("=")
        if eq and re.fullmatch(r"\s*\w+\s*", k):
            out[k.strip()] = v.strip().strip('"')
        elif p.strip():
            out["value"] = p.strip().strip('"')
    return out


def _strip(src: str) -> str:
    return re.sub(r"//[^\n]*|/\*.*?\*/", "", src, flags=re.S)


def _balanced(s: str, i: int) -> int:
    """Index just past the bracket group that opens at s[i]."""
    pairs, depth = {"(": ")", "{": "}"}, 0
    close = pairs[s[i]]
    for k in range(i, len(s)):
        depth += 1 if s[k] == s[i] else -1 if s[k] == close else 0
        if depth == 0:
            return k + 1
    return len(s)


def _anns(text: str) -> tuple[dict, str]:
    """The leading annotations of a declaration (any nesting), and the text after them."""
    out, i = {}, 0
    while True:
        m = re.compile(r"\s*@(\w+)").match(text, i)
        if not m or m.group(1) == "interface":
            return out, text[i:]
        i = m.end()
        j = re.compile(r"\s*").match(text, i).end()
        if j < len(text) and text[j] == "(":
            end = _balanced(text, j)
            out[m.group(1)] = _args(text[j:end])
            i = end
        else:
            out[m.group(1)] = {}


def _blocks(src: str):
    """(header, body) of each top-level {...} block: the header is the text since the last top-level ';' or block, so annotation arguments that contain braces or semicolons in strings stay in it."""
    i, start, n = 0, 0, len(src)
    while i < n:
        ch = src[i]
        if ch == '"':  # a string: skip it whole
            j = i + 1
            while j < n and src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            i = j + 1
        elif ch == "(":
            i = _balanced(src, i)
        elif ch == ";":
            start, i = i + 1, i + 1
        elif ch == "{":
            end = _balanced(src, i)
            yield src[start:i], src[i + 1:end - 1]
            start, i = end, end
        else:
            i += 1


def parse(src: str) -> list[dict]:
    """The persistent classes of one Java file: {name, table, kind (entity|mapped|embeddable), parent, inherit, discriminator, fields[]}; field = {name, type, ann{}}."""
    src, out = _strip(src), []
    for header, body in _blocks(src):
        m = re.search(r"\bclass\s+(\w+)(?:\s+extends\s+([\w.]+))?", header)
        if not m:
            continue
        anns, _ = _anns(header[:m.start()].rsplit("public", 1)[0] if False else header[:m.start()])
        kind = "entity" if "Entity" in anns else "mapped" if "MappedSuperclass" in anns else "embeddable" if "Embeddable" in anns else ""
        if not kind:
            continue
        fields, stmt, k = [], "", 0
        while k < len(body):  # statements at the class's own level; method and nested bodies are skipped
            ch = body[k]
            if ch == "{":
                k, stmt = _balanced(body, k), ""
                continue
            if ch == ";":
                fa, rest = _anns(stmt)
                f = re.match(r"\s*(?:private|protected)\s+(?:final\s+)?([\w.<>\[\], ?]+?)\s+(\w+)\s*(?:=.*)?$", rest, re.S)
                if f and "Transient" not in fa:
                    fields.append({"name": f.group(2), "type": f.group(1).strip(), "ann": fa})
                stmt = ""
            elif ch == "(" :
                end = _balanced(body, k)
                stmt, k = stmt + body[k:end], end
                continue
            else:
                stmt += ch
            k += 1
        out.append({"name": m.group(1), "kind": kind, "parent": (m.group(2) or "").split(".")[-1], "table": anns.get("Table", {}).get("name") or m.group(1),
                    "schema": anns.get("Table", {}).get("schema", ""), "inherit": anns.get("Inheritance", {}).get("strategy", "").split(".")[-1],
                    "disc": anns.get("DiscriminatorColumn", {}).get("name", "DTYPE") if "Inheritance" in anns else "", "fields": fields})
    return out


def _n(v, default: int) -> int:
    """An annotation number; a named constant (length = Foo.MAX_LEN) is not resolved, so the default stands."""
    return int(v) if str(v).strip().isdigit() else default


def _sql_type(f: dict) -> str:
    a, t = f["ann"], re.sub(r"<.*", "", f["type"]).strip().lower()
    col = a.get("Column", {})
    if "Enumerated" in a:
        return "integer" if "ORDINAL" in a["Enumerated"].get("value", "") else f"varchar({_n(col.get('length'), 255)})"
    if "Lob" in a:
        return "text" if t == "string" else "bytea"
    if "Type" in a or "Convert" in a:  # a custom Hibernate type: its storage is not in the annotations
        return f"varchar({_n(col.get('length'), 255)})"
    base = JAVA_SQL.get(t)
    if not base:
        return f"varchar({_n(col.get('length'), 255)})"
    if base == "varchar":
        return f"varchar({_n(col.get('length'), 255)})"
    if base == "numeric":
        return f"numeric({_n(col.get('precision'), 19)},{_n(col.get('scale'), 2)})"
    return base


def build(sources: list[str]) -> dict:
    """{tables: {name: {cols: {col: {type, null, pk}}, fks: [(col, table, refcol)], pk: [cols]}}, warnings: [...]}. FK targets are resolved against every class found."""
    classes: dict[str, dict] = {}
    every: list[dict] = []  # two modules may each define a class of the same simple name: both tables are created, a relation resolves to the first
    for s in sources:
        for c in parse(s):
            every.append(c)
            classes.setdefault(c["name"], c)
    tables: dict[str, dict] = {}
    warn: list[str] = []

    def fields_of(c: dict, seen=()):  # the class's own persistent fields plus those of its mapped superclasses and embedded value types
        inh = fields_of(classes[c["parent"]], seen + (c["name"],)) if c["parent"] in classes and c["parent"] not in seen else []
        return inh + c["fields"]

    def pk_of(c: dict) -> tuple[str, str]:
        for f in fields_of(c):
            if "Id" in f["ann"] or "EmbeddedId" in f["ann"]:
                return f["ann"].get("Column", {}).get("name") or f["name"], _sql_type(f) if "GeneratedValue" not in f["ann"] else ("bigint" if f["type"].lower() in ("long", "int", "integer") else _sql_type(f))
        return "id", "bigint"

    for c in (x for x in every if x["kind"] == "entity"):
        par = classes.get(c["parent"])
        single = par and par["kind"] == "entity" and par["inherit"] == "SINGLE_TABLE"
        if single:  # a subclass of a single-table hierarchy lives in its parent's table
            top = par
            while classes.get(top["parent"], {}).get("kind") == "entity":
                top = classes[top["parent"]]
            tname = top["table"]
        else:
            tname = c["table"]
        t = tables.setdefault(tname, {"cols": {}, "fks": [], "pk": []})
        if c["inherit"] == "SINGLE_TABLE" or single:
            t["cols"].setdefault(c["disc"] or "DTYPE", {"type": "varchar(31)", "null": True})
        for f in (c["fields"] if single else fields_of(c)):
            a = f["ann"]
            col = a.get("Column", {}).get("name") or a.get("JoinColumn", {}).get("name")
            if "OneToMany" in a or "ManyToMany" in a and "JoinTable" not in a:
                continue  # the other side owns it
            if "ManyToMany" in a:
                jt = a["JoinTable"]
                tg = re.sub(r".*<(\w+)>.*", r"\1", f["type"])
                if jt.get("name"):
                    jtab = tables.setdefault(jt["name"], {"cols": {}, "fks": [], "pk": []})
                    me, other = pk_of(c), pk_of(classes[tg]) if tg in classes else ("id", "bigint")
                    jc = re.findall(r"name\s*=\s*\"(\w+)\"", jt.get("joinColumns", "") + " " + jt.get("inverseJoinColumns", "")) or [c["name"].lower() + "_id", tg.lower() + "_id"]
                    jtab["cols"][jc[0]] = {"type": me[1], "null": False}
                    jtab["cols"][jc[-1]] = {"type": other[1], "null": False}
                    jtab["fks"] += [(jc[0], tname, me[0]), (jc[-1], classes[tg]["table"] if tg in classes else tg, other[0])]
                continue
            if any(k in a for k in ("ManyToOne", "OneToOne")):
                tg = classes.get(re.sub(r"<.*", "", f["type"]).strip())
                col = col or f["name"] + "_id"
                if not tg:
                    warn.append(f"{c['name']}.{f['name']}: relation to {f['type']} which is not a class in this repository")
                    t["cols"].setdefault(col, {"type": "bigint", "null": True})
                    continue
                refc, reft = pk_of(tg)
                t["cols"].setdefault(col, {"type": reft, "null": a.get("JoinColumn", {}).get("nullable", "true") != "false"})
                t["fks"].append((col, tg["table"], refc))
                continue
            if "OneToMany" in a:
                continue
            col = col or f["name"]
            t["cols"].setdefault(col, {"type": _sql_type(f), "null": a.get("Column", {}).get("nullable", "true") != "false" and "Id" not in a})
            if "Id" in a:
                if col not in t["pk"]:
                    t["pk"].append(col)
                if "GeneratedValue" in a and t["cols"][col]["type"] in ("bigint", "integer", "smallint"):
                    t["cols"][col]["ident"] = True  # the database numbers new rows, or every insert would fail
            if "Type" in a:
                warn.append(f"{c['name']}.{f['name']}: custom Hibernate type {a['Type'].get('value', '')}: stored as text, check")
        if not t["pk"]:
            t["pk"] = [pk_of(c)[0]]
            t["cols"].setdefault(t["pk"][0], {"type": pk_of(c)[1], "null": False})
    for t in tables.values():  # a foreign key column must have its target's type, whatever the code's own annotation says (MySQL refuses a mismatch)
        for col, tt, rc in t["fks"]:
            if tt in tables and rc in tables[tt]["cols"] and col in t["cols"]:
                t["cols"][col]["type"] = tables[tt]["cols"][rc]["type"]
    return {"tables": tables, "warnings": warn[:200]}


ENGINES = {
    "postgres": dict(q='"{}"', types={}, ident=" GENERATED BY DEFAULT AS IDENTITY", exists="CREATE TABLE IF NOT EXISTS {t}", end=";"),
    "mysql": dict(q="`{}`", types={"bytea": "longblob", "boolean": "tinyint(1)", "double precision": "double", "text": "longtext", "timestamp": "datetime(6)"}, ident=" AUTO_INCREMENT",
                  exists="CREATE TABLE IF NOT EXISTS {t}", end=";"),
    "mssql": dict(q="[{}]", types={"bytea": "varbinary(max)", "boolean": "bit", "double precision": "float", "text": "nvarchar(max)", "timestamp": "datetime2", "uuid": "uniqueidentifier"},
                  ident=" IDENTITY(1,1)", exists="IF OBJECT_ID(N'{raw}', N'U') IS NULL CREATE TABLE {t}", end=";\nGO"),
}


def _type(engine: str, t: str) -> str:
    e = ENGINES[engine]["types"]
    if engine == "mssql" and t.startswith("varchar("):
        n = int(t[8:-1])
        return "nvarchar(max)" if n > 4000 else f"nvarchar({n})"
    return e.get(t, t)


def ddl(model: dict, engine: str = "postgres") -> str:
    """CREATE TABLE statements, then ALTER TABLE ... FOREIGN KEY for every relation whose target table exists (so order never matters). Quoted identifiers keep the code's own case."""
    e = ENGINES[engine]
    q = lambda n: e["q"].format(n)
    out, fk = [], []
    for name, t in sorted(model["tables"].items()):
        cols = [f"  {q(c)} {_type(engine, d['type'])}{e['ident'] if d.get('ident') else ''}{'' if d.get('null', True) else ' NOT NULL'}" for c, d in t["cols"].items()]
        if t["pk"]:
            cols.append(f"  PRIMARY KEY ({', '.join(q(c) for c in dict.fromkeys(t['pk']))})")
        out.append(e["exists"].format(t=q(name), raw=name) + " (\n" + ",\n".join(cols) + "\n)" + e["end"])
        for col, tt, rc in t["fks"]:
            if tt in model["tables"] and rc in model["tables"][tt]["cols"]:
                fk.append(f"ALTER TABLE {q(name)} ADD FOREIGN KEY ({q(col)}) REFERENCES {q(tt)} ({q(rc)}){e['end']}")
    return "\n".join(out + fk) + "\n"


def generate(src_dir: str, out_dir: str) -> dict | None:
    """Write <engine>/schema.sql for postgres, mysql and mssql into out_dir when the source at src_dir maps at least 5 persistent classes. Returns {tables, columns, foreign_keys, warnings, files}
    or None. Only Java JPA/Hibernate annotations are read so far."""
    import os
    srcs = []
    for dp, dn, fs in os.walk(src_dir):
        dn[:] = [d for d in dn if d not in (".git", "node_modules", "target", "build")]
        for f in fs:
            if f.endswith(".java"):
                try:
                    t = open(os.path.join(dp, f), errors="ignore").read()
                except OSError:
                    continue
                if re.search(r"@(Entity|MappedSuperclass|Embeddable)\b", t):
                    srcs.append(t)
    if not srcs:
        return None
    m = build(srcs)
    if len(m["tables"]) < 5:
        return None
    os.makedirs(out_dir, exist_ok=True)
    files = []
    for e in ENGINES:
        os.makedirs(os.path.join(out_dir, e), exist_ok=True)  # one folder per engine: a database image's init directory runs every .sql in it, so the engines must not share one
        with open(os.path.join(out_dir, e, "schema.sql"), "w") as fh:
            fh.write(ddl(m, e))
        files.append(f"{e}/schema.sql")
    return {"tables": len(m["tables"]), "columns": sum(len(t["cols"]) for t in m["tables"].values()), "foreign_keys": sum(len(t["fks"]) for t in m["tables"].values()),
            "warnings": m["warnings"], "files": files, "names": sorted(m["tables"])}


def demo():
    java = """
    @MappedSuperclass public abstract class Base { @Id @GeneratedValue(strategy = IDENTITY) @Column(name = "id") private Long id; }
    @Entity @Table(name = "Account") public class Account extends Base {
        @Column(name = "email", length = 120, nullable = false) private String email;
        @Enumerated(EnumType.STRING) @Column(name = "kind", length = 10) private Kind kind;
        @ManyToOne @JoinColumn(name = "owner_id") private Owner owner;
        @Column(name = "balance", precision = 12, scale = 2) private BigDecimal balance;
        @ManyToMany @JoinTable(name = "account_tag", joinColumns = @JoinColumn(name = "account_id"), inverseJoinColumns = @JoinColumn(name = "tag_id")) private Set<Tag> tags;
        @Transient private String cache;
    }
    @Entity public class Owner { @Id @Column(name = "ownerId") private Long ownerId; private String name; }
    @Entity public class Tag { @Id private Long id; }
    """
    m = build([java])
    t = m["tables"]
    assert build(['@Entity public class A { @Id private Long id; @Column(name = "s", length = Foo.MAX) private String s; }'])["tables"]["A"]["cols"]["s"]["type"] == "varchar(255)"  # a named constant keeps the default
    assert set(t) == {"Account", "Owner", "Tag", "account_tag"} and t["Account"]["cols"]["email"] == {"type": "varchar(120)", "null": False}
    assert t["Account"]["cols"]["balance"]["type"] == "numeric(12,2)" and "cache" not in t["Account"]["cols"] and t["Account"]["pk"] == ["id"]
    assert ("owner_id", "Owner", "ownerId") in t["Account"]["fks"] and set(t["account_tag"]["cols"]) == {"account_id", "tag_id"}
    sql = ddl(m)
    assert 'FOREIGN KEY ("owner_id") REFERENCES "Owner" ("ownerId")' in sql
    return "ok"


if __name__ == "__main__":
    print(demo())
