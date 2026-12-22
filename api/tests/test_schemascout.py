import os, tempfile
from app import worker


def test_schema_scout_skips_when_sql_exists_and_generates_otherwise(monkeypatch):
    monkeypatch.setattr(worker, "log", lambda *a, **k: None)
    ents = "\n".join(f'@Entity @Table(name="t{i}") public class T{i} {{ @Id private Long id; }}' for i in range(6))
    with tempfile.TemporaryDirectory() as w:
        src = os.path.join(w, "src"); os.makedirs(src)
        open(os.path.join(src, "E.java"), "w").write(ents)
        arc, txt = worker.schema_scout(None, None, w, src, "", "head")
        assert arc.endswith("support.tar.gz") and "srif-schema" in txt and os.path.isfile(os.path.join(w, "support", "srif-schema", "schema.postgres.sql"))
        open(os.path.join(src, "x.sql"), "w").write("select 1")
        assert worker.schema_scout(None, None, w, src, "old", "head") == ("old", "head")
