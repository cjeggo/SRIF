import os, shutil, tempfile
from app import worker


def test_schema_scout_generates_unless_team_sql_covers_the_tables(monkeypatch):
    monkeypatch.setattr(worker, "log", lambda *a, **k: None)
    ents = "\n".join(f'@Entity @Table(name="t{i}") public class T{i} {{ @Id private Long id; }}' for i in range(6))
    with tempfile.TemporaryDirectory() as w:
        src = os.path.join(w, "src"); os.makedirs(src)
        open(os.path.join(src, "E.java"), "w").write(ents)
        arc, txt = worker.schema_scout(None, None, w, src, "", "head")  # no SQL at all
        assert arc.endswith("support.tar.gz") and "srif-schema" in txt and os.path.isfile(os.path.join(w, "support", "srif-schema", "postgres", "schema.sql"))
        shutil.rmtree(os.path.join(w, "support"))
        open(os.path.join(src, "d.sql"), "w").write("alter table t0 add b int; create table t0(i int); create table t1(i int);")  # a partial script is not a schema
        assert worker.schema_scout(None, None, w, src, "", "head")[0]
        shutil.rmtree(os.path.join(w, "support"))
        open(os.path.join(src, "d.sql"), "w").write("".join(f"CREATE TABLE IF NOT EXISTS `t{i}` (i int);" for i in range(5)))  # 5 of 6 covered
        assert worker.schema_scout(None, None, w, src, "old", "head") == ("old", "head")
        assert not os.path.exists(os.path.join(w, "support", "srif-schema"))
