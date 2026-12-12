import os

from fastapi import HTTPException

from app import config
from app.db import Base, SessionLocal, engine
from app.models import ModelCredential, ModelEntry
from app.routes_models import ModelIn, _approve, _fields, credential_out, move_entry_keys

Base.metadata.create_all(engine, tables=[ModelCredential.__table__, ModelEntry.__table__])


def fresh(db):
    db.query(ModelEntry).delete(); db.query(ModelCredential).delete(); db.commit()


def test_legacy_key_moves_to_a_credential_once():
    with SessionLocal() as db:
        fresh(db)
        blob = config._fernet().encrypt(b"sk-ant-x").decode()
        e = ModelEntry(name="Claude", route="anthropic", model_id="m", api_key=blob, hosts=[], data_allowed=[])
        db.add(e); db.commit()
        move_entry_keys(db); move_entry_keys(db)
        db.refresh(e)
        creds = db.query(ModelCredential).all()
        assert len(creds) == 1 and e.credential_id == creds[0].id and e.api_key == "" and creds[0].provider == "anthropic"
        assert config.decrypt(creds[0].api_key) == "sk-ant-x" and credential_out(creds[0], db)["used_by"] == ["Claude"]


def test_entry_needs_a_matching_credential_and_changing_it_voids_approval():
    with SessionLocal() as db:
        fresh(db)
        a = ModelCredential(name="A", provider="anthropic", api_key="x"); o = ModelCredential(name="O", provider="openrouter", api_key="y")
        db.add_all([a, o]); db.commit()
        hosts = [{"slug": "mistral/nvfp4/eu", "region": "EU"}]
        ok = ModelIn(name="Qwen", route="openrouter", model_id="v/q", credential_id=o.id, hosts=hosts)
        assert _fields(ok, db, None)["credential_id"] == o.id
        for bad, why in ((ModelIn(name="Qwen", route="openrouter", model_id="v/q", credential_id=a.id, hosts=hosts), "is for anthropic"),
                         (ModelIn(name="Qwen", route="openrouter", model_id="v/q", hosts=hosts), "pick a credential")):
            try:
                _fields(bad, db, None); assert False
            except HTTPException as x:
                assert why in x.detail
        e = ModelEntry(name="Qwen", route="openrouter", model_id="v/q", credential_id=o.id, hosts=hosts, approved_by="admin", data_allowed=["source"])
        same = ModelIn(name="Qwen", route="openrouter", model_id="v/q", credential_id=o.id, hosts=hosts)
        _approve(e, same, None)
        assert e.approved_by == "admin"  # nothing that matters changed
        o2 = ModelCredential(name="O2", provider="openrouter", api_key="z"); db.add(o2); db.commit()
        _approve(e, ModelIn(name="Qwen", route="openrouter", model_id="v/q", credential_id=o2.id, hosts=hosts), None)
        assert e.approved_by == ""  # another account: it must be signed off again
        first = ModelEntry(name="New", route="openrouter", model_id="v/q", credential_id=None, hosts=hosts, approved_by="admin", data_allowed=["source"])
        _approve(first, ModelIn(name="New", route="openrouter", model_id="v/q", credential_id=o.id, hosts=hosts), None)
        assert first.approved_by == "admin"  # its first credential only completes the setup


if __name__ == "__main__":
    test_legacy_key_moves_to_a_credential_once(); test_entry_needs_a_matching_credential_and_changing_it_voids_approval(); print("ok")
