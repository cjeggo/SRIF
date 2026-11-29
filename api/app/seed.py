"""Seed the demo login users on an empty DB. Applications come from the UI and GitLab sync."""
import os

from .auth import ROLES, hash_pw
from .models import User


def seed(db):
    if db.query(User).count():
        return
    pw = hash_pw(os.environ["DEMO_PASSWORD"])
    db.add_all([User(username=r, password_hash=pw, role=r) for r in ROLES])
    db.commit()
