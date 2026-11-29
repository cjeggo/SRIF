import hashlib
import hmac
import os
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Cookie, Depends, HTTPException
from sqlalchemy.orm import Session

from .db import get_db
from .models import AuditEvent, User

SECRET = os.environ["SECRET_KEY"]
COOKIE = "srif_session"
ROLES = ("admin", "security", "cto_ciso", "product_owner", "eng_manager")
WRITERS = SECURITY = ("admin", "security", "cto_ciso")
ACCEPTERS = ("admin", "cto_ciso")  # may record risk acceptance (FR-DEC-02/03: human, authorised)


def audit(db: Session, user: User, action: str, entity: str, detail: dict | None = None):
    db.add(AuditEvent(actor=user.username, action=action, entity=entity, detail=detail or {}))


def hash_pw(pw: str) -> str:
    salt = os.urandom(16)
    return salt.hex() + "$" + hashlib.scrypt(pw.encode(), salt=salt, n=2**14, r=8, p=1).hex()


def check_pw(pw: str, stored: str) -> bool:
    salt, digest = stored.split("$")
    got = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=2**14, r=8, p=1).hex()
    return hmac.compare_digest(got, digest)


def make_token(user: User) -> str:
    exp = datetime.now(timezone.utc) + timedelta(hours=8)
    return jwt.encode({"sub": user.username, "exp": exp}, SECRET, algorithm="HS256")


def current_user(srif_session: str | None = Cookie(None), db: Session = Depends(get_db)) -> User:
    try:
        sub = jwt.decode(srif_session or "", SECRET, algorithms=["HS256"])["sub"]
    except jwt.PyJWTError:
        raise HTTPException(401, "not logged in")
    user = db.query(User).filter_by(username=sub).one_or_none()
    if not user or not user.active:
        raise HTTPException(401, "not logged in")
    return user


def require(*roles: str):
    def dep(user: User = Depends(current_user)) -> User:
        if user.role not in roles:
            raise HTTPException(403, f"role '{user.role}' not permitted")
        return user

    return dep
