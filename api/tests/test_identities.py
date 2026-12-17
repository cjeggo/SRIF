import json
import os

from app import exploit, identities


def realm(tmp_path, doc, name="realm.json"):
    os.makedirs(tmp_path / "local" / "kc", exist_ok=True)
    (tmp_path / "local" / "kc" / name).write_text(json.dumps(doc))


def test_users_and_clients_come_only_from_the_teams_realm_file(tmp_path):
    realm(tmp_path, {"realm": "mp", "clients": [{"clientId": "portal", "publicClient": True, "directAccessGrantsEnabled": True}, {"clientId": "svc", "secret": "s3", "serviceAccountsEnabled": True},
                                                  {"clientId": "tmpl", "secret": "${CLIENT_SECRET}"}, {"clientId": "account"}],
                     "users": [{"username": "alice", "enabled": True, "credentials": [{"type": "password", "value": "pw1"}], "realmRoles": ["admin"]}, {"username": "bob", "credentials": [{"type": "password", "value": "${BOB_PW}"}]},
                               {"username": "off", "enabled": False, "credentials": [{"type": "password", "value": "x"}]}]})
    (tmp_path / "local" / "kc" / "acme-realm-export.json.template").write_text('{"realm": "acme", "clients": [{"clientId": "shop-portal", "publicClient": true, "directAccessGrantsEnabled": true, "secret": ${S}}, {"clientId": "realm-management"}], "users": [{"username": "acme-user", "credentials": [{"type": "password", "value": "acme-user"}]}]}')
    (tmp_path / "local" / "other.json").write_text('{"name": "not a realm"}')
    (tmp_path / "local" / "bad.json").write_text("{nope")
    r = identities.find(str(tmp_path))
    assert {x["realm"] for x in r} == {"mp", "acme"}  # a .json.template is read too, even with an unquoted placeholder in it
    acme = next(x for x in r if x["realm"] == "acme")
    assert [c["client_id"] for c in acme["clients"]] == ["shop-portal"] and acme["clients"][0]["secret"] == "" and acme["users"][0]["password"] == "acme-user"
    r = [x for x in r if x["realm"] == "mp"]
    assert r[0]["source"] == "local/kc/realm.json"
    assert [c["client_id"] for c in r[0]["clients"]] == ["portal", "svc", "tmpl"] and r[0]["clients"][2]["secret"] == ""  # a placeholder is not a secret; built-in clients are not test clients
    assert [(u["username"], u["password"]) for u in r[0]["users"]] == [("alice", "pw1"), ("bob", "")]  # a disabled user is not offered; a placeholder password is not given
    t = identities.text(r, "kc", 8080)
    assert "http://kc:8080/realms/mp/protocol/openid-connect/token" in t and "user 'alice', password 'pw1', roles admin" in t and "BOB_PW" not in t and "password not in the file" in t
    assert "pw1" not in identities.summary(r) and "alice" in identities.summary(r)


def test_brief_uses_the_accounts_when_there_are_some_and_says_so_when_not():
    assert "Log in with each" in exploit.app_brief("A", [("app", "http://app:1", "x")], "", "user 'alice'") and "No test accounts" not in exploit.app_brief("A", [("app", "http://app:1", "x")], "", "user 'alice'")
    assert "No test accounts were created" in exploit.app_brief("A", [("app", "http://app:1", "x")])
    assert identities.text([]) == ""


def test_passwords_are_taken_out_of_what_is_kept():
    held = [("acme-user", "acme-user"), ("bob", "Sup3rSecret")]
    out = identities.mask('curl -d "username=acme-user&password=acme-user" and {"password": "acme-user"}; bob used Sup3rSecret; user acme-user logged in', held)
    assert "password=" + identities.WITHHELD in out and '"password": "' + identities.WITHHELD in out and "Sup3rSecret" not in out  # written as a password, or distinctive: gone
    assert "username=acme-user" in out and "user acme-user logged in" in out  # a user name that is also its password is still a user name
    assert identities.mask("nothing here", held) == "nothing here" and identities.mask("x", []) == "x"
