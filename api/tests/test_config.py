from app import config

OVERRIDES: dict[str, str] = {}
config.get = lambda k: OVERRIDES.get(k) or config.REGISTRY[k].get("default", "")  # no database in this test


def test_defaults_and_cap_clamp():
    OVERRIDES.clear()
    assert config.profiles()["standard"] == {"budget_usd": 10.0, "max_minutes": 45, "description": "Balanced testing for routine security reviews"}
    assert list(config.profiles()) == ["quick", "standard", "deep"] and config.profiles()["deep"]["max_minutes"] == 120  # Strix's three scan modes, by its names
    OVERRIDES["strix.cap_budget_usd"] = "6"  # lowering the cap clamps profiles already above it
    assert config.profiles()["standard"]["budget_usd"] == 6.0 and config.profiles()["quick"]["budget_usd"] == 2.0


def test_validate():
    OVERRIDES.clear()
    assert config.validate("strix.profile.quick.budget_usd", "abc") == "must be a number"
    assert config.validate("strix.profile.quick.budget_usd", "0") == "must be greater than zero"
    assert "cap" in config.validate("strix.profile.quick.budget_usd", "51")
    assert config.validate("strix.profile.quick.max_minutes", "121") is not None
    assert config.validate("strix.profile.quick.budget_usd", "25") is None
    assert config.validate("gitlab.url", "anything") is None


if __name__ == "__main__":
    test_defaults_and_cap_clamp(); test_validate(); print("ok")
