from app.graph import build_tree, repo_colour


def test_colours():
    assert repo_colour(["High"], True) == "red"
    assert repo_colour(["Medium", "Low"], True) == "yellow"
    assert repo_colour(["Low"], True) == "green"
    assert repo_colour([], True) == "green"
    assert repo_colour([], False) == "grey"  # no evidence is not "safe"
    assert repo_colour([""], True) == "grey"  # an unrated finding is not "safe" either


def test_tree_rollup():
    repos = {
        "my-org/product-a/legacy/app/a": {"colour": "green", "counts": {"open": 0}},
        "my-org/product-a/legacy/app/b": {"colour": "red", "counts": {"open": 3}},
        "my-org/other/c": {"colour": "grey", "counts": {"open": 0}},
    }
    t = build_tree(repos, {})
    assert t["colour"] == "red" and t["counts"]["open"] == 3
    my-org = t
    assert my-org["name"] == "my-org" and [c["name"] for c in my-org["children"]] == ["other", "product-a"]
    assert my-org["children"][0]["colour"] == "grey"
    assert my-org["children"][1]["colour"] == "red"


def test_app_risk_raises_node():
    t = build_tree({"g/app/a": {"colour": "green", "counts": {}}}, {"g/app": "yellow"})
    assert t["children"][0]["colour"] == "yellow"  # root is "g"; its child "app" holds a


def test_no_hoist_keeps_virtual_root():
    t = build_tree({"p/app/a": {"colour": "red", "counts": {}}}, {}, "my-org", hoist=False)
    assert t["name"] == "my-org" and t["children"][0]["name"] == "p" and t["colour"] == "red"


if __name__ == "__main__":
    test_colours(); test_tree_rollup(); test_app_risk_raises_node(); test_no_hoist_keeps_virtual_root(); print("ok")
