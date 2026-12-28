"""Tests for ansible/filter_plugins/unifi.py, against the made-up examples/unifi files.

fake_api builds what the UniFi API would return for a set of files, with made-up
IDs, independently of the plugin. Run with pytest, or directly: python tests/test_unifi.py
"""

import copy
import json
import pathlib
import sys
import uuid

import yaml
from ansible.errors import AnsibleFilterError

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "ansible" / "filter_plugins"))
import unifi

EXAMPLES = ROOT / "examples" / "unifi"


def load():
    return {
        "lists": yaml.safe_load((EXAMPLES / "traffic-matching-lists.yml").read_text()),
        "zones": yaml.safe_load((EXAMPLES / "firewall" / "zones.yml").read_text()),
        "policies": yaml.safe_load(
            (EXAMPLES / "firewall" / "policies.yml").read_text()
        ),
    }


def new_id():
    return str(uuid.uuid4())


def fake_api(files):
    """(data, lists, orderings) as unifi-read.yml would gather them."""
    ids = {}

    def idof(kind, name):
        return ids.setdefault((kind, name), new_id())

    zones = []
    for z in files["zones"]:
        member_ids = [
            idof(kind, n) for kind in unifi.ZONE_MEMBERS for n in z.get(kind, [])
        ]
        member_ids += [new_id() for _ in range(z.get("unnamedMembers", 0))]
        zones.append(
            {
                "id": idof("zones", z["name"]),
                "name": z["name"],
                "metadata": z["metadata"],
                "networkIds": member_ids,
            }
        )

    def to_api(v):
        if isinstance(v, list):
            return [to_api(x) for x in v]
        if not isinstance(v, dict):
            return v
        out = {}
        for k, x in v.items():
            if k == "zone":
                out["zoneId"] = idof("zones", x)
            elif k == "trafficMatchingList":
                out["trafficMatchingListId"] = idof("lists", x)
            elif k == "vpnServers":
                out["vpnServerIds"] = [idof("vpnServers", n) for n in x]
            else:
                out[k] = to_api(x)
        return out

    policies, orders = [], {}
    for n, p in enumerate(files["policies"]):
        body = to_api({k: v for k, v in p.items() if k != unifi.AFTER})
        body.update(id=new_id(), index=10000 + n, metadata={"origin": unifi.USER})
        policies.append(body)
        pair = (body["source"]["zoneId"], body["destination"]["zoneId"])
        group = "afterSystemDefined" if p.get(unifi.AFTER) else "beforeSystemDefined"
        orders.setdefault(pair, {g: [] for g in unifi.GROUPS})[group].append(body["id"])
    # One built-in policy, to check it stays out of your policies.
    z = zones[0]["id"]
    policies.append(
        {
            "id": new_id(),
            "name": "Block All Traffic",
            "index": 2147483647,
            "metadata": {"origin": unifi.SYSTEM},
            "source": {"zoneId": z},
            "destination": {"zoneId": z},
        }
    )

    lists = [{"id": idof("lists", lst["name"]), **lst} for lst in files["lists"]]
    named = {
        kind: {i: name for (k, name), i in ids.items() if k == kind}
        for kind in ("networks", "vpnServers", "wans")
    }
    data = {
        "firewall/zones": zones,
        "firewall/policies": policies,
        "traffic-matching-lists": [
            {"id": lst["id"], "name": lst["name"], "type": lst["type"]} for lst in lists
        ],
        "networks": [{"id": i, "name": n} for i, n in named["networks"].items()],
        "vpn/servers": [{"id": i, "name": n} for i, n in named["vpnServers"].items()],
        "vpn/site-to-site-tunnels": [],
        "wans": [{"id": i, "name": n} for i, n in named["wans"].items()],
    }
    orderings = [
        {"item": list(pair), "json": {"orderedFirewallPolicyIds": o}}
        for pair, o in orders.items()
    ]
    return data, lists, orderings


RESOLVERS, BLOCK = "Allow Workshop resolvers", "Block Workshop -> Services"


def find(policies, name):
    return next(i for i, p in enumerate(policies) if p["name"] == name)


def state_for(files):
    return unifi.unifi_state(*fake_api(files))


def plan(desired, state, stage="all", **kw):
    return unifi.unifi_plan(desired, state, stage, **kw)


def raises(fn, text):
    try:
        fn()
    except AnsibleFilterError as e:
        assert text in str(e), str(e)
        return
    raise AssertionError(f"expected an error mentioning {text!r}")


# --- Tests --------------------------------------------------------------------


def test_round_trip_gives_back_the_files():
    files = load()
    model = state_for(files)["model"]
    assert model["zones"] == files["zones"]
    assert model["lists"] == files["lists"]
    assert model["policies"] == files["policies"]
    assert [p["name"] for p in model["policies-system"]] == ["Block All Traffic"]


def test_no_changes_when_files_match():
    files = load()
    assert plan(files, state_for(files)) == {"ops": [], "notes": []}


def test_policy_change_is_one_update_with_ids():
    files = load()
    state = state_for(files)
    desired = copy.deepcopy(files)
    desired["policies"][find(desired["policies"], BLOCK)]["loggingEnabled"] = False
    ops = plan(desired, state)["ops"]
    assert [o["method"] for o in ops] == ["PUT"]
    assert ops[0]["changes"] == ["loggingEnabled: true -> false"]
    assert (
        ops[0]["path"]
        == "firewall/policies/"
        + state["ids"]["policies"][
            unifi._pkey(files["policies"][find(files["policies"], BLOCK)])
        ]
    )
    assert ops[0]["body"]["source"]["zoneId"] == state["ids"]["zones"]["Workshop"]
    assert "zone" not in ops[0]["body"]["source"]


def test_new_policy_with_new_list_in_check_mode():
    files = load()
    desired = copy.deepcopy(files)
    desired["lists"].append(
        {
            "name": "ssh",
            "type": "PORTS",
            "items": [{"type": "PORT_NUMBER", "value": 22}],
        }
    )
    new = copy.deepcopy(files["policies"][find(files["policies"], BLOCK)])
    new.update(
        name="Allow Workshop SSH", action={"type": "ALLOW", "allowReturnTraffic": True}
    )
    new["destination"]["trafficFilter"] = {
        "type": "PORT",
        "portFilter": {
            "type": "TRAFFIC_MATCHING_LIST",
            "trafficMatchingList": "ssh",
            "matchOpposite": False,
        },
    }
    desired["policies"].insert(find(desired["policies"], BLOCK), new)
    ops = plan(desired, state_for(files), check=True)["ops"]
    assert [(o["method"], o["label"]) for o in ops] == [
        ("POST", "create list ssh"),
        ("POST", "create policy Workshop -> Services: Allow Workshop SSH"),
        ("PUT", "rule order Workshop -> Services"),
    ]
    assert (
        ops[1]["body"]["destination"]["trafficFilter"]["portFilter"][
            "trafficMatchingListId"
        ]
        == "(new list ssh)"
    )
    assert (
        ops[2]["body"]["orderedFirewallPolicyIds"]["beforeSystemDefined"][1]
        == "(new policy Allow Workshop SSH)"
    )
    # A create lists only real fields, each going from nothing to its value.
    assert all(c.split(":")[0] and '"(none)" ->' in c for c in ops[1]["changes"])
    assert 'name: "(none)" -> "Allow Workshop SSH"' in ops[1]["changes"]


def test_new_list_reference_fails_outside_check_mode():
    files = load()
    desired = copy.deepcopy(files)
    desired["policies"][find(desired["policies"], RESOLVERS)]["destination"][
        "trafficFilter"
    ]["ipAddressFilter"]["trafficMatchingList"] = "nope"
    raises(
        lambda: plan(desired, state_for(files), "policies"),
        "'nope' is not one of UniFi's lists",
    )


def test_reorder_and_move_after_built_in():
    files = load()
    state = state_for(files)
    desired = copy.deepcopy(files)
    i, j = find(desired["policies"], RESOLVERS), find(desired["policies"], BLOCK)
    desired["policies"][i], desired["policies"][j] = (
        desired["policies"][j],
        desired["policies"][i],
    )
    ops = plan(desired, state)["ops"]
    assert [o["label"] for o in ops] == ["rule order Workshop -> Services"]
    ids = state["ids"]["policies"]
    assert ops[0]["body"]["orderedFirewallPolicyIds"]["beforeSystemDefined"] == [
        ids[unifi._pkey(p)]
        for p in desired["policies"]
        if p["source"]["zone"] == "Workshop"
    ]
    assert "?sourceFirewallZoneId=" in ops[0]["path"]

    desired = copy.deepcopy(files)
    desired["policies"][find(desired["policies"], BLOCK)][unifi.AFTER] = True
    ops = plan(desired, state)["ops"]
    assert [o["label"] for o in ops] == ["rule order Workshop -> Services"]
    assert ops[0]["body"]["orderedFirewallPolicyIds"]["afterSystemDefined"] == [
        ids[unifi._pkey(desired["policies"][find(desired["policies"], BLOCK)])]
    ]


def test_missing_policy_is_reported_and_deleted_only_on_prune():
    files = load()
    state = state_for(files)
    desired = copy.deepcopy(files)
    gone = desired["policies"].pop(find(desired["policies"], RESOLVERS))
    result = plan(desired, state)
    assert result["ops"] == []
    assert (
        "policy Workshop -> Services: Allow Workshop resolvers is in UniFi but not in policies.yml"
        in result["notes"]
    )
    assert any("rule order left alone" in n for n in result["notes"])
    ops = plan(desired, state, prune=True)["ops"]
    assert [(o["method"], o["path"]) for o in ops] == [
        ("DELETE", "firewall/policies/" + state["ids"]["policies"][unifi._pkey(gone)])
    ]


def test_zones():
    files = load()
    state = state_for(files)
    desired = copy.deepcopy(files)
    desired["zones"][1]["networks"].append(
        "workshop"
    )  # Internal: built in, but changeable
    ops = plan(desired, state)["ops"]
    assert [o["label"] for o in ops] == ["update zone Internal"]
    want = [
        i for i, n in state["refs"]["networks"].items() if n in ("Default", "workshop")
    ]
    assert sorted(ops[0]["body"]["networkIds"]) == sorted(want)

    desired = copy.deepcopy(files)
    desired["zones"][0]["wans"] = []  # External can't be changed
    raises(lambda: plan(desired, state), "zone External can't be changed")

    desired = copy.deepcopy(files)
    desired["zones"] = [z for z in desired["zones"] if z["name"] != "Workshop"]  # yours
    desired["policies"] = []
    result = plan(desired, state, prune=True)
    assert ("DELETE", "delete zone Workshop") in [
        (o["method"], o["label"]) for o in result["ops"]
    ]


def test_zones_that_gain_a_network_go_first():
    # UniFi refuses to take a network out of a zone before another zone claims it.
    files = load()
    desired = copy.deepcopy(files)
    internal = next(z for z in desired["zones"] if z["name"] == "Internal")
    moved = internal["networks"].pop()
    new = {
        "name": "New",
        "networks": [moved],
        "metadata": {"origin": "USER_DEFINED"},
    }
    desired["zones"].append(new)
    ops = plan(desired, state_for(files))["ops"]
    assert [o["label"] for o in ops] == ["create zone New", "update zone Internal"]


def test_duplicates_are_refused():
    files = load()
    desired = copy.deepcopy(files)
    desired["policies"].append(copy.deepcopy(desired["policies"][0]))
    raises(lambda: plan(desired, state_for(files)), "appears twice")

    data, lists, orderings = fake_api(files)
    data["networks"].append({"id": new_id(), "name": data["networks"][0]["name"]})
    raises(lambda: unifi.unifi_state(data, lists, orderings), "Two networks are named")


def test_unknown_reference_is_refused():
    files = load()
    data, lists, orderings = fake_api(files)
    data["firewall/policies"][0]["source"]["appIds"] = [new_id()]
    raises(lambda: unifi.unifi_state(data, lists, orderings), "unrecognised reference")


def protected(desired, state, **kw):
    paths = yaml.safe_load((EXAMPLES / "protected.yml").read_text())
    return unifi.unifi_protected(desired, state, paths, **kw)


def test_guard_ignores_other_changes():
    files = load()
    state = state_for(files)
    assert protected(files, state) == []
    desired = copy.deepcopy(files)
    desired["policies"][find(desired["policies"], BLOCK)]["loggingEnabled"] = False
    next(x for x in desired["lists"] if x["name"] == "resolvers")["items"].pop()
    assert len(plan(desired, state)["ops"]) == 2
    assert protected(desired, state) == []


def test_guard_catches_policies_on_a_protected_path():
    files = load()
    state = state_for(files)
    # A new one, where there was none: access came from a built-in policy.
    desired = copy.deepcopy(files)
    new = copy.deepcopy(files["policies"][find(files["policies"], BLOCK)])
    new["source"]["zone"] = "Internal"
    desired["policies"].append(new)
    hits = protected(desired, state)
    assert any(h.startswith("create policy Internal -> Services") for h in hits), hits
    # An edit, and a deletion (which only happens on prune).
    desired = copy.deepcopy(files)
    i = find(desired["policies"], "Allow VPN web")
    desired["policies"][i]["enabled"] = False
    assert protected(desired, state)[0].startswith("update policy Vpn -> Services")
    del desired["policies"][i]
    assert protected(desired, state) == []
    hits = protected(desired, state, prune=True)
    assert any(h.startswith("delete policy Vpn -> Services") for h in hits), hits


def test_guard_catches_lists_and_zones_behind_a_protected_path():
    files = load()
    state = state_for(files)
    desired = copy.deepcopy(files)
    next(x for x in desired["lists"] if x["name"] == "web")["items"].pop()
    assert protected(desired, state)[0].startswith("update list web (Vpn -> Services")
    # Another zone taking the admin network, even if its own zone still lists it.
    desired = copy.deepcopy(files)
    next(z for z in desired["zones"] if z["name"] == "Workshop")["networks"].append(
        "Default"
    )
    hits = protected(desired, state)
    assert [h.split(" (")[0] for h in hits] == ["update zone Workshop"], hits
    assert "Internal -> Services" in hits[0]


def test_guard_refuses_a_broken_protected_file():
    files = load()
    state = state_for(files)
    for paths, text in (
        ([], "at least one"),
        (None, "at least one"),
        ([{"source": "Internal", "destination": "Services"}], "needs exactly"),
        ([{"source": "Typo", "destination": "Services", "why": "x"}], "'Typo' is not"),
    ):
        raises(lambda p=paths: unifi.unifi_protected(files, state, p), text)


def test_every_policy_reports_flows():
    files = load()  # these all report flows, and two have syslog off
    data, lists, orders = fake_api(files)
    built_in = data["firewall/policies"][-1]
    # UniFi never reports flows for this one, so it isn't asked to.
    returns = dict(built_in, id=new_id(), name="Allow Return Traffic")
    derived = dict(built_in, id=new_id(), metadata={"origin": unifi.DERIVED})
    data["firewall/policies"] += [returns, derived]
    state = unifi.unifi_state(data, lists, orders)
    assert plan(files, state)["ops"] == []  # off unless asked for
    result = plan(files, state, flows=True)
    assert [(o["method"], o["path"], o["body"]) for o in result["ops"]] == [
        ("PATCH", f"firewall/policies/{p['id']}", {"reportFlowEnabled": True})
        for p in (built_in, derived)
    ]
    assert result["notes"] == [
        "flows: off -> on for 1 built-in policies",
        "flows: off -> on for 1 derived policies",
    ]
    built_in["reportFlowEnabled"] = derived["reportFlowEnabled"] = True
    state = unifi.unifi_state(data, lists, orders)
    assert plan(files, state, flows=True) == {"ops": [], "notes": []}
    files["policies"][find(files["policies"], BLOCK)]["reportFlowEnabled"] = False
    raises(lambda: plan(files, state, flows=True), BLOCK)


def test_order_inside_a_field_is_not_a_change():
    files = load()
    ips = {
        "type": "IP_ADDRESS",
        "ipAddressFilter": {
            "type": "IP_ADDRESSES",
            "matchOpposite": False,
            "items": [
                {"type": "IP_ADDRESS", "value": "192.0.2.11"},
                {"type": "IP_ADDRESS", "value": "192.0.2.12"},
            ],
        },
    }
    policy = files["policies"][find(files["policies"], BLOCK)]
    policy["source"]["trafficFilter"] = ips
    state = state_for(files)
    ips["ipAddressFilter"]["items"].reverse()
    assert plan(files, state) == {"ops": [], "notes": []}
    ips["ipAddressFilter"]["items"][0]["value"] = "192.0.2.13"
    assert [o["method"] for o in plan(files, state)["ops"]] == ["PUT"]
    del ips["ipAddressFilter"]["items"][0]
    assert [o["method"] for o in plan(files, state)["ops"]] == ["PUT"]


def test_examples_have_every_kind_of_change_covered():
    # Guards the examples themselves: they need a fixed zone, a configurable
    # built-in zone, a zone of yours, and a policy after the built-in ones.
    files = load()
    meta = [z["metadata"] for z in files["zones"]]
    assert {"configurable": False, "origin": unifi.SYSTEM} in meta
    assert {"configurable": True, "origin": unifi.SYSTEM} in meta
    assert {"origin": unifi.USER} in meta
    assert any(p.get(unifi.AFTER) for p in files["policies"])
    json.dumps(files)


if __name__ == "__main__":
    tests = [(n, f) for n, f in sorted(globals().items()) if n.startswith("test_")]
    for name, fn in tests:
        fn()
        print("ok  ", name)
    print(f"{len(tests)} passed")
