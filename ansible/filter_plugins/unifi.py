"""Filters for the UniFi firewall files.

unifi_state turns what the read tasks fetched from the UniFi integration API into
the files' form: references by name instead of by ID, your policies in rule
order. unifi_plan compares those files with UniFi and lists the API calls that
make UniFi match them, one stage at a time (lists, zones, policies, order, and
the deletions), because later stages need the IDs that earlier ones create.
"""

import json
import re

from ansible.errors import AnsibleFilterError

USER, SYSTEM, DERIVED = "USER_DEFINED", "SYSTEM_DEFINED", "DERIVED"

# API field holding IDs -> where each ID goes in the files: (field, kind of thing).
# An ID is looked up in each kind in turn. Despite its name, a zone's networkIds
# also hold VPN servers, site-to-site tunnels and WANs (the Vpn and External zones
# list theirs there); each kind gets its own field, so names may repeat across kinds.
REFERENCES = {
    "zoneId": [("zone", "zones")],
    "networkIds": [
        ("networks", "networks"),
        ("vpnServers", "vpnServers"),
        ("vpnTunnels", "vpnTunnels"),
        ("wans", "wans"),
    ],
    "trafficMatchingListId": [("trafficMatchingList", "lists")],
    "vpnServerIds": [("vpnServers", "vpnServers")],
}
ZONE_MEMBERS = [field for field, _ in REFERENCES["networkIds"]]

# Endpoint whose entries each kind of reference names.
KINDS = {
    "zones": "firewall/zones",
    "networks": "networks",
    "lists": "traffic-matching-lists",
    "vpnServers": "vpn/servers",
    "vpnTunnels": "vpn/site-to-site-tunnels",
    "wans": "wans",
}

# The two places your policies can sit in a zone pair's rule order.
GROUPS = ("beforeSystemDefined", "afterSystemDefined")
AFTER = "afterSystemDefined"  # marks a policy in the second group, in the files

POLICY_ORDER = ["source.zone", "destination.zone", "index", "name"]
STAGES = [
    "lists",
    "zones",
    "policies",
    "prune-policies",
    "order",
    "prune-zones",
    "prune-lists",
    "flows",
]

# Whether a policy's traffic shows in Insights > Flows. (loggingEnabled is syslog.)
FLOWS = "reportFlowEnabled"
# Built-in policies UniFi never reports flows for, whatever they're set to.
NO_FLOWS = {
    "Allow Return Traffic",
    "Allow mDNS",
    "Allow Neighbor Advertisements",
    "Allow Neighbor Solicitations",
    "Allow Router Advertisements",
}

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _fail(msg):
    raise AnsibleFilterError(msg)


# --- Reading: pages, names --------------------------------------------------


def unifi_pages(sizes, limit):
    """[offset, endpoint] for every page, from the limit=1 size requests."""
    return [
        [offset, r["item"]]
        for r in sizes
        for offset in range(0, r["json"]["totalCount"], limit)
    ]


def unifi_join(pages, endpoints):
    """Every endpoint's entries, from the page responses."""
    data = {ep: [] for ep in endpoints}
    for r in pages:
        data[r["item"][1]].extend(r["json"]["data"])
    return data


def unifi_names(entries, kind):
    """Map each entry's id to its name; names must be unique to stand in for IDs."""
    names = {}
    for entry in entries:
        if entry["name"] in names.values():
            _fail(
                f"Two {kind} are named {entry['name']!r}; rename one in UniFi, "
                "because the files refer to them by name."
            )
        names[entry["id"]] = entry["name"]
    return names


def unifi_pairs(policies):
    """Source and destination zone IDs of every pair that has your policies."""
    pairs = {
        (p["source"]["zoneId"], p["destination"]["zoneId"])
        for p in policies
        if p.get("metadata", {}).get("origin") == USER
    }
    return [list(p) for p in sorted(pairs)]


# --- IDs to names -----------------------------------------------------------


def _names_for(key, val, refs, here, lenient):
    """The file fields for one API reference field: names in place of IDs."""
    targets = REFERENCES[key]
    found = {field: [] for field, _ in targets}
    missing = []
    for i in val if isinstance(val, list) else [val]:
        field = next((f for f, kind in targets if i in refs[kind]), None)
        if field is None:
            missing.append(i)
            continue
        found[field].append(refs[dict(targets)[field]][i])
    # Built-in zones UniFi won't let anyone change (External, Gateway) can hold
    # members no endpoint names; Ansible never pushes those zones, so count them.
    if missing and lenient and isinstance(val, list):
        return {**_fields(found), "unnamedMembers": len(missing)}
    if missing:
        kinds = ", ".join(kind for _, kind in targets)
        _fail(f"{here}: {', '.join(missing)} matched none of: {kinds}")
    if not isinstance(val, list):
        return {targets[0][0]: next(n for names in found.values() for n in names)}
    return _fields(found)


def _fields(found):
    # The first field is always written; the others only when they hold something.
    return {
        field: sorted(names)
        for n, (field, names) in enumerate(found.items())
        if names or n == 0
    }


def _rename(value, refs, path, lenient=False):
    if isinstance(value, list):
        return [_rename(v, refs, f"{path}[]", lenient) for v in value]
    if not isinstance(value, dict):
        return value
    out = {}
    for key, val in value.items():
        here = f"{path}.{key}"
        if key in REFERENCES:
            out.update(_names_for(key, val, refs, here, lenient))
        elif re.search(r"Ids?$", key) or (isinstance(val, str) and _UUID.match(val)):
            # A reference this filter doesn't know yet: stop rather than write an ID.
            _fail(f"{here}: unrecognised reference; add it to REFERENCES")
        else:
            out[key] = _rename(val, refs, here, lenient)
    return out


def _attr(entry, dotted):
    for part in dotted.split("."):
        entry = entry.get(part, "") if isinstance(entry, dict) else ""
    return entry


def _sort_key(value):
    # Numbers sort as numbers (policy index); anything else as text.
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return (0, value, "")
    return (1, 0, str(value))


def unifi_named(entries, refs, order_by=(), drop=()):
    """IDs replaced by names, sorted by the dotted fields in order_by, then the
    top-level fields in drop removed (each entry's own id is always removed)."""
    out = []
    for entry in entries:
        name = entry.get("name", entry.get("id"))
        body = {k: v for k, v in entry.items() if k != "id"}
        fixed = entry.get("metadata", {}).get("configurable") is False
        out.append(_rename(body, refs, name, lenient=fixed))
    out.sort(key=lambda e: [_sort_key(_attr(e, f)) for f in order_by])
    return [{k: v for k, v in e.items() if k not in drop} for e in out]


# --- The state both playbooks work from ---------------------------------------


def _key(*parts):
    # Keys for pairs and policies; JSON so names can hold any character.
    return json.dumps(list(parts))


def _pkey(policy):
    return _key(policy["source"]["zone"], policy["destination"]["zone"], policy["name"])


def _pair(policy):
    return _key(policy["source"]["zone"], policy["destination"]["zone"])


def unifi_state(data, lists, orderings):
    """UniFi as the files see it, plus the IDs needed to change it.

    data: entries per endpoint (unifi_join); lists: each traffic matching list in
    full; orderings: the ordering response for each pair from unifi_pairs.
    """
    refs = {kind: unifi_names(data[ep], kind) for kind, ep in KINDS.items()}
    origins = {p.get("metadata", {}).get("origin") for p in data["firewall/policies"]}
    if origins - {USER, SYSTEM, DERIVED}:
        # A policy with any other origin would land in no file, so stop instead.
        _fail(f"Policies with unexpected metadata.origin: {sorted(map(str, origins))}")

    position = {}
    orders = {}
    for o in orderings:
        ids = o["json"]["orderedFirewallPolicyIds"]
        src, dst = (refs["zones"][i] for i in o["item"])
        orders[_key(src, dst)] = {g: list(ids[g]) for g in GROUPS}
        for g, group in enumerate(GROUPS):
            for pos, i in enumerate(ids[group]):
                position[i] = (g, pos)

    def by_origin(origin):
        return [
            p for p in data["firewall/policies"] if p["metadata"]["origin"] == origin
        ]

    policies, policy_ids = [], {}
    for p in by_origin(USER):
        if p["id"] not in position:
            _fail(f"Policy {p['name']!r} is missing from its zone pair's rule order")
        body = {k: v for k, v in p.items() if k not in ("id", "index", "metadata")}
        entry = _rename(body, refs, p["name"])
        if position[p["id"]][0]:
            entry[AFTER] = True
        key = _pkey(entry)
        if key in policy_ids:
            _fail(
                f"Two policies from {entry['source']['zone']} to "
                f"{entry['destination']['zone']} are named {p['name']!r}; rename one "
                "in UniFi, because the files tell policies apart by zones and name."
            )
        policy_ids[key] = p["id"]
        policies.append(
            (
                entry["source"]["zone"],
                entry["destination"]["zone"],
                position[p["id"]],
                entry,
            )
        )
    policies.sort(key=lambda t: t[:3])

    zones = data["firewall/zones"]
    return {
        "model": {
            "zones": unifi_named(zones, refs, ["name"]),
            "policies": [t[3] for t in policies],
            "policies-system": unifi_named(by_origin(SYSTEM), refs, POLICY_ORDER),
            "policies-derived": unifi_named(by_origin(DERIVED), refs, POLICY_ORDER),
            "lists": unifi_named(lists, refs, ["type", "name"]),
        },
        "refs": refs,
        "ids": {
            "zones": {z["name"]: z["id"] for z in zones},
            "lists": {lst["name"]: lst["id"] for lst in lists},
            "policies": policy_ids,
        },
        "zoneMeta": {z["name"]: z.get("metadata", {}) for z in zones},
        "orderings": orders,
        # Policies UniFi made: only their flow reporting is ever changed.
        "unifiPolicies": [
            {
                "id": p["id"],
                "label": f"{refs['zones'][p['source']['zoneId']]} -> "
                f"{refs['zones'][p['destination']['zoneId']]}: {p['name']}",
                "origin": p["metadata"]["origin"],
                "name": p["name"],
                FLOWS: p.get(FLOWS, False),
            }
            for p in data["firewall/policies"]
            if p["metadata"]["origin"] != USER
        ],
    }


# --- Planning ---------------------------------------------------------------


def _flat(value, path=""):
    if not path and not value:
        return {}  # nothing there yet (a create): no fields, not one nameless field
    if isinstance(value, dict) and value:
        out = {}
        for k, v in value.items():
            out.update(_flat(v, f"{path}.{k}" if path else k))
        return out
    return {path: value}


def _same(a, b):
    """Equal, whatever order lists are in: UniFi can return IPs, ports and names in a
    different order than they were sent. (Rule order isn't a field; stage_order has it.)"""
    if isinstance(a, list) and isinstance(b, list):
        a, b = (sorted(json.dumps(v, sort_keys=True) for v in x) for x in (a, b))
    return a == b


def _changes(current, desired, ignore=()):
    """What differs, field by field, as 'field: old -> new'."""
    cur = {k: v for k, v in _flat(current).items() if k.split(".")[0] not in ignore}
    want = {k: v for k, v in _flat(desired).items() if k.split(".")[0] not in ignore}
    out = []
    for k in sorted(set(cur) | set(want)):
        if not _same(cur.get(k, "(none)"), want.get(k, "(none)")):
            out.append(
                f"{k}: {json.dumps(cur.get(k, '(none)'))} -> {json.dumps(want.get(k, '(none)'))}"
            )
    return out


def _about(policy):
    return ("pair", policy["source"]["zone"], policy["destination"]["zone"])


def _no_flows(policy):
    return policy["origin"] == SYSTEM and policy["name"] in NO_FLOWS


class _Plan:
    def __init__(self, desired, state, check, flows=False):
        self.state = state
        self.check = check
        self.flows = flows
        self.desired = {k: desired.get(k) or [] for k in ("zones", "policies", "lists")}
        self.ops, self.notes = [], []
        self.ids = {
            kind: {n: i for i, n in names.items()}
            for kind, names in state["refs"].items()
        }
        self._validate()

    def _validate(self):
        for kind, keyf in (
            ("lists", lambda e: e["name"]),
            ("zones", lambda e: e["name"]),
            ("policies", _pkey),
        ):
            seen = set()
            for e in self.desired[kind]:
                if keyf(e) in seen:
                    _fail(f"{kind}: {keyf(e)} appears twice in the files")
                seen.add(keyf(e))
        quiet = [self._label(p) for p in self.desired["policies"] if not p.get(FLOWS)]
        if self.flows and quiet:
            _fail(
                "every policy must report flows (unifi_flows_every_policy), but these have "
                f"{FLOWS} off in policies.yml: {'; '.join(quiet)}"
            )

    def op(self, method, path, label, about, body=None, changes=()):
        """about: what it changes, for the guard: (kind, name) or ("pair", source, destination)."""
        self.ops.append(
            {
                "method": method,
                "path": path,
                "label": label,
                "about": list(about),
                "body": body,
                "changes": list(changes),
            }
        )

    def resolve(self, kind, name):
        if name in self.ids[kind]:
            return self.ids[kind][name]
        # Lists and zones the files add don't exist yet in --check, or before
        # their stage runs; a placeholder stands in, and nothing is sent.
        adds = kind in ("lists", "zones") and any(
            e["name"] == name for e in self.desired[kind]
        )
        if adds and self.check:
            return f"(new {kind[:-1]} {name})"
        _fail(f"{name!r} is not one of UniFi's {kind}")

    def to_api(self, value):
        """A policy from the files as an API body: names back to IDs."""
        if isinstance(value, list):
            return [self.to_api(v) for v in value]
        if not isinstance(value, dict):
            return value
        out = {}
        for k, v in value.items():
            if k == "zone":
                out["zoneId"] = self.resolve("zones", v)
            elif k == "trafficMatchingList":
                out["trafficMatchingListId"] = self.resolve("lists", v)
            elif k == "vpnServers":
                out["vpnServerIds"] = [self.resolve("vpnServers", n) for n in v]
            else:
                out[k] = self.to_api(v)
        return out

    def stage_lists(self):
        current = {e["name"]: e for e in self.state["model"]["lists"]}
        for d in self.desired["lists"]:
            body = {k: d[k] for k in ("name", "type", "items") if k in d}
            c = current.get(d["name"])
            if c is None:
                self.op(
                    "POST",
                    "traffic-matching-lists",
                    f"create list {d['name']}",
                    ("list", d["name"]),
                    body,
                    _changes({}, body),
                )
            elif ch := _changes(c, d):
                path = f"traffic-matching-lists/{self.state['ids']['lists'][d['name']]}"
                about = ("list", d["name"])
                self.op("PUT", path, f"update list {d['name']}", about, body, ch)

    def stage_zones(self):
        current = {e["name"]: e for e in self.state["model"]["zones"]}
        first = len(self.ops)
        gains = set()
        for d in self.desired["zones"]:
            name, c = d["name"], current.get(d["name"])
            meta = self.state["zoneMeta"].get(name, {})
            ch = _changes(c or {}, d, ignore=("metadata",))
            if any(
                set(d.get(kind, [])) - set((c or {}).get(kind, []))
                for kind in ZONE_MEMBERS
            ):
                gains.add(name)
            if c is not None and meta.get("configurable") is False:
                if ch:
                    _fail(
                        f"zone {name} can't be changed in UniFi; undo this in zones.yml: {'; '.join(ch)}"
                    )
                continue
            if d.get("unnamedMembers"):
                _fail(
                    f"zone {name}: unnamedMembers only appears in zones UniFi won't let anyone change"
                )
            ids = [
                self.resolve(kind, n) for kind in ZONE_MEMBERS for n in d.get(kind, [])
            ]
            body = {"name": name, "networkIds": sorted(ids)}
            if c is None:
                self.op(
                    "POST",
                    "firewall/zones",
                    f"create zone {name}",
                    ("zone", name),
                    body,
                    ch,
                )
            elif ch:
                self.op(
                    "PUT",
                    f"firewall/zones/{self.state['ids']['zones'][name]}",
                    f"update zone {name}",
                    ("zone", name),
                    body,
                    ch,
                )
        # UniFi won't take a network out of a zone; it moves when another zone claims
        # it. So the zones that gain one go first.
        self.ops[first:] = sorted(
            self.ops[first:], key=lambda o: o["about"][1] not in gains
        )

    def _label(self, p):
        return f"{p['source']['zone']} -> {p['destination']['zone']}: {p['name']}"

    def stage_policies(self):
        current = {_pkey(e): e for e in self.state["model"]["policies"]}
        for d in self.desired["policies"]:
            key, c = _pkey(d), current.get(_pkey(d))
            body = self.to_api({k: v for k, v in d.items() if k != AFTER})
            ch = _changes(
                {k: v for k, v in (c or {}).items() if k != AFTER},
                {k: v for k, v in d.items() if k != AFTER},
            )
            if c is None:
                self.op(
                    "POST",
                    "firewall/policies",
                    f"create policy {self._label(d)}",
                    _about(d),
                    body,
                    ch,
                )
            elif ch:
                path = f"firewall/policies/{self.state['ids']['policies'][key]}"
                label = f"update policy {self._label(d)}"
                self.op("PUT", path, label, _about(d), body, ch)

    def _unmanaged_policies(self):
        wanted = {_pkey(d) for d in self.desired["policies"]}
        return [p for p in self.state["model"]["policies"] if _pkey(p) not in wanted]

    def stage_prune_policies(self, prune):
        for p in self._unmanaged_policies():
            self.notes.append(
                f"policy {self._label(p)} is in UniFi but not in policies.yml"
            )
            if prune:
                path = f"firewall/policies/{self.state['ids']['policies'][_pkey(p)]}"
                self.op("DELETE", path, f"delete policy {self._label(p)}", _about(p))

    def stage_order(self):
        names = {i: json.loads(k)[2] for k, i in self.state["ids"]["policies"].items()}
        wanted = {}
        for d in self.desired["policies"]:
            wanted.setdefault(_pair(d), {g: [] for g in GROUPS})[
                AFTER if d.get(AFTER) else GROUPS[0]
            ].append(d)
        stray = {_pair(p) for p in self._unmanaged_policies()}
        for pair, groups in wanted.items():
            src, dst = json.loads(pair)
            if pair in stray:
                self.notes.append(
                    f"{src} -> {dst}: rule order left alone, because it has policies not in policies.yml"
                )
                continue
            want = {g: [self._policy_id(p) for p in groups[g]] for g in GROUPS}
            have = self.state["orderings"].get(pair, {g: [] for g in GROUPS})
            if want != have:
                ch = [
                    f"{g}: {[names.get(i, i) for i in have[g]]} -> {[p['name'] for p in groups[g]]}"
                    for g in GROUPS
                    if want[g] != have[g]
                ]
                query = f"sourceFirewallZoneId={self.resolve('zones', src)}&destinationFirewallZoneId={self.resolve('zones', dst)}"
                self.op(
                    "PUT",
                    f"firewall/policies/ordering?{query}",
                    f"rule order {src} -> {dst}",
                    ("pair", src, dst),
                    {"orderedFirewallPolicyIds": want},
                    ch,
                )

    def _policy_id(self, p):
        key = _pkey(p)
        if key in self.state["ids"]["policies"]:
            return self.state["ids"]["policies"][key]
        if self.check:
            return f"(new policy {p['name']})"
        _fail(f"policy {self._label(p)} wasn't created")

    def stage_prune_zones(self, prune):
        wanted = {d["name"] for d in self.desired["zones"]}
        for name, meta in sorted(self.state["zoneMeta"].items()):
            if name not in wanted and meta.get("origin") == USER:
                self.notes.append(f"zone {name} is in UniFi but not in zones.yml")
                if prune:
                    self.op(
                        "DELETE",
                        f"firewall/zones/{self.state['ids']['zones'][name]}",
                        f"delete zone {name}",
                        ("zone", name),
                    )

    def stage_prune_lists(self, prune):
        wanted = {d["name"] for d in self.desired["lists"]}
        for name, i in sorted(self.state["ids"]["lists"].items()):
            if name not in wanted:
                self.notes.append(
                    f"list {name} is in UniFi but not in traffic-matching-lists.yml"
                )
                if prune:
                    self.op(
                        "DELETE",
                        f"traffic-matching-lists/{i}",
                        f"delete list {name}",
                        ("list", name),
                    )

    def stage_flows(self):
        """Flows on for the policies UniFi made. This call can't change what they match."""
        if not self.flows:
            return
        off = [
            p for p in self.state["unifiPolicies"] if not p[FLOWS] and not _no_flows(p)
        ]
        for p in off:
            self.op(
                "PATCH",
                f"firewall/policies/{p['id']}",
                f"report flows {p['label']}",
                ("flows", p["label"]),
                {FLOWS: True},
                [f"{FLOWS}: false -> true"],
            )
        for origin, what in ((SYSTEM, "built-in"), (DERIVED, "derived")):
            if n := sum(p["origin"] == origin for p in off):
                self.notes.append(f"flows: off -> on for {n} {what} policies")


def unifi_plan(desired, state, stage, prune=False, check=False, flows=False):
    """The API calls for one stage ('all' for every stage), plus notes.

    desired: the files' zones, policies and lists. Each op is method, path (under
    the site), label, body and changes; nothing here talks to UniFi.
    """
    plan = _Plan(desired, state, check, flows)
    for s in STAGES if stage == "all" else [stage]:
        if s not in STAGES:
            _fail(f"unknown stage {s!r}")
        method = getattr(plan, "stage_" + s.replace("-", "_"))
        method(prune) if s.startswith("prune-") else method()
    return {"ops": plan.ops, "notes": plan.notes}


def _lists_in(value):
    """Names of the traffic matching lists a policy uses."""
    if isinstance(value, list):
        return {n for v in value for n in _lists_in(v)}
    if not isinstance(value, dict):
        return set()
    own = {value["trafficMatchingList"]} if "trafficMatchingList" in value else set()
    return own.union(*(_lists_in(v) for v in value.values()))


def _members(zones):
    return {
        z["name"]: {(kind, n) for kind in ZONE_MEMBERS for n in z.get(kind) or []}
        for z in zones
    }


def unifi_protected(desired, state, protected, prune=False):
    """The planned changes that touch a protected path, as 'change (path: why)'.

    protected: entries of source, destination (zones) and why. A path is touched by
    any change to its policies or their order, to who is in either zone, or to a
    list its policies use. Judges the whole push at once, so it can be stopped
    before anything is sent.
    """
    if not isinstance(protected, list) or not protected:
        _fail("protected.yml lists no paths; it needs at least one")
    now, want = state["model"], {k: desired.get(k) or [] for k in ("zones", "policies")}
    known = {z["name"] for z in now["zones"]}
    for e in protected:
        if not isinstance(e, dict) or set(e) != {"source", "destination", "why"}:
            _fail(f"protected.yml: {e} needs exactly source, destination and why")
        for zone in (e["source"], e["destination"]):
            if zone not in known:
                _fail(f"protected.yml: {zone!r} is not one of UniFi's zones")

    before, after = _members(now["zones"]), _members(want["zones"])
    out = []
    for op in unifi_plan(desired, state, "all", prune, check=True)["ops"]:
        kind, name = op["about"][0], op["about"][1]
        for e in protected:
            path = (e["source"], e["destination"])
            if kind == "pair":
                hit = tuple(op["about"][1:]) == path
            elif kind == "zone":
                # Also another zone taking (or giving) one of this path's networks.
                moved = before.get(name, set()) ^ after.get(name, set())
                hit = name in path or any(
                    moved & (before.get(z, set()) | after.get(z, set())) for z in path
                )
            else:
                hit = any(
                    _about(p)[1:] == path and name in _lists_in(p)
                    for p in now["policies"] + want["policies"]
                )
            if hit:
                out.append(f"{op['label']} ({path[0]} -> {path[1]}: {e['why']})")
    return out


class FilterModule:
    def filters(self):
        return {
            "unifi_join": unifi_join,
            "unifi_named": unifi_named,
            "unifi_names": unifi_names,
            "unifi_pages": unifi_pages,
            "unifi_pairs": unifi_pairs,
            "unifi_plan": unifi_plan,
            "unifi_protected": unifi_protected,
            "unifi_state": unifi_state,
        }
