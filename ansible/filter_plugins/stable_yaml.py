"""to_stable_yaml filter: YAML for exported data that is diffed and linted.

Keys are sorted, lists are indented under their key (as yamllint expects),
lines aren't wrapped, and the document starts with ---.
"""

import json

import yaml


class _IndentedListDumper(yaml.SafeDumper):
    """SafeDumper that indents block lists under their parent key."""

    def increase_indent(self, flow=False, indentless=False):
        return super().increase_indent(flow, False)


def to_stable_yaml(data):
    """Serialize JSON-like data as stable, lint-clean YAML."""
    plain = json.loads(json.dumps(data))
    return yaml.dump(
        plain,
        Dumper=_IndentedListDumper,
        default_flow_style=False,
        sort_keys=True,
        allow_unicode=True,
        width=1000,
        indent=2,
        explicit_start=True,
    )


class FilterModule:
    """Ansible filter plugin entry point."""

    def filters(self):
        return {"to_stable_yaml": to_stable_yaml}
