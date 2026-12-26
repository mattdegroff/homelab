# Homelab

Ansible-managed Proxmox homelab. This repo is **public** and holds code only.
Ansible code lives in `ansible/`.

Environment data (inventory, group_vars, host_vars, the vault, UniFi exports)
lives in the private repo at `~/homelab-private`; `ansible/ansible.cfg` points
there. `examples/inventory/` shows the same layout with placeholder values and is
what CI uses. Never put real IPs, hostnames beyond role names, domains, exports or
secrets in this repo, its commits or its PRs.

@~/homelab-private/CLAUDE.md

## Conventions
- Hosts: `<role><two digits>`, lowercase (`dns01`, `acme01`). The same name is the Proxmox hostname, the inventory name and the DNS record.
- Container ID (`ct_vmid`): VLAN number + last IP octet.
- Every container runs Debian 13 (`ct_template`). `ct-create.yml` builds a container from its inventory entry and `host_vars/<name>.yml`, then runs `ct-harden.yml`, which hardens it.
- `dns-records.yml` creates A, PTR and CNAME records in Technitium from the inventory and `group_vars/all/dns.yml`. It never deletes anything; it lists records it doesn't manage.
- `unifi-export.yml` is read-only toward UniFi and writes `unifi/` next to the inventory (the private repo).
- `unifi-push.yml` pushes `unifi/` back with the write key. It never changes UniFi's built-in or derived policies, except to turn on their flow reporting when `unifi_flows_every_policy` is set, and deletes only with `-e unifi_prune=true`. Changes touching a path in `unifi/protected.yml` (the lockout guard) need `-e unifi_allow_protected=true`; never pass it unless the user asked for that change. `examples/unifi/` shows the format; `tests/` tests the planning against it.
- `unifi-backup.yml` copies the newest full console backup (`.unifi`) to `~/homelab-backups/unifi` over SSH, read-only toward UniFi. Backups are secrets: never commit them.

## Secrets
- Secrets live in the private repo's `inventory/group_vars/all/vault.yml`. `ansible/vault-pass.sh` gets the vault password from Bitwarden (`export BW_SESSION=$(bw unlock --raw)` first).
- Never print, decrypt or commit secrets in plaintext.

## Workflow
- Make every change on its own branch, with a PR, in whichever repo it belongs to.
- Before committing, run `ansible-lint` and `ansible-playbook --syntax-check` on the playbooks you changed, and `ruff check` and `ruff format --check` on any Python (`ansible/filter_plugins/`, `tests/`). If you touched `filter_plugins/unifi.py`, also run `python tests/test_unifi.py` with Ansible's Python.
- Run playbooks with `-l` and `--check --diff` first.
- `baseline.yml` (Proxmox nodes) needs `-K`: the admin user's sudo asks for a password there. On containers it doesn't.
