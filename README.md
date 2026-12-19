# homelab

Ansible for a small Proxmox homelab: hardened Debian containers, Technitium DNS,
a Let's Encrypt wildcard certificate, and the UniFi firewall kept as YAML (exported, edited, pushed back).

## What's here
| Playbook | Does |
|---|---|
| `ansible/baseline.yml` | Proxmox node baseline: admin accounts, key-only SSH, web interface allow-list, DNS |
| `ansible/healthcheck.yml` | Reads cluster quorum, effective SSH settings and the web allow-list |
| `ansible/ct-create.yml` | Builds a Debian 13 LXC container through the Proxmox API, then hardens it |
| `ansible/ct-harden.yml` | Container hardening: updates, unattended upgrades, SSH lock-down, `from=`-restricted keys |
| `ansible/dns.yml` | Installs Technitium DNS Server |
| `ansible/dns-records.yml` | Keeps Technitium A/PTR/CNAME records in step with the inventory (`--check` shows the plan) |
| `ansible/acme.yml` | Wildcard certificate via acme.sh and Cloudflare DNS; delivers it to services with a restricted account |
| `ansible/unifi-export.yml` | Read-only export of UniFi firewall zones, policies and address/port lists to sorted YAML for diffs |
| `ansible/unifi-push.yml` | Pushes those files back to UniFi: lists, zones, policies and rule order; deletes only with `-e unifi_prune=true` |

## Layout
Code is public; environment data is not. The playbooks read their inventory,
`group_vars`, `host_vars` and vault from a separate private repo
(`~/homelab-private/inventory`, set in `ansible/ansible.cfg`).
[`examples/inventory/`](examples/inventory/) has the same structure with
placeholder values. To use this repo, copy it and fill in your own.

Secrets are in an ansible-vault file whose password comes from Bitwarden
(`ansible/vault-pass.sh`).

## Checks
Every pull request runs [`ansible-lint`](https://ansible.readthedocs.io/projects/lint/)
(production profile), `ansible-playbook --syntax-check` on every playbook, and
`ruff` on the Python filter plugins, and `pytest` on the UniFi planning (against the
made-up files in `examples/unifi/`), on GitHub-hosted runners against the example
inventory. No secrets or LAN access are needed.

## Setting up a Mac
`bootstrap.sh` installs Homebrew, the tools in the `Brewfile`, the Ansible
collections, and clones this repo (and the private one, where you have access).

## History
This repository was recreated from a clean copy on 2026-12-19. Its earlier history
held environment data (internal IPs, hostnames and an encrypted vault) from before
that data moved to a private repository, so it wasn't carried over. Every secret
that had been in the vault was rotated.
