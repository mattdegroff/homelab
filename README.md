# homelab

Infrastructure as code for a small Proxmox homelab, written in Ansible:

- **Proxmox nodes** with a hardened baseline: admin accounts, key-only SSH and an allow-list for the web interface.
- **Debian 13 LXC containers**, each built from its inventory entry through the Proxmox API, then hardened: automatic updates, a locked-down SSH and source-restricted keys.
- **A two-node Technitium DNS cluster**, whose records are kept in step with the inventory.
- **A Let's Encrypt wildcard certificate**, renewed through Cloudflare DNS and delivered to the services that use it.
- **The UniFi zone-based firewall**, kept as YAML: it's exported, edited in a pull request, previewed as a diff and pushed back.

This repository holds the code only. The data that describes the real lab (addresses,
names, the vault, the firewall export) lives in a private repository; see
[Code and data](#code-and-data-two-repositories).

## Architecture

```mermaid
flowchart TB
    subgraph github["GitHub"]
        direction LR
        public["homelab<br/>public: code"]
        private["homelab-private<br/>private: data, vault"]
        ci["CI on GitHub-hosted runners<br/>lint, syntax check, tests<br/>against examples/"]
    end

    internet(("Internet"))
    certs["Let's Encrypt<br/>DNS-01 via Cloudflare"]

    admin["Admin Mac<br/>Ansible"]
    udm{{"UniFi gateway<br/>zone-based firewall"}}

    subgraph clientzones["Client and VPN zones"]
        direction LR
        clients["Trusted devices, IoT, guests"]
        vpn["Remote VPN clients"]
    end

    subgraph servers["Servers zone"]
        direction TB
        subgraph proxmox["Proxmox cluster"]
            direction LR
            pve01["pve01"]
            pve02["pve02"]
        end
        subgraph containers["Debian 13 LXC containers"]
            direction LR
            acme01["acme01<br/>acme.sh"]
            dns02["dns02<br/>Technitium, cluster primary"]
            dns01["dns01<br/>Technitium"]
        end
    end

    subgraph storage["Storage zone"]
        nas01[("nas01<br/>Synology NAS")]
    end

    public -->|"pull requests"| ci
    public & private -->|"git pull"| admin

    internet ~~~ certs
    internet <-->|"WAN"| udm
    udm <-->|"policies between zones"| clientzones
    udm <--> servers

    admin -->|"UniFi API"| udm
    admin -->|"Proxmox API"| proxmox
    admin -->|"SSH, Technitium API"| containers

    proxmox -->|"runs"| containers
    nas01 -->|"container templates"| proxmox
    dns02 <-->|"cluster sync"| dns01
    acme01 -->|"certificate"| dns02 & dns01 & nas01
    certs -.->|"wildcard certificate"| acme01
```

The diagram is simplified: the real zones, networks and addresses are in the private
repository. CI has no path into the lab. It runs only on GitHub's own runners, against
the made-up data in [`examples/`](examples/). Every change to the lab is applied
from the admin machine.

## What's here

| Playbook | Does |
|---|---|
| `ansible/baseline.yml` | Proxmox node baseline: admin accounts, key-only SSH, web interface allow-list, DNS |
| `ansible/pve-network.yml` | Network config of the Proxmox nodes from one VLAN list: NICs, bridges, VLANs and bonds. A node goes back to its old config by itself if it loses its connection |
| `ansible/healthcheck.yml` | Reads cluster quorum, effective SSH settings and the web allow-list |
| `ansible/ct-create.yml` | Builds a Debian 13 LXC container through the Proxmox API, then hardens it |
| `ansible/ct-harden.yml` | Container hardening: updates, unattended upgrades, SSH lock-down, `from=`-restricted keys |
| `ansible/dns.yml` | Installs Technitium DNS Server |
| `ansible/dns-records.yml` | Keeps Technitium A/PTR/CNAME records in step with the inventory; lists records it doesn't manage, never deletes them |
| `ansible/acme.yml` | Wildcard certificate via acme.sh and Cloudflare DNS; delivers it to services with a restricted account |
| `ansible/ssdp-relay.yml` | Small relay that lets an app find listed devices on another VLAN (SSDP discovery), such as a Roku; it passes on searches and their answers, and routes nothing |
| `ansible/unifi-export.yml` | Read-only export of the UniFi firewall (zones, policies, address and port lists) to sorted YAML |
| `ansible/unifi-push.yml` | Pushes those files back to UniFi: lists, zones, policies and rule order; deletes only with `-e unifi_prune=true`. Can also make sure every policy, built-in ones included, reports its traffic in Flows |
| `ansible/unifi-backup.yml` | Copies the gateway's newest automatic UniFi console backup to the admin machine over SSH, verifies it and keeps the last 10 |

Host names follow `<role><two digits>` (`dns01`, `acme01`). The same name is used for
the Proxmox host, the inventory and the DNS record.

## Code and data: two repositories

| | `homelab` (this repo, public) | `homelab-private` |
|---|---|---|
| Holds | Playbooks, filter plugins, tests, CI, examples | Inventory, `group_vars`, `host_vars`, the ansible-vault file, the UniFi firewall export |
| Who can read it | Anyone | The owner only |
| CI | GitHub-hosted runners, example data only | None |

Why split them:

- **The code is worth sharing; the data isn't.** Addresses, host names, the domain and the
  firewall rules describe one specific network. Keeping them out of a public repo
  avoids handing out a map of it.
- **The same code can run against different data.** The playbooks read whatever
  inventory `ansible/ansible.cfg` points at. Locally that is the private repo; in CI
  it's [`examples/inventory/`](examples/inventory/). Production config-as-code is
  usually built the same way.
- **Secrets never touch the public repo.** The vault lives in the private repo. Its
  password comes from Bitwarden at run time (`ansible/vault-pass.sh`) and is never
  stored on disk.

## How changes flow

```mermaid
flowchart LR
    branch["Branch"] --> pr["Pull request"]
    pr --> ci{"CI passes?"}
    ci -->|"no"| branch
    ci -->|"yes"| plan["Plan:<br/>--check --diff"]
    plan --> review{"Diff as<br/>expected?"}
    review -->|"no"| branch
    review -->|"yes"| merge["Merge to main"]
    merge --> apply["Apply:<br/>run the playbook"]
    apply --> verify["Verify:<br/>second run changes nothing"]
```

1. **Branch and pull request.** Every change, to code or to data, goes on its own
   branch with a pull request in the repo it belongs to. Changing a firewall rule
   means editing the YAML in `homelab-private/unifi/`. Changing a playbook means a
   PR here.
2. **CI.** In this repo, every pull request runs
   [`ansible-lint`](https://ansible.readthedocs.io/projects/lint/) (production profile),
   `ansible-playbook --syntax-check` on every playbook, `ruff` on the Python, and
   `pytest` on the UniFi planning logic and the SSDP relay, which also gets real packets
   between throwaway network namespaces. All of it runs against `examples/`. A ruleset
   on `main` requires a pull request and a passing CI run before merging.
3. **Plan.** With the branch checked out, run the playbook with `--check --diff`
   (and `-l <host>` for host playbooks) from the admin machine. Nothing is changed;
   the output shows exactly what would be. `unifi-push.yml --check` lists every
   firewall change field by field, for example `loggingEnabled: true -> false`.
   Merge only when the plan matches what the pull request says it does.
4. **Apply.** From `main`, run the same playbook without `--check`. `unifi-push.yml` applies changes
   in stages (lists, zones, policies, then rule order) and reads UniFi again after each
   one. It finishes by checking that UniFi matches the files. A lockout guard comes
   first: if any change touches a path listed in `unifi/protected.yml` (the admin's own
   access), nothing is sent without `-e unifi_allow_protected=true`.
5. **Verify.** A second run should report no changes. Deletions are never automatic:
   `dns-records.yml` only lists records it doesn't manage, and `unifi-push.yml` reports
   firewall entries missing from the files until it's run with `-e unifi_prune=true`.

Applies are done by hand, after reviewing the plan; nothing deploys automatically.

## Examples

[`examples/`](examples/) contains fake data with the same layout as the private repo,
so the code can be read, linted and tested without access to the real lab:

```
examples/
├── inventory/                  # what ansible.cfg points at in CI
│   ├── inventory.ini           # pve01-02, dns01-02, acme01, ssdp-relay01 with placeholder 10.20.x.x addresses
│   ├── group_vars/all/         # DNS zone, API endpoints, a plain-text "vault" of placeholders
│   ├── group_vars/containers/  # container defaults: template, VLAN, sizes
│   ├── group_vars/proxmox/     # web interface allow-list
│   └── host_vars/              # per-container settings
└── unifi/                      # a made-up firewall export
    ├── traffic-matching-lists.yml
    ├── protected.yml           # zone pairs the lockout guard protects
    └── firewall/
        ├── zones.yml
        └── policies.yml
```

CI sets `ANSIBLE_INVENTORY` to `examples/inventory/inventory.ini` and uses a dummy vault
password, so every playbook can be syntax-checked and linted without real values.
[`tests/test_unifi.py`](tests/test_unifi.py) builds fake UniFi API responses from
`examples/unifi/` and checks the planning end to end:
- an export of those responses gives back the files exactly;
- unchanged files plan no changes;
- edits, new entries, reordering and deletions each plan exactly the right API calls;
- duplicate or unknown names are refused;
- changes that touch a protected path are caught.

To use this repo for your own lab, copy `examples/inventory/` to a private location,
fill in your own values, encrypt `vault.yml` with `ansible-vault`, and point
`inventory` in `ansible/ansible.cfg` at it.

## Setting up a Mac

`bootstrap.sh` installs Homebrew, the tools in the `Brewfile` and the Ansible
collections, and clones this repo. It also clones the private one where you have
access.

## History

This repository was recreated from a clean copy on 2026-12-19. Its earlier history
held environment data (internal IPs, hostnames and an encrypted vault) from before
that data moved to a private repository, so it wasn't carried over. Every secret
that had been in the vault was rotated.
