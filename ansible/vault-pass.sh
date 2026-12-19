#!/usr/bin/env bash
# Hands Ansible the Vault password from Bitwarden. Unlock first: export BW_SESSION=$(bw unlock --raw)
bw get password "Ansible Vault (homelab)"
