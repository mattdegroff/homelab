#!/usr/bin/env bash
# bootstrap.sh - set up a Mac for homelab work in one go.
#
# Run it on this Mac:
#   bash ~/homelab/bootstrap.sh
# On a new Mac, one command (raw URL of the gist copy of this file):
#   bash -c "$(curl -fsSL <raw gist URL>)"
#
# Safe to run again: each step skips what's already done.
# To use a different repo for a one-off run: HOMELAB_REPO=user/repo bash bootstrap.sh

set -euo pipefail

REPO="${HOMELAB_REPO:-mattdegroff/homelab}"
DIR="$HOME/homelab"

say() { printf '\n==> %s\n' "$*"; }
die() { echo "Error: $*" >&2; exit 1; }

[ "$(uname)" = "Darwin" ] || die "This script is for macOS."

# 1. Homebrew
if ! command -v brew >/dev/null 2>&1 && [ ! -x /opt/homebrew/bin/brew ] && [ ! -x /usr/local/bin/brew ]; then
  say "Installing Homebrew (asks for your Mac password)"
  /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
fi
BREW=/opt/homebrew/bin/brew
[ -x "$BREW" ] || BREW=/usr/local/bin/brew
eval "$("$BREW" shellenv)"   # for this run; new shells get it from shell/homelab.zsh

# 2. GitHub access
say "Installing git and the GitHub CLI"
brew install git gh
if ! gh auth status >/dev/null 2>&1; then
  say "Logging in to GitHub (a browser window opens)"
  gh auth login --hostname github.com --git-protocol https --web
fi
gh auth setup-git

# Commits need a name and email; use your GitHub login and private noreply address.
if [ -z "$(git config --global user.name || true)" ]; then
  LOGIN="$(gh api user --jq .login)"
  git config --global user.name "$LOGIN"
  git config --global user.email "$(gh api user --jq .id)+$LOGIN@users.noreply.github.com"
fi

# 3. The homelab repo
if [ -d "$DIR/.git" ]; then
  say "Updating $DIR"
  git -C "$DIR" pull --ff-only
elif gh repo view "$REPO" >/dev/null 2>&1; then
  say "Cloning $REPO into $DIR"
  gh repo clone "$REPO" "$DIR"
elif [ -d "$DIR" ]; then
  say "Creating private repo $REPO from $DIR"
  git -C "$DIR" init -b main
  git -C "$DIR" add -A
  git -C "$DIR" commit -m "Initial homelab repo"
  gh repo create "$REPO" --private --source "$DIR" --push
else
  die "$REPO doesn't exist on GitHub and there's no $DIR to create it from."
fi

# 3b. The private data repo (inventory, settings, vault). Only its owner can
# clone it; anyone else can start from examples/inventory instead.
PRIVATE_REPO="${HOMELAB_PRIVATE_REPO:-mattdegroff/homelab-private}"
PRIVATE_DIR="$HOME/homelab-private"
if [ -d "$PRIVATE_DIR/.git" ]; then
  say "Updating $PRIVATE_DIR"
  git -C "$PRIVATE_DIR" pull --ff-only
elif gh repo view "$PRIVATE_REPO" >/dev/null 2>&1; then
  say "Cloning $PRIVATE_REPO into $PRIVATE_DIR"
  gh repo clone "$PRIVATE_REPO" "$PRIVATE_DIR"
else
  say "No access to $PRIVATE_REPO: copy $DIR/examples/inventory to $PRIVATE_DIR/inventory to start your own"
fi

# 4. Tools
say "Installing tools from the Brewfile"
brew bundle --file "$DIR/Brewfile"

# 5. Scripts in ~/bin, and shell settings from the repo
mkdir -p "$HOME/bin"
for s in "$DIR"/scripts/*.sh; do
  [ -e "$s" ] || continue
  chmod +x "$s"
  ln -sf "$s" "$HOME/bin/$(basename "$s")"
done
# ~/.zprofile only sources the repo's file; everything else in it is left alone.
if ! grep -qsF 'homelab/shell/homelab.zsh' "$HOME/.zprofile"; then
  say "Adding homelab shell settings to ~/.zprofile"
  printf '\n# Homelab shell settings, kept in the homelab repo\n[ -f "$HOME/homelab/shell/homelab.zsh" ] && source "$HOME/homelab/shell/homelab.zsh"\n' >> "$HOME/.zprofile"
fi

# 6. Ansible collections, into ~/.ansible/collections where both Homebrew's
# ansible and its separate ansible-lint can find them. --force because galaxy
# otherwise counts the copies bundled with Homebrew's ansible, which
# ansible-lint can't see.
if [ -f "$DIR/ansible/requirements.yml" ]; then
  say "Installing Ansible collections"
  ansible-galaxy collection install -r "$DIR/ansible/requirements.yml" \
    -p "$HOME/.ansible/collections" --force
fi

say "Done. Open a new Terminal window, then:"
echo "  - Sign in to the Bitwarden app"
echo "  - Run bw-backup.sh with the backup stick plugged in"
