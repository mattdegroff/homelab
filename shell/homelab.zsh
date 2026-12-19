# homelab.zsh - shell settings for homelab work.
# Sourced from ~/.zprofile (bootstrap.sh adds that line). Kept in Git, so no secrets here.

# Homebrew
if [ -x /opt/homebrew/bin/brew ]; then
  eval "$(/opt/homebrew/bin/brew shellenv)"
elif [ -x /usr/local/bin/brew ]; then
  eval "$(/usr/local/bin/brew shellenv)"
fi

# Personal scripts (bootstrap.sh links the repo's scripts here)
export PATH="$HOME/bin:$PATH"

# SSH keys come from the Bitwarden desktop app's SSH agent.
# The Mac App Store build keeps its socket inside the app's container.
if [ -d /Applications/Bitwarden.app/Contents/_MASReceipt ]; then
  export SSH_AUTH_SOCK="$HOME/Library/Containers/com.bitwarden.desktop/Data/.bitwarden-ssh-agent.sock"
else
  export SSH_AUTH_SOCK="$HOME/.bitwarden-ssh-agent.sock"
fi

# Shortcuts
alias homelab='cd ~/homelab'
# Host shortcuts contain addresses, so they live in the private repo.
[ -f "$HOME/homelab-private/shell/aliases.zsh" ] && source "$HOME/homelab-private/shell/aliases.zsh"
