#!/usr/bin/env bash
# bw-backup.sh - monthly offline backup of the Bitwarden vault.
#
# Makes a password-protected encrypted export on a USB stick, keeps the
# newest 3, and locks the vault again. Stores no secrets: it asks for the
# master passphrase and the export password every time.
#
# Usage:  ./bw-backup.sh [/Volumes/STICKNAME]      (default /Volumes/BWBACKUP)
# Needs:  Bitwarden CLI (brew install bitwarden-cli) and jq (brew install jq)

set -euo pipefail

DEST="${1:-/Volumes/BWBACKUP}"
KEEP=3

die() { echo "Error: $*" >&2; exit 1; }

command -v bw >/dev/null || die "Bitwarden CLI not found. Install it with: brew install bitwarden-cli"
command -v jq >/dev/null || die "jq not found. Install it with: brew install jq"
[ -d "$DEST" ] || die "$DEST isn't mounted. Plug in the backup stick, or pass its path."

SESSION=""
cleanup() {
  bw lock >/dev/null 2>&1 || true
  unset SESSION EXPORT_PW EXPORT_PW2 BW_SESSION
}
trap cleanup EXIT

case "$(bw status | jq -r .status)" in
  unauthenticated)
    echo "Logging in to Bitwarden (master passphrase, then two-step code)."
    SESSION="$(bw login --raw)" ;;
  locked)
    echo "Unlocking the vault."
    SESSION="$(bw unlock --raw)" ;;
  unlocked)
    die "The CLI vault is already unlocked in another session. Run 'bw lock' and try again." ;;
esac
[ -n "$SESSION" ] || die "Couldn't unlock the vault."

echo "Syncing so the export is current."
bw sync --session "$SESSION" >/dev/null

# The export password is what you'll need to restore. Keep it on the paper sheet.
read -r -s -p "Export password: " EXPORT_PW; echo
read -r -s -p "Same again: " EXPORT_PW2; echo
[ "$EXPORT_PW" = "$EXPORT_PW2" ] || die "Passwords don't match."
[ ${#EXPORT_PW} -ge 16 ] || die "Use at least 16 characters for the export password."

FILE="$DEST/bitwarden-$(date +%Y-%m-%d).json"
bw export --format encrypted_json --password "$EXPORT_PW" --output "$FILE" --session "$SESSION" >/dev/null

# Check the file is a password-protected export, not an empty or plain one.
jq -e '.encrypted == true and .passwordProtected == true' "$FILE" >/dev/null \
  || die "The export at $FILE doesn't look password-protected. Don't rely on it."
echo "Saved $FILE ($(du -h "$FILE" | cut -f1 | tr -d ' '))."

# Keep only the newest $KEEP exports.
ls -1t "$DEST"/bitwarden-*.json 2>/dev/null | tail -n +$((KEEP + 1)) | while read -r old; do
  rm -f "$old" && echo "Removed old export $(basename "$old")."
done

echo "Done. The vault is locked again. Eject the stick with: diskutil eject \"$DEST\""
