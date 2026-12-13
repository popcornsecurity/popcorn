#!/bin/sh
# Local installation only. Plugin contents stay under the chosen marketplace.
set -eu
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
PATH="$PATH:/opt/homebrew/bin:/usr/local/bin:$HOME/.local/bin"
export PATH
cd "$here"
client=${1:-}
case "$client" in
  codex|claude) ;;
  *) echo "Choose claude or codex." >&2; exit 2 ;;
esac
if ! command -v "$client" >/dev/null 2>&1; then
  echo "The $client client executable is missing. Install the client or add this folder as a local plugin marketplace in your client." >&2
  exit 1
fi
printf 'Install Popcorn from %s for %s? No AWS connection or project edits. [y/N] ' "$here" "$client"
read -r answer
case "$answer" in y|Y|yes|Yes) ;; *) exit 0 ;; esac
if command -v shasum >/dev/null 2>&1; then shasum -a 256 -c SHA256SUMS > /dev/null
else sha256sum -c SHA256SUMS > /dev/null; fi
case "$client" in
  codex)
    codex plugin marketplace add "$here"
    codex plugin add popcorn@popcorn-local
    ;;
  claude)
    claude plugin marketplace add "$here"
    claude plugin install popcorn@popcorn-local
    ;;
esac
echo 'Open a fresh local conversation and ask “Show me a Popcorn demo.” Keep this marketplace folder in place for updates.'
