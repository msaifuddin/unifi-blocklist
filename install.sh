#!/bin/bash
#
# Installer / updater for unifi-blocklist. Run on the gateway as root:
#
#   curl -fsSL https://raw.githubusercontent.com/msaifuddin/unifi-blocklist/main/install.sh | bash
#
# Re-running it updates the scripts and keeps your settings
# (blocklist.conf, categories.enabled, custom-block.list, state/).
#
# Installs the newest release by default. TAG=v1.1.0 installs a specific
# release, BRANCH=main the current development version.
#
# Everything is downloaded and checked before any installed file is replaced.

set -euo pipefail

REPO="msaifuddin/unifi-blocklist"
TAG="${TAG:-}"
BRANCH="${BRANCH:-}"
DEST="${DEST:-/data/unifi-blocklist}"
FILES="blocklist.sh install.sh categories.list blocklist.conf.example blockpage.html README.md LICENSE systemd"

answers() { [ "$(curl -sI --connect-timeout 5 --max-time 8 -o /dev/null -w '%{http_code}' "$1" 2>/dev/null)" != 000 ]; }

# Stop with the likely reason instead of a bare curl error. $1 = what failed.
download_failed() {
  echo
  echo "$1"
  if [ -f "$DEST/blocklist.sh" ]; then echo "Nothing was changed. The installed version keeps working."; else echo "Nothing was installed."; fi
  echo
  if answers https://github.com/; then
    echo "Problem     : GitHub answers, but this download failed. It may be a temporary"
    echo "              problem or a limit on GitHub's side, or the version doesn't exist."
    echo "Check       : https://github.com/$REPO/releases"
  elif [ "$(curl -sI --connect-timeout 5 --max-time 8 -o /dev/null https://github.com/ 2>/dev/null; echo $?)" = 60 ]; then
    echo "Problem     : secure connections (HTTPS) to GitHub fail."
    echo "Check       : the gateway's clock (now $(date '+%F %H:%M %Z')), or a firewall or ISP"
    echo "              that intercepts HTTPS"
    echo "Test        : curl -sSI https://github.com | head -1"
  elif ! answers https://1.1.1.1/ && ! answers https://8.8.8.8/; then
    echo "Problem     : this gateway seems to have no internet connection."
    echo "Check       : the internet status in UniFi, or your ISP"
    echo "Test        : ping -c 3 1.1.1.1"
  elif ! getent hosts github.com >/dev/null; then
    echo "Problem     : the internet connection works, but DNS on this gateway doesn't."
    echo "Check       : the DNS servers of your internet (WAN) connection in UniFi"
    echo "Test        : dig +short github.com   (should print an address)"
  else
    echo "Problem     : GitHub can't be reached. The internet connection works, so this"
    echo "              is usually temporary."
    echo "Check       : https://www.githubstatus.com"
    echo "Test        : curl -sSI https://github.com | head -1"
  fi
  echo "Then run the same command again."
  exit 1
}

# Newest stable release: from the API, or from the website's redirect when the
# API's hourly limit is reached.
find_release() {
  local json
  # Read the whole response first: grep -m1 on the pipe can cut curl off ("Failed writing body").
  json="$(curl -fsS --connect-timeout 10 --max-time 20 -H 'Accept: application/vnd.github+json' "https://api.github.com/repos/${REPO}/releases/latest" 2>/dev/null || true)"
  TAG="$(grep -o -m1 '"tag_name": *"[^"]*"' <<< "$json" | sed -E 's/.*"([^"]*)"$/\1/' || true)"
  [ -n "$TAG" ] || TAG="$(curl -fsSLI --connect-timeout 10 --max-time 20 -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest" 2>/dev/null | sed 's#.*/##' || true)"
  [[ "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]
}

# In a function, so that a cut-off download of this script runs nothing.
main() {
  local ref src f download
  [ "$(id -u)" = 0 ] || { echo "Please run as root (ssh root@<gateway-ip>)."; exit 1; }
  [ -d "$(dirname "$DEST")" ] || { echo "$(dirname "$DEST") not found: this does not look like a UniFi OS gateway."; exit 1; }

  tmp="$(mktemp -d)"
  new=""
  trap 'rm -rf "$tmp" ${new:+"$new"}' EXIT
  exec 7>/run/unifi-blocklist-install.lock
  flock -n 7 || { echo "Another installation or upgrade is running. Try again when it has finished."; exit 1; }

  if [ -z "$TAG" ] && [ -z "$BRANCH" ]; then
    find_release || download_failed "Could not look up the latest release."
  fi
  if [ -n "$TAG" ]; then ref="tags/${TAG}"; echo "Downloading ${REPO} release ${TAG}..."
  else ref="heads/${BRANCH}"; echo "Downloading ${REPO} (${BRANCH})..."; fi
  # Show transfer progress on an interactive terminal, keeping pipes and logs clean.
  download=(-fsSL)
  if [ -t 2 ]; then download=(-fL --progress-bar); fi
  curl "${download[@]}" --retry 2 --connect-timeout 10 --max-time 300 -o "$tmp/archive.tar.gz" "https://github.com/${REPO}/archive/refs/${ref}.tar.gz" \
    || download_failed "Could not download ${REPO} ${TAG:-$BRANCH}."
  mkdir "$tmp/files"
  tar -xzf "$tmp/archive.tar.gz" -C "$tmp/files" 2>/dev/null || download_failed "The download is incomplete."
  src="$(find "$tmp/files" -mindepth 1 -maxdepth 1 -type d | head -1)"
  for f in $FILES; do
    [ -e "$src/$f" ] || download_failed "The download is incomplete ($f is missing)."
  done
  bash -n "$src/blocklist.sh" || download_failed "The download is damaged."

  echo "Installing files and preserving settings..."
  # Copy everything next to the installed files first, so a full disk can't leave half
  # an update. Renaming then replaces each file in one step, also while it is in use.
  mkdir -p "$DEST/systemd"
  new="$(mktemp -d "$DEST/.new.XXXXXX")"
  for f in $FILES; do
    cp -r "$src/$f" "$new/$f" || { echo "Could not write to $DEST (disk full?). The installed files were not changed."; exit 1; }
  done
  chmod +x "$new/blocklist.sh" "$new/install.sh"
  for f in $FILES; do
    if [ -d "$new/$f" ]; then mv -f "$new/$f"/* "$DEST/$f/"; else mv -f "$new/$f" "$DEST/$f"; fi
  done
  echo "Installed files to $DEST"
  echo

  "$DEST/blocklist.sh" install
  echo
  echo "Done ($("$DEST/blocklist.sh" version)). Pick categories with:  $DEST/blocklist.sh menu"
}

main "$@"
