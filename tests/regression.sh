#!/bin/bash
# Offline tests. Use a temporary copy with no local configuration or gateway services.
set -eo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -r "$work"' EXIT
cp blocklist.sh categories.list "$work/"
cd "$work"
# Load functions without running the command dispatcher.
sed -e '/^case /,$d' -e 's/^BASE_DIR=.*/BASE_DIR="$PWD"/' blocklist.sh > functions.sh
source ./functions.sh
mkdir -p "$CACHE_DIR"
log() { :; }
systemctl() { echo "$timer"; }
if [ "$(uname)" = Darwin ]; then
  stat() { command stat -f %m "$3"; }
fi
expect() {
  if [ "$1" != "$2" ]; then
    echo "expected '$1', got '$2'" >&2
    exit 1
  fi
}
expect '1,234,567' "$(echo 1234567 | commas)"
timer="Tue 2026-12-15 23:20:00 AEDT 10min Tue 2026-12-15 11:05:11 AEDT 12h ago x.timer x.service"
expect '2026-12-15 23:20|10min' "$(next_update)"
timer="Fri 2026-10-09 03:53:54 UTC 1h 12min left n/a n/a x.timer x.service"
expect '2026-10-09 03:53|1h 12min' "$(next_update)"
timer='n/a n/a n/a n/a x.timer x.service'
expect '' "$(next_update)"
printf '%s\n' MALWARE PHISHING > "$ENABLED_FILE"
expect 'Feeds       : 1 selected, 1 warnings (run: blocklist.sh feeds)' "$(cmd_feeds summary)"
curl() { [ "$fixture" != offline ] && printf '%s\n' "$fixture" > "$work/raw"; }
fetch() { fetch_source hg_tif mock "$work"; }
fixture=offline
if fetch; then exit 1; fi
[[ "$(cmd_feeds)" == *"no cache: download failed"* ]]
fixture=$'a.example\nb.example\nc.example\nd.example'
fetch
expect 'Feeds       : 1 selected, 0 warnings' "$(cmd_feeds summary)"
expect 'Threats (4)' "$(category_label Threats hg_tif)"
expect 'Combined' "$(category_label Combined 'hg_tif hg_pro')"
fixture=offline
fetch
[[ "$(cmd_feeds)" == *'using cache: download failed'* ]]
fixture=a.example
fetch
[[ "$(cmd_feeds)" == *rejected* ]]
expect 'Threats (4)' "$(category_label Threats hg_tif)"
fixture='# no domains'
fetch
[[ "$(cmd_feeds)" == *'using cache:'* ]]
fixture=$'a.example\nb.example'
fetch
expect 'Threats (2)' "$(category_label Threats hg_tif)"
expect 'Feeds       : 1 selected, 0 warnings' "$(cmd_feeds summary)"
touch -t 202001010000 "$CACHE_DIR/hg_tif"
[[ "$(cmd_feeds)" == *stale* ]]
LIST_URLS=('https://example.org/private')
[[ "$(cmd_feeds)" == *extra-* && "$(cmd_feeds)" != *private* ]]
echo "Timer, cache, recovery, age, counts and extra feed tests passed."
