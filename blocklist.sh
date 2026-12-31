#!/bin/bash
#
# unifi-blocklist: feed HaGeZi / OISD (or any domain list) into UniFi's own
# content-filtering engine (CoreDNS "hostSet" plugin) on UniFi OS gateways.
#
# Blocks are performed and logged by UniFi itself, so they still show up in the
# UniFi UI, and the UI allow list keeps working (it is evaluated first).
#
# Usage: blocklist.sh help

set -uo pipefail

VERSION="1.4.0"
REPO="msaifuddin/unifi-blocklist"

BASE_DIR="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
CONF_FILE="${BASE_DIR}/blocklist.conf"
CATALOG="${BASE_DIR}/categories.list"         # category -> list mapping (shipped)
ENABLED_FILE="${BASE_DIR}/categories.enabled" # selected category keys (yours)
DEFAULT_CATEGORIES="ADS_PRO BOTNETS MALWARE PHISHING"
EXCLUSIVE_GROUP="Ad Block (HaGeZi)"  # its levels include each other, so only one can be on

# Defaults (override in blocklist.conf)
LIST_URLS=()               # extra list URLs on top of the selected categories
MIN_ENTRIES=1000           # refuse to apply a merged list smaller than this
MAX_ENTRIES=1300000        # refuse to apply lists larger than this in total (CoreDNS memory limit)
WATCH_INTERVAL=15          # seconds between checks that our list is still in place
RESTART_TIMEOUT=120        # seconds to wait for CoreDNS to load the list and answer again
UPDATE_CHECK=1             # 1 = look for a newer release during the scheduled update (notify only)
CUSTOM_BLOCK_FILE="${BASE_DIR}/custom-block.list"   # optional extra domains, one per line
REPLACE_UNIFI_ADBLOCK=1    # 1 = the selected Ad Block level replaces UniFi's own Ad Block list
BLOCK_PAGE=1               # 1 = UniFi's block page shows which category and list blocked the site

# shellcheck source=/dev/null
[ -f "$CONF_FILE" ] && . "$CONF_FILE"

UTM_DIR="/run/utm"
TARGET="${UTM_DIR}/domain_list/domainlist_0.list"   # "include" = block list
ALLOW_LIST="${UTM_DIR}/domain_list/domainlist_1.list" # UniFi UI allow list (checked first)
COREDNS_PIDFILE="${UTM_DIR}/coredns.pid"
COREDNS_CONF="${UTM_DIR}/coredns_config.conf"
STATE_DIR="${BASE_DIR}/state"
CACHE_DIR="${STATE_DIR}/sources"       # last good normalised copy of each source
MERGED="${STATE_DIR}/merged.list"      # last good merged list
UI_LIST="${STATE_DIR}/ui-block.list"   # domains UniFi itself put in the block list
APPLIED="${STATE_DIR}/applied.sha256"  # checksum of the list CoreDNS was last verified with
PREVIOUS="${STATE_DIR}/target.prev"    # block file as it was before the last apply (rollback)
LATEST="${STATE_DIR}/latest-version"   # newest release seen on GitHub
ADS="${STATE_DIR}/ads.list"            # last good Ad Block list, when it replaces UniFi's
ADS_FALLBACK="${STATE_DIR}/ads.fallback"  # exists while UniFi's own list stands in for a level that never arrived
ADS_DIR="${STATE_DIR}/unifi-adblock"   # replacement for UNIFI_LIST_DIR (mounted read-only)
ADS_PREV="${STATE_DIR}/unifi-adblock.prev"  # replacement as it was before the last apply (rollback)
UNIFI_OTHER="${STATE_DIR}/unifi-other-rows.csv"  # UniFi's rows for other categories, kept as they are
UPDATER_BLOCK_DIR="${STATE_DIR}/updater-tmp"    # empty, mounted read-only over UNIFI_UPDATER_TMP
ADS_MOUNTED="${STATE_DIR}/unifi-adblock.mounted" # exists while our Ad Block mounts should be in place
UNIFI_LIST_DIR="/etc/utm/pre_categorized_list"            # UniFi's Ad Block list (CSV)
UNIFI_UPDATER_TMP="/usr/share/ubios-udapi-server/utm/tmp"   # where UniFi's updater unpacks new lists
CGROUP="/sys/fs/cgroup/utm_content_filtering_service"     # CoreDNS's memory-limited cgroup
MERGED_SOURCES="${STATE_DIR}/merged.sources"   # lists in the block list, one id (or id|url) per line
BLOCKPAGE_SRC="${BASE_DIR}/blockpage.html"     # the block page (shipped)
BLOCKPAGE_DIR="${STATE_DIR}/blockpage"         # page + index, mounted read-only over LIGHTTPD_WWW
BP_SUM="${STATE_DIR}/blockpage.sha256"         # inputs the index was last built from
BP_MOUNTED="${STATE_DIR}/blockpage.mounted"    # exists while our block page is mounted
LIGHTTPD_WWW="/usr/share/lighttpd/www"         # UniFi's block page (served for 203.0.113.250)
LOCK="/run/unifi-blocklist.lock"
RUN_LOCK="/run/unifi-blocklist-update.lock"    # one download run at a time (LOCK is only held while applying)
PROBLEM="${STATE_DIR}/problem"                 # what went wrong with the last downloads, empty or absent if nothing did
ATTEMPTED="${STATE_DIR}/attempted"             # category selection of the last full update; retries keep to it
FAILING="${STATE_DIR}/failing"                 # lists that fail now: id, since when, missing or cached, cause
ACTIVE_SINCE="${STATE_DIR}/active-since"        # touched when CoreDNS runs with the current lists
EMAIL_CHOICE="${BASE_DIR}/email.enabled"       # yes or no (yours); absent = never asked
EMAIL_DIR="${STATE_DIR}/email"                 # what was sent and what is still open
EMAIL_LOCK="/run/unifi-blocklist-email.lock"
EMAIL_API="http://127.0.0.1:11081/api"         # UniFi's own local service, undocumented
GITHUB_PROBE="https://raw.githubusercontent.com/${REPO}/main/LICENSE"
HAGEZI_PROBE="https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/hoster-onlydomains.txt"
SYSTEMD_DIR="/etc/systemd/system"
UNITS="unifi-blocklist-watch.service unifi-blocklist-update.service unifi-blocklist-update.timer unifi-blocklist-retry.service unifi-blocklist-retry.timer"
# Marks the boundary between UniFi's own entries and ours. ".invalid" is a
# reserved TLD (RFC 2606) so blocking it is harmless.
SENTINEL="unifi-blocklist-sentinel.invalid"
AD_SENTINEL="unifi-blocklist-adblock.invalid"   # always in our Ad Block list, answered with 0.0.0.0

log() { logger -t unifi-blocklist -- "$*"; echo "$(date '+%F %T') $*"; }

# --- releases ---------------------------------------------------------------

# Tag of the newest GitHub release (e.g. v1.1.0). Uses the API without a token
# (60 requests per hour per address; this runs twice a day).
latest_release() {
  local json tag
  # Read the whole response first: grep -m1 on the pipe can cut curl off ("Failed writing body").
  json="$(curl -fsS --connect-timeout 10 --max-time 20 -H 'Accept: application/vnd.github+json' "https://api.github.com/repos/${REPO}/releases/latest" 2>/dev/null)" || json=""
  tag="$(grep -o -m1 '"tag_name": *"[^"]*"' <<< "$json" | sed -E 's/.*"([^"]*)"$/\1/')"
  # The API limits requests per address; the website's redirect to the newest release doesn't.
  [ -n "$tag" ] || tag="$(curl -fsSLI --connect-timeout 10 --max-time 20 -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest" 2>/dev/null | sed 's#.*/##')"
  [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || return 1
  echo "$tag"
}

# True if version $1 is newer than $2.
version_gt() { [ "$1" != "$2" ] && [ "$(printf '%s\n' "$1" "$2" | sort -V | tail -1)" = "$1" ]; }

# Notify only: never installs anything and never affects the list update.
check_for_update() {
  local tag
  [ "$UPDATE_CHECK" = 1 ] || return 0
  tag="$(latest_release)" || return 0
  echo "${tag#v}" > "$LATEST"
  version_gt "${tag#v}" "$VERSION" && log "Update available: ${tag#v} (installed: $VERSION), run: $0 upgrade"
  return 0
}

# One-line notice if a newer release was seen, empty otherwise.
update_notice() {
  local latest
  latest="$(cat "$LATEST" 2>/dev/null)" || return 0
  if [[ "$latest" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] && version_gt "$latest" "$VERSION"; then
    echo "New release v$latest available. Run $BASE_DIR/blocklist.sh upgrade"
  fi
}

# Explicit check works even when scheduled checks are disabled. The tag's
# plain text notes need no JSON parser on the gateway.
cmd_check_update() {
  local tag notes
  echo "Installed: v$VERSION"
  echo "Checking GitHub for the latest stable release..."
  tag="$(latest_release)" || { echo "Could not look up the latest release."; diagnose; diagnosis_text; return 1; }
  mkdir -p "$STATE_DIR" && echo "${tag#v}" > "$LATEST"
  echo "Latest:    $tag"
  if version_gt "${tag#v}" "$VERSION"; then
    echo "New release available. Run $BASE_DIR/blocklist.sh upgrade"
  else
    echo "No newer stable release available."
  fi
  echo
  echo "Release notes: https://github.com/$REPO/releases/tag/$tag"
  if notes="$(curl -fsS --max-time 15 "https://raw.githubusercontent.com/$REPO/$tag/RELEASE.md" 2>/dev/null)" && [ -n "$notes" ]; then
    printf '%s\n' "$notes" | LC_ALL=C tr -d '\000-\010\013-\037\177'
  else
    echo "Open the link above to read the release notes."
  fi
}

# Reinstall from the newest release; the installer keeps settings and state.
cmd_upgrade() {
  local tag installer rc=0
  tag="$(latest_release)" || {
    echo "Could not look up the latest release. Nothing was changed, v$VERSION keeps running."
    diagnose; diagnosis_text
    return 1
  }
  echo "Installed: v$VERSION, latest release: $tag"
  if ! version_gt "${tag#v}" "$VERSION" && [ "${1:-}" != "--force" ]; then
    echo "Already up to date (use 'upgrade --force' to reinstall)."
    return 0
  fi
  echo "Downloading the $tag installer..."
  # Run it only once it has arrived completely.
  installer="$(mktemp)" || return 1
  if curl -fsL --retry 2 --connect-timeout 10 --max-time 60 -o "$installer" "https://raw.githubusercontent.com/${REPO}/${tag}/install.sh" && bash -n "$installer" 2>/dev/null; then
    TAG="$tag" bash "$installer" || rc=$?
  else
    echo "Could not download the installer. Nothing was changed, v$VERSION keeps running."
    diagnose; diagnosis_text
    rc=1
  fi
  rm -f "$installer"
  return "$rc"
}

# Strip comments and convert hosts / adblock / plain formats into bare domains.
# Plain bytes (LC_ALL=C) is about 50 times faster than UTF-8. Domains are ASCII.
normalise() (
  export LC_ALL=C
  tr -d '\r' \
    | sed -E 's/[#!].*$//; s/^\|\|//; s/\^.*$//; s/^(0\.0\.0\.0|127\.0\.0\.1|::1?)[[:space:]]+//; s/^\*\.//' \
    | awk '{print tolower($1)}' \
    | grep -E '^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$' \
    | grep -vE '^[0-9.]+$' \
    | grep -vxE 'localhost|localhost\.localdomain|local|broadcasthost'
)

# --- category catalog -------------------------------------------------------

enabled_keys() {
  if [ -f "$ENABLED_FILE" ]; then grep -vE '^\s*(#|$)' "$ENABLED_FILE"; else tr ' ' '\n' <<< "$DEFAULT_CATEGORIES"; fi
}
is_enabled() { enabled_keys | grep -qxF "$1"; }
save_enabled() { printf '%s\n' "$@" | grep -v '^$' | sort -u > "$ENABLED_FILE"; }

# Unique source ids for the enabled categories: all of them, or only the Ad Block
# level ("ads") or only the other categories ("other").
enabled_sources() {
  local keys
  keys="$(enabled_keys | paste -sd'|' -)"
  [ -n "$keys" ] || return 0
  awk -F'|' -v keys="$keys" -v part="${1:-all}" -v ads="$EXCLUSIVE_GROUP" 'BEGIN{n=split(keys,k,"|"); for(i=1;i<=n;i++) want[k[i]]=1}
    $1=="C" && ($3 in want) && $5!="-" && (part=="all" || (part=="ads") == ($2==ads)) {m=split($5,s," "); for(i=1;i<=m;i++) print s[i]}' "$CATALOG" | sort -u
}
source_url() { awk -F'|' -v id="$1" '$1=="S" && $2==id {print $3}' "$CATALOG"; }

# Mirror addresses of a list URL as "url|name", in the order to try them. None for
# a URL with a query string: it may hold a token that mirrors must not see.
mirror_urls() {
  awk -F'|' -v url="$1" '$1=="M" && index(url, $2)==1 && !index(url, "?") {print $3 substr(url, length($2) + 1) "|" $4}' "$CATALOG"
}

# Why curl failed: $1 = its exit code, $2 = the HTTP status.
failure_text() {
  case "$1" in
    5|6)            echo "name lookup failed" ;;
    7)              echo "connection failed" ;;
    22)             echo "HTTP $2" ;;
    28)             echo "timed out" ;;
    35|51|58|59|60) echo "secure connection failed" ;;
    *)              echo "download broke off (curl error $1)" ;;
  esac
}

# "<curl exit code> <HTTP status>" of a quick request, status 000 = no answer.
probe() {
  local code rc=0
  code="$(curl -sI --connect-timeout 5 --max-time 8 -o /dev/null -w '%{http_code}' "$1" 2>/dev/null)" || rc=$?
  echo "$rc ${code:-000}"
}

# Find out what is wrong when a source fails, in at most about 8 seconds. Sets
# DIAG: internet, dns, tls, github (down), hagezi (gone from GitHub), or ok, and
# DIAG_WHY. "internet" and "dns" need every address below to fail, so one
# blocked or broken host is never taken for a dead connection.
DIAG=""; DIAG_WHY=""
diagnose() {
  local d gh hz n=0 url online=0 mirrors=0 rc code
  d="$(mktemp -d)" || return 0
  probe "$GITHUB_PROBE" > "$d/github" &
  probe "$HAGEZI_PROBE" > "$d/hagezi" &
  probe https://1.1.1.1/ > "$d/ip.1" &
  probe https://8.8.8.8/ > "$d/ip.2" &
  while IFS='|' read -r url _; do n=$((n + 1)); probe "$url" > "$d/mirror.$n" & done < <(mirror_urls "$HAGEZI_PROBE" 2>/dev/null)
  wait
  gh="$(cat "$d/github")"; hz="$(cat "$d/hagezi")"
  grep -qv ' 000$' "$d"/ip.* && online=1
  [ "$n" -gt 0 ] && grep -qv ' 000$' "$d"/mirror.* && mirrors=1
  rc="${gh% *}"; code="${gh#* }"
  DIAG_WHY="$(failure_text "$rc" "$code")"
  if [ "$code" != 000 ]; then
    if [ "$code" -ge 500 ]; then DIAG=github; DIAG_WHY="HTTP $code"
    elif [ "${hz#* }" = 000 ] || [ "${hz#* }" -ge 400 ]; then DIAG=hagezi; DIAG_WHY="$(failure_text "$([ "${hz#* }" = 000 ] && echo "${hz% *}" || echo 22)" "${hz#* }")"
    else DIAG=ok; DIAG_WHY=""; fi
  elif [ "$rc" = 35 ] || [ "$rc" = 60 ]; then DIAG=tls
  elif [ "$mirrors" = 1 ]; then DIAG=github
  elif [ "$online" = 0 ]; then DIAG=internet
  elif [ "$rc" = 6 ] || [ -z "$(dig +short +time=2 +tries=1 github.com A 2>/dev/null | grep -E '^[0-9]')" ]; then DIAG=dns
  else DIAG=github; fi
  rm -rf "$d"
}

# The diagnosis for people: what is wrong, what to check, how to test it.
diagnosis_text() {
  case "$DIAG" in
    internet) echo "Problem     : can't reach any download server. This gateway seems to have"
              echo "              no internet connection."
              echo "Check       : the internet status in UniFi, or your ISP"
              echo "Test        : ping -c 3 1.1.1.1" ;;
    dns)      echo "Problem     : can't look up any download server. The internet connection"
              echo "              works, but DNS on this gateway doesn't."
              echo "Check       : the DNS servers of your internet (WAN) connection in UniFi"
              echo "Test        : dig +short github.com   (should print an address)" ;;
    tls)      echo "Problem     : secure connections (HTTPS) to GitHub fail."
              echo "Check       : the gateway's clock (now $(date '+%F %H:%M %Z')), or a"
              echo "              firewall or ISP that intercepts HTTPS"
              echo "Test        : curl -sSI https://github.com | head -1" ;;
    github)   echo "Problem     : GitHub can't be reached ($DIAG_WHY). The internet"
              echo "              connection works, so this is usually temporary."
              echo "Check       : https://www.githubstatus.com"
              echo "Test        : curl -sSI https://raw.githubusercontent.com | head -1" ;;
    hagezi)   echo "Problem     : HaGeZi's lists are not available on GitHub ($DIAG_WHY)."
              echo "              GitHub itself works. The account may be suspended, or"
              echo "              the lists were moved or removed."
              echo "Check       : https://github.com/hagezi/dns-blocklists" ;;
    *)        echo "Problem     : some downloads failed, but GitHub, HaGeZi's lists and the"
              echo "              internet connection work right now." ;;
  esac
}

# Per run: servers that didn't answer, and whether there is a connection at all.
HOSTS_DOWN=" "; OFFLINE=0

# Download one URL into the cache of source $1. Refuses a list that is empty,
# incomplete or shrank by more than half. Returns 1 if the download failed and 2
# if the list was refused; sets "reason" (from fetch_source) in both cases.
download_source() {
  local url="$2" tmp="$3" cache="$CACHE_DIR/$1" n old host code rc=0 stated
  host="${url#*://}"; host="${host%%/*}"
  if [ "$OFFLINE" = 1 ]; then reason="no connection"; return 1; fi
  if [[ "$HOSTS_DOWN" == *" $host "* ]]; then reason="no connection to $host"; return 1; fi
  rm -f "$tmp/raw"
  code="$(curl -fsL --retry 2 --connect-timeout 10 --max-time 180 --speed-limit 1000 --speed-time 30 -o "$tmp/raw" -w '%{http_code}' "$url" 2>/dev/null)" || rc=$?
  if [ "$rc" -eq 23 ]; then reason="could not save the download (disk full?)"; return 2; fi
  if [ "$rc" -ne 0 ]; then
    reason="$(failure_text "$rc" "$code")"
    # No answer at all: don't wait for this server again in this run.
    if [ "$rc" -ne 22 ] && [ ! -s "$tmp/raw" ]; then
      HOSTS_DOWN="$HOSTS_DOWN$host "
      [ -n "$DIAG" ] || diagnose
      case "$DIAG" in internet|dns) OFFLINE=1 ;; esac
    fi
    return 1
  fi
  if head -c 1000 "$tmp/raw" | grep -qaiE '<(!doctype|html|head|body)'; then
    reason="got a web page instead of a list"
    return 1
  fi
  if ! normalise < "$tmp/raw" | sort -u > "$tmp/norm"; then
    reason="empty or invalid list"
    return 2
  fi
  n=$(wc -l < "$tmp/norm")
  old=$( [ -f "$cache" ] && wc -l < "$cache" || echo 0)
  # HaGeZi's lists state how many entries they have.
  stated="$(grep -m1 -aiE '^# *Number of entries:' "$tmp/raw" | tr -dc '0-9')"
  if [ -n "$stated" ] && [ $((100 * n)) -lt $((95 * stated)) ]; then
    reason="incomplete list, $n of $stated domains"
    return 2
  fi
  if [ "$n" -eq 0 ] || [ $((2 * n)) -lt "$old" ]; then
    reason="rejected $n domains (cached: $old)"
    return 2
  fi
  mv "$tmp/norm" "$cache" || { reason="cache write failed"; return 2; }
}

# Refresh the cached copy of one source. Its mirrors are only used when the
# official download fails, not when that list is refused. If nothing usable
# arrives, the previous cached copy is kept. Counts new copies in "fetched".
fetch_source() {
  local id="$1" url="$2" tmp="$3" reason="" official rc=0 mirror name
  local cache="$CACHE_DIR/$1" warning="$CACHE_DIR/$1.warning"
  download_source "$id" "$url" "$tmp" || rc=$?
  if [ "$rc" -eq 0 ]; then
    rm -f "$warning" "$cache.mirror"
    fetched=$((${fetched:-0} + 1))
    return 0
  fi
  official="$reason"
  if [ "$rc" -eq 1 ]; then
    while IFS='|' read -r mirror name; do
      if download_source "$id" "$mirror" "$tmp"; then
        rm -f "$warning"
        echo "$name mirror, GitHub: $official" > "$cache.mirror"
        fetched=$((${fetched:-0} + 1))
        log "$id: not available on GitHub ($official), downloaded from the official $name mirror"
        return 0
      fi
      [ "$OFFLINE" = 1 ] || log "WARNING: $id: $name mirror: $reason"
      reason="$official, mirrors failed too"
    done < <(mirror_urls "$url")
    [ "$OFFLINE" = 0 ] || reason="$official"
  fi
  echo "$reason" > "$warning"
  [ -s "$cache" ] || { log "WARNING: $id: $reason, no cached copy"; return 1; }
  log "WARNING: $id: $reason, using cached copy"
  return 0
}

# Write (or clear) the report on failed downloads: the cause, what is still
# active and what happens next. Shown by update, install, the menu and status.
write_report() {
  local id now failed=0 total=0 cached=0 oldest=0 age missing="" hagezi=0
  now=$(date +%s)
  while read -r id; do
    [ -n "$id" ] || continue
    total=$((total + 1))
    [ -s "$CACHE_DIR/$id.warning" ] || continue
    failed=$((failed + 1))
    case "$id" in hg_*|nrd_*) hagezi=1 ;; esac
    if [ -s "$CACHE_DIR/$id" ]; then
      cached=$((cached + 1))
      age=$(( (now - $(stat -c %Y "$CACHE_DIR/$id")) / 3600 ))
      [ "$age" -le "$oldest" ] || oldest="$age"
    else
      missing="$missing $id"
    fi
  done < <(selected_feeds | sort -u)
  if [ "$failed" -eq 0 ]; then rm -f "$PROBLEM" "$FAILING"; return 0; fi
  [ -n "$DIAG" ] || diagnose
  # HaGeZi being gone doesn't explain a problem with other lists only.
  [ "$DIAG" != hagezi ] || [ "$hagezi" = 1 ] || DIAG=ok
  {
    diagnosis_text
    echo "Failed      : $failed of $total lists (details: blocklist.sh feeds)"
    case "$DIAG" in github|hagezi|tls) [ "$hagezi" = 0 ] || echo "              HaGeZi's official mirrors were tried and failed too." ;; esac
    [ "$cached" -eq 0 ] || echo "Still active: saved copies of $cached lists, up to ${oldest}h old"
    [ -z "$missing" ] || echo "Not active  :$missing (never downloaded)" | wrap_report
    if ads_pending; then
      if { replacing_adblock && [ -s "$ADS" ]; } || { ! replacing_adblock && [ -n "$(previous_ad_source)" ]; }; then echo "Ad Block    : the previous level stays active"
      else echo "Ad Block    : UniFi's own list is used until then"; fi
    fi
    echo "Next try    : automatically, about every hour"
    echo "              or now: $BASE_DIR/blocklist.sh update"
  } > "$PROBLEM"
  record_failing
}

# Keep the time of the first failure as long as a list keeps failing the same way.
record_failing() {
  local id kind since
  while read -r id; do
    [ -n "$id" ] && [ -s "$CACHE_DIR/$id.warning" ] || continue
    if [ -s "$CACHE_DIR/$id" ]; then kind=cached; else kind=missing; fi
    since="$(awk -v id="$id" -v kind="$kind" '$1==id && $3==kind {print $2; exit}' "$FAILING" 2>/dev/null)" || since=""
    past "$since" || since="$(epoch)"
    echo "$id $since $kind $DIAG"
  done < <(selected_feeds | sort -u) > "$FAILING.tmp"
  mv "$FAILING.tmp" "$FAILING"
}
epoch() { date +%s; }
past() { [[ "$1" =~ ^[1-9][0-9]{8,10}$ ]] && [ "$1" -le "$(epoch)" ]; }   # a usable time that isn't in the future
# Continuation lines line up with the text after the label.
wrap_report() { fold -s -w 72 | sed '2,$s/^/              /'; }

# CoreDNS writes its pidfile only after it has loaded the lists, so look the
# process up by name while it is still loading.
coredns_pid() { cat "$COREDNS_PIDFILE" 2>/dev/null || pidof -s coredns; }

# CoreDNS only sends a query through the block list when it comes from a
# filtered LAN range, so health checks use the gateway's address in that range.
filter_source_ip() {
  awk '$1=="rule" && /hostSet/ {for (i = 1; i < NF; i++) if ($i=="sourceCidrs") {split($(i+1), a, ","); sub(/\/.*/, "", a[1]); print a[1]; exit}}' "$COREDNS_CONF" 2>/dev/null
}
block_address() { awk '$1=="block_address_v4" {print $2; exit}' "$COREDNS_CONF" 2>/dev/null; }

# Ask the filtering CoreDNS for a name (default: the sentinel, which is always
# in our block file).
filter_query() {
  dig +short +time=2 +tries=1 -b "$1" @127.0.0.1 -p 1053 "${2:-$SENTINEL}" A 2>/dev/null
}

# The filter blocks with the new lists: the block list sentinel gets the block page
# address and, while our Ad Block list is mounted, its sentinel gets 0.0.0.0.
filter_ok() {
  [ "$(filter_query "$1")" = "$2" ] || return 1
  mountpoint -q "$UNIFI_LIST_DIR" || return 0
  [ "$(filter_query "$1" "$AD_SENTINEL")" = 0.0.0.0 ]
}

# CoreDNS only reads the list files at start-up. ubios-udapi-server supervises
# it and respawns it within ~1s, so a plain kill is the reload mechanism (its
# SIGUSR1 reload also starts a new process). CoreDNS answers nothing while it
# loads the list, about 10s for 900k domains.
# With "verify", success means CoreDNS blocks the sentinel and still does 5s later.
# Returns 0 on success, 1 on failure, 2 if CoreDNS isn't running.
restart_coredns() {
  local verify="${1:-}" old new t src="" want=""
  old="$(coredns_pid)"
  [ -n "$old" ] && kill -0 "$old" 2>/dev/null || { log "CoreDNS not running, it will load the list when it starts"; return 2; }
  if [ "$verify" = verify ]; then
    src="$(filter_source_ip)"; want="$(block_address)"
    # Only rely on the query if it works against the running CoreDNS.
    if [ -z "$src" ] || [ -z "$want" ] || ! command -v dig >/dev/null || ! ip -o addr show | grep -qF " inet $src/" || ! filter_query "$src" >/dev/null; then
      log "WARNING: can't query the filter directly, only checking that CoreDNS restarts"
      src=""
    fi
  fi
  kill "$old"
  for ((t = 0; t < RESTART_TIMEOUT; t++)); do
    sleep 1
    new="$(coredns_pid)"
    [ -n "$new" ] && [ "$new" != "$old" ] && kill -0 "$new" 2>/dev/null || continue
    [ -z "$src" ] || filter_ok "$src" "$want" || continue
    [ "$verify" = verify ] || { log "CoreDNS restarted (pid $old -> $new)"; return 0; }
    sleep 5; t=$((t + 5))
    if [ "$(coredns_pid)" = "$new" ] && kill -0 "$new" 2>/dev/null && { [ -z "$src" ] || filter_ok "$src" "$want"; }; then
      log "CoreDNS restarted (pid $old -> $new)${src:+ and is blocking from the new list}"
      return 0
    fi
  done
  log "ERROR: CoreDNS did not come back${src:+ with the new list} within ${RESTART_TIMEOUT}s"
  return 1
}

# Run a function while holding the lock that serialises changes to the block file.
with_lock() {
  (
    flock -w 600 9 || { log "ERROR: could not get lock $LOCK"; exit 1; }
    "$@"
  ) 9>"$LOCK"
}

# Download the sources of the enabled categories (+ LIST_URLS), merge, apply.
cmd_update() {
  (
    flock -n 8 || { log "Another download is running, waiting for it"; flock -w 1800 8; } || { log "ERROR: could not get lock $RUN_LOCK"; exit 1; }
    update_lists
  ) 8>"$RUN_LOCK"
}

# Hourly: download only what failed last time, and touch CoreDNS only if
# something arrived. Does nothing when all is well or another run is busy.
remember_selection() {
  # Addresses of extra lists can contain a token. The record counts only while
  # $ATTEMPTED exists, so that goes first and comes back last.
  ( umask 077; for url in "${LIST_URLS[@]}"; do echo "$url"; done > "$ATTEMPTED.urls.tmp" ) \
    && cp "$ENABLED_FILE" "$ATTEMPTED.tmp" 2>/dev/null \
    && rm -f "$ATTEMPTED" && mv "$ATTEMPTED.urls.tmp" "$ATTEMPTED.urls" && mv "$ATTEMPTED.tmp" "$ATTEMPTED" && return 0
  rm -f "$ATTEMPTED" "$ATTEMPTED.urls" "$ATTEMPTED.tmp" "$ATTEMPTED.urls.tmp"
}
cmd_retry() {
  local rc=0
  # The lock comes first, so that a full update can't change the selection in between.
  ( flock -n 8 || exit 0; retry_failed ) 8>"$RUN_LOCK" || rc=$?
  email_check || :
  return "$rc"
}
retry_failed() {
  local id todo=0
  # Changes that are saved but not applied yet wait for Apply or the next full update.
  # Without a complete record of that update there is no retry.
  [ -f "$ATTEMPTED" ] && [ -f "$ATTEMPTED.urls" ] || return 0
  local LIST_URLS ENABLED_FILE="$ATTEMPTED"
  mapfile -t LIST_URLS < "$ATTEMPTED.urls" || return 0
  for id in $(selected_feeds | sort -u); do [ ! -s "$CACHE_DIR/$id.warning" ] || todo=1; done
  [ "$todo" = 1 ] || return 0
  update_lists retry
}

# --- emails (optional) --------------------------------------------------------
#
# Sent through a local service that UniFi's own apps use. It is undocumented and
# may stop working with any UniFi update, so nothing else depends on it: a failed
# email is only shown in status. Off unless the owner said yes. At most one email
# per problem plus one when it is over, one per new version, and never more than
# EMAIL_DAY in 24 hours or EMAIL_MONTH in 30 days. No names of categories, sites
# or addresses, because the emails pass through Ubiquiti's servers.
EMAIL_DAY=3
EMAIL_MONTH=10
EMAIL_GIVE_UP=5   # failed attempts in a row, then no more

email_on() { [ "$(cat "$EMAIL_CHOICE" 2>/dev/null)" = yes ]; }

# UniFi account of the gateway's owner, the only recipient.
email_recipient() {
  command -v jq >/dev/null || return 0
  curl -fs --connect-timeout 3 --max-time 5 "$EMAIL_API/users" 2>/dev/null \
    | jq -r '[.. | objects | select(.role? == "owner" and (.sso_uuid? // "") != "")][0].sso_uuid // empty' 2>/dev/null
}

# Attempts in the last $1 seconds. Times in the future (the clock was wrong) count too.
emails_in() {
  [ -f "$EMAIL_DIR/sent" ] || { echo 0; return; }
  awk -v t="$(( $(epoch) - $1 ))" '/^[0-9]+$/ && $1 > t {n++} END {print n + 0}' "$EMAIL_DIR/sent"
}

# Times in the future become now. A damaged record counts as a full day, so
# automatic emails pause for 24 hours instead of starting from zero.
tidy_sent() {
  [ -e "$EMAIL_DIR/sent" ] || return 0
  awk -v now="$(epoch)" -v day="$EMAIL_DAY" '/^[0-9]+$/ && length($1) == 10 {print ($1 > now ? now : $1); next} {bad=1}
    END {if (bad || !NR) for (i = 0; i < day; i++) print now}' "$EMAIL_DIR/sent" > "$EMAIL_DIR/sent.tmp" && mv "$EMAIL_DIR/sent.tmp" "$EMAIL_DIR/sent"
}

# send_email SEVERITY SUBJECT TEXT [manual]. Returns 0 if UniFi accepted it, 1 if
# not, 2 if a limit is reached, 3 if there was no answer (it may have been sent).
# Every attempt is written down first; if that isn't possible, nothing is sent.
send_email() {
  local day="$EMAIL_DAY" month="$EMAIL_MONTH" to body reply code rc=0
  [ "${4:-}" != manual ] || { day=$((2 * EMAIL_DAY + 2)); month=$((3 * EMAIL_MONTH)); }
  mkdir -p "$EMAIL_DIR" && chmod 700 "$EMAIL_DIR" || return 1
  tidy_sent || return 1
  [ "$(emails_in 86400)" -lt "$day" ] && [ "$(emails_in 2592000)" -lt "$month" ] || return 2
  { { [ ! -e "$EMAIL_DIR/sent" ] || tail -n 99 "$EMAIL_DIR/sent"; } && epoch; } > "$EMAIL_DIR/sent.tmp" && mv "$EMAIL_DIR/sent.tmp" "$EMAIL_DIR/sent" || return 1
  to="$(email_recipient)" || to=""
  [ -n "$to" ] || return 1
  # UniFi's general alert layout. It shows the text as one block, so keep texts to two short sentences.
  body="$(M_TO="$to" M_SEV="$1" M_SUBJECT="[unifi-blocklist] $2" M_TEXT="$3" M_TIME="$(date '+%-d %B %Y, %-I:%M %p')" jq -n \
    '{message: {to: [{ssoId: env.M_TO}], messageType: "alert", subject: env.M_SUBJECT,
      vars: {subject: env.M_SUBJECT, body_message: env.M_TEXT, alert_severity: env.M_SEV, time: env.M_TIME}}}')" || return 1
  reply="$(curl -s --connect-timeout 3 --max-time 40 -w '\n%{http_code}' -H 'Content-Type: application/json' -d @- "$EMAIL_API/cloud/email" 2>/dev/null <<< "$body")" || rc=$?
  [ "$rc" != 28 ] || return 3
  [ "$rc" = 0 ] || return 1
  code="${reply##*$'\n'}"; reply="${reply%$'\n'*}"
  [[ "$code" == 2* ]] || return 1
  # Ubiquiti's service reports a status per recipient. With an own mail server UniFi answers without one.
  [ -z "$reply" ] || jq -e 'if (type == "object") and has("payload") then ([.payload[] | (fromjson? // .) | .status?] | length > 0 and all(. == "sent")) else true end' <<< "$reply" >/dev/null 2>&1
}

# auto_email MARK-FILE MARK SEVERITY SUBJECT TEXT. The mark says that this was
# reported (empty = remove the file). It is written before sending and taken back
# only if UniFi refused, so a crash can lose an email but never repeat one.
auto_email() {
  local file="$EMAIL_DIR/$1" mark="$2" old="" before="" n=0 next=0 rc=0 now
  shift 2
  now="$(epoch)"
  email_on || return 2   # may have been switched off during the checks
  email_failures
  [ "$n" -lt "$EMAIL_GIVE_UP" ] && [ "$now" -ge "$next" ] || return 2
  [ ! -f "$file" ] || old="$(cat "$file")"
  [ ! -f "$EMAIL_DIR/failures" ] || before="$n $next"
  # Counted as failed until UniFi has accepted it.
  n=$((n + 1))
  if [ "$n" -lt 2 ]; then next=$((now + 3000)); else next=$((now + 86400)); fi
  set_mark "$EMAIL_DIR/failures" "$n $next" && set_mark "$file" "$mark" || return 1
  send_email "$@" || rc=$?
  case "$rc" in
    0) rm -f "$EMAIL_DIR/failures"; return 0 ;;
    2) set_mark "$file" "$old"; set_mark "$EMAIL_DIR/failures" "$before"; return 2 ;;
  esac
  [ "$rc" = 3 ] || set_mark "$file" "$old"
  log "Email not accepted by UniFi (attempt $n of $EMAIL_GIVE_UP). Blocking isn't affected."
  [ "$n" -lt "$EMAIL_GIVE_UP" ] || log "No more emails are sent. To try again: $0 email test"
  return "$rc"
}
set_mark() {
  if [ -z "$2" ]; then rm -f "$1"; else echo "$2" > "$1.tmp" && mv "$1.tmp" "$1"; fi
}
# Sets n (failed attempts in a row) and next (no attempt before).
email_failures() {
  n=0 next=0
  [ -f "$EMAIL_DIR/failures" ] || return 0
  read -r n next < "$EMAIL_DIR/failures" || :
  [[ "$n" =~ ^[0-9]$ && "$next" =~ ^[0-9]{1,11}$ ]] || { n=$((EMAIL_GIVE_UP - 1)) next=0; }   # damaged: one more attempt
  [ "$next" -le $(( $(epoch) + 86400 )) ] || next=0   # the clock was wrong
}

day_of() { date -d "@$1" '+%-d %B'; }
time_of() { date -d "@$1" '+%-I:%M %p on %-d %B'; }

# Texts. $1 = which one, $2 = since when, $3 = cause or version. Sets SEVERITY, SUBJECT and TEXT.
email_text() {
  local cause
  case "${3:-}" in
    hagezi) cause="HaGeZi's lists can't be downloaded from GitHub or the backup sites." ;;
    github) cause="The download from GitHub isn't working." ;;
    *)      cause="Some lists can't be downloaded." ;;
  esac
  SEVERITY=info
  case "$1" in
    welcome) SUBJECT="Email alerts are on"
      TEXT="You'll get an email if blocking needs attention, when it's fixed, and when there's a new version." ;;
    test) SUBJECT="Test email"
      TEXT="This is the test you asked for. Your gateway can send you emails." ;;
    version) SUBJECT="Version $3 is available"
      TEXT="Nothing changes until you update. To install it, run $BASE_DIR/blocklist.sh upgrade on your gateway." ;;
    cached) SEVERITY=warning; SUBJECT="Some blocklists not updated since $(day_of "$2")"
      TEXT="$cause Your gateway keeps using the saved lists and tries again every hour." ;;
    cached-over) SUBJECT="Blocklists are updating again"
      TEXT="The download problem that started on $(day_of "$2") is over. You don't need to do anything." ;;
    missing) SEVERITY=warning; SUBJECT="Some blocklists are missing"
      TEXT="$cause Part of your blocking isn't active yet, and your gateway tries again every hour." ;;
    missing-over) SUBJECT="Missing blocklists are now active"
      TEXT="The lists that were missing since $(day_of "$2") have been downloaded and are in use." ;;
    filter) SEVERITY=warning; SUBJECT="Blocking may have stopped"
      TEXT="Check in UniFi that Ad Block is still on for your network. If you turned it off yourself, ignore this email." ;;
    filter-over) SUBJECT="Blocking works again"
      TEXT="The problem that started at $(time_of "$2") is over. You don't need to do anything." ;;
  esac
}

# ok, bad, or unknown when it can't be tested from here.
filter_health() {
  local src want i
  [ -s "$APPLIED" ] && [ -f "$MERGED" ] && command -v dig >/dev/null || { echo unknown; return; }
  for i in 1 2 3; do
    src="$(filter_source_ip)"; want="$(block_address)"
    if [ -n "$src" ] && ! ip -o addr show | grep -F " inet $src/" >/dev/null; then echo unknown; return; fi
    if [ -n "$src" ] && [ -n "$want" ] && ipset list dnsfilter 2>/dev/null | sed -n '/Members/,$p' | grep '[0-9]' >/dev/null && filter_ok "$src" "$want"; then echo ok; return; fi
    [ "$i" = 3 ] || sleep "${HEALTH_PAUSE:-15}"   # it may just be loading a list
  done
  echo bad
}

# Runs every hour. A problem that was reported has a file named after it, with
# the time it began, until its end was reported.
email_check() {
  email_on || return 0
  ( flock -n 6 || exit 0; email_check_locked ) 6>"$EMAIL_LOCK"
}
email_check_locked() {
  local health since warned kind age ids latest told
  mkdir -p "$EMAIL_DIR" && chmod 700 "$EMAIL_DIR" || return 0

  # Blocking itself: "since 0" after the first bad check, "since 1" once reported.
  health="$(filter_health)"
  since="" warned=""
  [ ! -f "$EMAIL_DIR/filter" ] || read -r since warned < "$EMAIL_DIR/filter" || :
  if ! past "$since" || [[ "$warned" != [01] ]]; then rm -f "$EMAIL_DIR/filter"; since="" warned=""; fi
  if [ "$health" = bad ] && [ -z "$since" ]; then set_mark "$EMAIL_DIR/filter" "$(epoch) 0"; fi
  if [ "$health" != bad ] && [ "$warned" = 0 ]; then rm -f "$EMAIL_DIR/filter"; fi

  # Without internet nothing can be sent, and that is not UniFi's fault.
  [[ "$(probe https://1.1.1.1/)" != *" 000" || "$(probe https://8.8.8.8/)" != *" 000" ]] || return 0

  if [ "$health" = bad ] && [ "$warned" = 0 ] && [ $(( $(epoch) - since )) -ge 3000 ]; then
    email_text filter "$since"
    auto_email filter "$since 1" "$SEVERITY" "$SUBJECT" "$TEXT"
  elif [ "$health" = ok ] && [ "$warned" = 1 ]; then
    email_text filter-over "$since"
    auto_email filter "" "$SEVERITY" "$SUBJECT" "$TEXT"
  fi

  for kind in missing cached; do
    ids="$(failing_now "$kind")"
    if [ -f "$EMAIL_DIR/$kind" ]; then
      read -r since told < "$EMAIL_DIR/$kind" || :
      if ! past "$since"; then rm -f "$EMAIL_DIR/$kind"; continue; fi
      [ -z "$ids" ] || continue
      # Over. If the lists were only deselected, there is nothing to tell.
      case "$(lists_back $told)" in
        yes) [ "$health" = ok ] || continue   # downloaded, but blocking isn't confirmed right now
             email_text "$kind-over" "$since"
             auto_email "$kind" "" "$SEVERITY" "$SUBJECT" "$TEXT" ;;
        no)  rm -f "$EMAIL_DIR/$kind" ;;
      esac
    elif [ -n "$ids" ]; then
      if [ "$kind" = missing ]; then age=3000; else age=86400; fi
      since="$(awk '!m || $2 < m {m=$2} END {print m}' <<< "$ids")"
      past "$since" && [ $(( $(epoch) - since )) -ge "$age" ] || continue
      email_text "$kind" "$since" "$(awk 'NR==1 {print $4}' <<< "$ids")"
      auto_email "$kind" "$since $(awk '{print $1}' <<< "$ids" | paste -sd' ' -)" "$SEVERITY" "$SUBJECT" "$TEXT"
    fi
  done

  latest="$(cat "$LATEST" 2>/dev/null)" || latest=""
  told="$(cat "$EMAIL_DIR/version" 2>/dev/null)" || told=""
  [[ "$told" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || told=0.0.0
  if [ "$UPDATE_CHECK" = 1 ] && [[ "$latest" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] && version_gt "$latest" "$VERSION" && version_gt "$latest" "$told"; then
    email_text version "" "$latest"
    auto_email version "$latest" "$SEVERITY" "$SUBJECT" "$TEXT"
  fi
  return 0
}
# Lines of $FAILING of one kind, only for lists that are still selected.
failing_now() {
  [ -s "$FAILING" ] || return 0
  selected_feeds | awk -v k="$1" 'NR==FNR {sel[$1]=1; next} $3==k && ($1 in sel)' - "$FAILING"
}
# yes = all of these lists that are still selected are in use again, wait = one
# isn't applied (yet), no = none of them is selected any more.
lists_back() {
  local id answer=no
  for id in "$@"; do
    selected_feeds | grep -xF -- "$id" >/dev/null || continue
    answer=yes
    [ -s "$CACHE_DIR/$id" ] && [ ! -s "$CACHE_DIR/$id.warning" ] && [ -f "$ACTIVE_SINCE" ] && ! [ "$CACHE_DIR/$id" -nt "$ACTIVE_SINCE" ] || { echo wait; return; }
  done
  echo "$answer"
}

email_state() {
  local n next
  if ! email_on; then echo "off"; return; fi
  email_failures
  if [ "$n" -ge "$EMAIL_GIVE_UP" ]; then echo "stopped, UniFi doesn't accept them any more"
  elif [ "$n" -gt 0 ]; then echo "on, but UniFi didn't accept the last one"
  else echo "on"; fi
}

cmd_email() {
  local what rc=0 choice=""
  case "${1:-}" in
    on|test)
      [ "$1" = test ] && what=test || what=welcome
      email_text "$what"
      [ "$1" = test ] || choice=yes
      ( flock -w 90 6 || exit 4
        [ -n "$(email_recipient)" ] || exit 5
        send_email "$SEVERITY" "$SUBJECT" "$TEXT" manual || rc=$?
        [ "$rc" != 0 ] || rm -f "$EMAIL_DIR/failures"
        case "$rc" in 0|3) [ -z "$choice" ] || echo "$choice" > "$EMAIL_CHOICE" ;; esac
        exit "$rc" ) 6>"$EMAIL_LOCK" || rc=$?
      case "$rc" in
        0) echo "Email sent to the UniFi account of this gateway's owner. It should arrive within"
           echo "a few minutes. If it doesn't, check the spam folder." ;;
        3) echo "UniFi didn't confirm the email. If it doesn't arrive within a few minutes, try:"
           echo "$0 email test" ;;
        5) echo "Emails can't be sent from this gateway: UniFi's email service or the owner's"
           echo "UniFi account wasn't found. Blocking isn't affected."; return 1 ;;
        4) echo "Another email is being sent. Try again in a few minutes."; return 1 ;;
        2) echo "Too many emails in a short time. Try again tomorrow."; return 1 ;;
        *) echo "UniFi didn't accept the email. Blocking isn't affected."; return 1 ;;
      esac ;;
    off) ( flock 6; echo no > "$EMAIL_CHOICE" ) 6>"$EMAIL_LOCK"; echo "Emails are off." ;;
    "")  echo "Emails: $(email_state)"
         echo "Change it with: $0 email on | off | test" ;;
    *)   echo "Usage: $0 email [on|off|test]"; return 1 ;;
  esac
}

# Asked once, by the installer. No answer (or no terminal) leaves it off and unasked.
ask_email() {
  local answer=""
  [ ! -f "$EMAIL_CHOICE" ] && { : < /dev/tty; } 2>/dev/null || return 0
  [ -n "$(email_recipient)" ] || return 0
  echo
  echo "Email alerts (optional): unifi-blocklist can email this gateway's owner when"
  echo "blocking needs attention, when it's fixed, and when a new version is out. They"
  echo "are sent through UniFi, so they look like they come from UniFi."
  read -r -t 120 -p "Turn on email alerts? [y/N] " answer < /dev/tty || { echo; return 0; }
  case "$answer" in [Yy]*) cmd_email on || echo no > "$EMAIL_CHOICE" ;; *) cmd_email off ;; esac
}

fetch_or_keep() {
  # A retry only fetches what failed, or what has no saved copy any more.
  if [ "$mode" = retry ] && [ ! -s "$CACHE_DIR/$1.warning" ] && [ -s "$CACHE_DIR/$1" ]; then return 0; fi
  fetch_source "$@"
}

update_lists() {
  local tmp id url ad_ids="" lists=0 files=() ad_files=() srcs=() total ids prev
  local reporting=1 mode="${1:-full}" fetched=0
  update_stage "Checking selected feeds"
  grep -q '^C|' "$CATALOG" 2>/dev/null || { log "ERROR: can't read $CATALOG, nothing changed. Run the installer again."; return 1; }
  mkdir -p "$CACHE_DIR"
  # Work from the recorded selection, so that what gets applied is always what was recorded.
  if [ "$mode" != retry ] && remember_selection; then local ENABLED_FILE="$ATTEMPTED"; fi
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"; trap - RETURN' RETURN
  # The Ad Block level goes into UniFi's Ad Block list instead of the block list.
  replacing_adblock && ad_ids=" $(enabled_sources ads | paste -sd' ') "
  ids="$(enabled_sources)"
  total=$(( $(echo "$ids" | wc -w) + ${#LIST_URLS[@]} ))
  for id in $ids; do
    url="$(source_url "$id")"
    [ -n "$url" ] || { log "WARNING: unknown source $id in catalog"; continue; }
    lists=$((lists + 1))
    update_stage "Feed $lists/$total  $id"
    if ! fetch_or_keep "$id" "$url" "$tmp"; then
      # A new Ad Block level that can't be downloaded doesn't switch off the previous one.
      prev=""
      if [ -z "$ad_ids" ] && enabled_sources ads | grep -qxF "$id"; then prev="$(previous_ad_source)"; fi
      if [ -n "$prev" ]; then
        log "Keeping the previous Ad Block level until $id can be downloaded"
        files+=("$CACHE_DIR/$prev"); srcs+=("$prev")
      else
        log "ERROR: no copy of $id available, skipping it"
      fi
    elif [[ "$ad_ids" == *" $id "* ]]; then
      ad_files+=("$CACHE_DIR/$id")
    else
      files+=("$CACHE_DIR/$id"); srcs+=("$id")
    fi
  done
  for url in "${LIST_URLS[@]}"; do
    # Cache by URL, so reordering or replacing URLs never mixes up their copies.
    id="$(extra_id "$url")"
    lists=$((lists + 1))
    update_stage "Feed $lists/$total  $id"
    if fetch_or_keep "$id" "$url" "$tmp"; then files+=("$CACHE_DIR/$id"); srcs+=("$id|$url"); else log "ERROR: no copy of $id available, skipping it"; fi
  done
  write_report
  # By hand, show the report. In the journal one line is enough: the caller shows the rest.
  if [ -s "$PROBLEM" ]; then
    if [ -z "${INVOCATION_ID:-}" ]; then echo; cat "$PROBLEM"; echo; else log "Some lists could not be downloaded, see: $0 status"; fi
  fi
  if [ "$mode" = retry ]; then
    [ "$fetched" -gt 0 ] || return 0
    log "$fetched lists that failed before could be downloaded now"
  elif [ "$OFFLINE" = 0 ]; then
    check_for_update
  fi
  if [ "$lists" -gt 0 ] && [ $((${#files[@]} + ${#ad_files[@]})) -eq 0 ]; then
    if [ -f "$MERGED" ]; then log "ERROR: none of the selected lists could be downloaded, keeping the previous ones"
    else log "ERROR: none of the selected lists could be downloaded, UniFi's own filter is unchanged"; fi
    if [ -n "${ad_ids// /}" ] && [ -f "$MERGED" ] && [ ! -s "$ADS" ]; then with_lock use_unifi_adblock; fi
    return 1
  fi
  [ -f "$CUSTOM_BLOCK_FILE" ] && normalise < "$CUSTOM_BLOCK_FILE" > "$tmp/custom" && files+=("$tmp/custom") && srcs+=("custom")
  update_stage "Merging and checking lists"
  with_lock merge_and_apply || return $?
  # Not if filtering is off or CoreDNS isn't running: then nothing is loaded yet.
  if [ "$(list_sum)" = "$(cat "$APPLIED" 2>/dev/null)" ]; then touch "$ACTIVE_SINCE"; fi
  return 0
}

# Second half of update_lists, under the lock: uses its tmp, lists, files, ad_files, ad_ids and srcs.
merge_and_apply() {
  local n n_ads changed=1
  if [ ${#files[@]} -gt 0 ]; then sort -u "${files[@]}" > "$tmp/merged"; else : > "$tmp/merged"; fi
  if [ ${#ad_files[@]} -gt 0 ]; then sort -u "${ad_files[@]}" > "$tmp/ads"; else : > "$tmp/ads"; fi
  if [ ${#ad_files[@]} -eq 0 ] && [ -n "${ad_ids// /}" ] && [ -s "$ADS" ]; then
    cp "$ADS" "$tmp/ads" || return 1
    log "Keeping the previous Ad Block level until the selected one can be downloaded"
  fi
  n=$(wc -l < "$tmp/merged"); n_ads=$(wc -l < "$tmp/ads")
  # The lower bound guards against truncated downloads; custom domains alone can be any size.
  if { [ "$lists" -gt 0 ] && [ $((n + n_ads)) -lt "$MIN_ENTRIES" ]; } || [ $((n + n_ads)) -gt "$MAX_ENTRIES" ]; then
    log "ERROR: lists have $((n + n_ads)) domains in total (allowed $MIN_ENTRIES-$MAX_ENTRIES), keeping previous list"
    return 1
  fi
  [ $((n + n_ads)) -eq 0 ] && log "Nothing selected: only UniFi's own block list entries will be active"
  printf '%s\n' "${srcs[@]}" | grep . > "$MERGED_SOURCES"
  if [ -f "$MERGED" ] && cmp -s "$tmp/merged" "$MERGED" && cmp -s "$tmp/ads" "$ADS"; then
    changed=0
  else
    mv "$tmp/merged" "$MERGED" && mv "$tmp/ads" "$ADS" || { log "ERROR: could not write $MERGED / $ADS"; return 1; }
    log "Downloaded new list: $n domains + $n_ads Ad Block"
  fi
  # Only now: the watcher goes by this, together with the lists.
  if [ "$n_ads" -eq 0 ] && [ -n "${ad_ids// /}" ]; then touch "$ADS_FALLBACK" || return 1; else rm -f "$ADS_FALLBACK"; fi
  if [ "$changed" = 0 ] && [ "$(list_sum)" = "$(cat "$APPLIED" 2>/dev/null)" ] && right_ad_list; then
    log "List unchanged ($n domains + $n_ads Ad Block)"
    build_blockpage
    return 0
  fi
  apply_now force
}

# Write UniFi's own entries + sentinel + our list into the CoreDNS block file.
cmd_apply() { with_lock apply_now "${1:-}"; }

# Checksum of the lists as applied, so status can tell whether CoreDNS has them.
list_sum() { { cat "$MERGED"; echo "--- ads"; cat "$ADS"; } 2>/dev/null | sha256sum; }

# Callers hold the lock.
apply_now() {
  [ -f "$MERGED" ] || { log "No downloaded list yet, run: $0 update"; return 1; }
  [ -d "$(dirname "$TARGET")" ] || { log "$(dirname "$TARGET") missing: content filtering is off for all networks, skipping"; return 0; }
  apply_locked "${1:-}"
}

apply_locked() {
  local force="$1" tmp err
  if [ -f "$TARGET" ] && grep -qxF "$SENTINEL" "$TARGET"; then
    [ "$force" = "force" ] || return 0   # already applied
    # Everything above the sentinel came from UniFi.
    sed "/^${SENTINEL//./\\.}\$/,\$d" "$TARGET" > "$UI_LIST"
  else
    # UniFi (re)generated the file: its whole content is the UI block list.
    cp "$TARGET" "$UI_LIST" 2>/dev/null || : > "$UI_LIST"
  fi

  # Keep the file CoreDNS is running with, to roll back to.
  # Write failures return 3: CoreDNS wasn't touched, so retrying soon is harmless.
  if [ -f "$TARGET" ]; then
    err="$(cp "$TARGET" "$PREVIOUS" 2>&1)" || { log "ERROR: could not back up $TARGET (${err:-unknown error})"; return 3; }
  else
    rm -f "$PREVIOUS"
  fi
  tmp="$(mktemp "$(dirname "$TARGET")/.domainlist_0.XXXXXX" 2>&1)" || { log "ERROR: could not create a file in $(dirname "$TARGET") ($tmp)"; return 3; }
  if ! err="$( { { cat "$UI_LIST" && echo "$SENTINEL" && cat "$MERGED"; } > "$tmp" && chmod 644 "$tmp" && mv "$tmp" "$TARGET"; } 2>&1 )"; then
    rm -f "$tmp"; log "ERROR: could not write $TARGET (${err:-unknown error}), previous list left in place"; return 3
  fi
  log "Applied $(wc -l < "$MERGED") domains (+$(grep -c . "$UI_LIST") from UniFi UI) to $TARGET"
  if replacing_adblock && ads_missing; then
    keep_unifi_adblock || { rollback_target; return 3; }
  elif replacing_adblock; then
    load_unifi_adblock || { rollback_files; return 3; }
  else
    release_unifi_adblock
  fi
  update_stage "Reloading and verifying CoreDNS"
  restart_coredns verify
  case $? in
    0) list_sum > "$APPLIED"; memory_note; build_blockpage ;;
    2) build_blockpage; return 0 ;;
    *) rollback; return 1 ;;
  esac
}

# Put back the files CoreDNS was running with before the failed apply.
rollback() {
  log "Restoring the previous block list"
  rollback_files || return 1
  restart_coredns
}

rollback_files() {
  rollback_target || return 1
  # No earlier replacement to go back to: give UniFi its own Ad Block list back.
  if [ -f "$ADS_PREV" ]; then cp "$ADS_PREV" "$ADS_DIR/content_filtering_list_01.csv"
  elif [ "$FROM_FALLBACK" = 1 ]; then touch "$ADS_FALLBACK" && keep_unifi_adblock || return 1
  else release_unifi_adblock; fi
  return 0
}

FROM_FALLBACK=0
# The block file only.
rollback_target() {
  local tmp
  tmp="$(mktemp "$(dirname "$TARGET")/.domainlist_0.XXXXXX")" || return 1
  if [ -f "$PREVIOUS" ]; then cp "$PREVIOUS" "$tmp"; else cp "$UI_LIST" "$tmp"; fi
  chmod 644 "$tmp" && mv "$tmp" "$TARGET" || { rm -f "$tmp"; log "ERROR: could not restore $TARGET"; return 1; }
}

# --- UniFi's Ad Block list ----------------------------------------------------
#
# UniFi's free Ad Block uses a list of ad hostnames that CoreDNS reads from
# UNIFI_LIST_DIR at start-up and that UniFi's updater replaces from the cloud,
# followed by an in-place reload that can exceed CoreDNS's memory limit. We put a
# CSV in the same format, built from the selected Ad Block level, read-only over
# that directory, and an empty read-only directory over the updater's unpack
# directory so its updates stop before they install or reload anything. UniFi's
# own files stay untouched underneath; unmounting restores them.

replacing_adblock() { [ "${REPLACE_UNIFI_ADBLOCK:-0}" = 1 ] && [ -d "$UNIFI_LIST_DIR" ] && [ -d "$UNIFI_UPDATER_TMP" ]; }
adblock_mounted() { mountpoint -q "$UNIFI_LIST_DIR" && mountpoint -q "$UNIFI_UPDATER_TMP"; }
# A level is selected, but none of its lists has been downloaded yet.
ads_pending() {
  local id ids
  ids="$(enabled_sources ads)"
  [ -n "$ids" ] || return 1
  for id in $ids; do [ ! -s "$CACHE_DIR/$id" ] || return 1; done
}
# There was no previous level to keep either. An empty replacement would then
# switch ad blocking off, so UniFi's own list stays in use. (No level selected is
# different: the empty replacement is what was asked for.) Decided together with
# the merged lists, so a download that isn't applied yet changes nothing here.
ads_missing() { [ -e "$ADS_FALLBACK" ]; }
# CoreDNS was started with the Ad Block list that belongs to the current state.
right_ad_list() {
  replacing_adblock || return 0
  if ads_missing; then ! mountpoint -q "$UNIFI_LIST_DIR" && mountpoint -q "$UNIFI_UPDATER_TMP"; else adblock_mounted; fi
}
# Under the lock: another run may have put it right in the meantime.
repair_ad_list() { right_ad_list || apply_now force; }
# Under the lock: no list at all arrived, and ad blocking was switched off before.
use_unifi_adblock() {
  touch "$ADS_FALLBACK" || return 1
  right_ad_list || apply_now force
}
# Ad Block source in the applied block list (REPLACE_UNIFI_ADBLOCK=0) that still has a cached copy.
previous_ad_source() {
  local id
  while read -r id; do
    if [ -s "$CACHE_DIR/$id" ] && awk -F'|' -v g="$EXCLUSIVE_GROUP" -v id="$id" '$1=="C" && $2==g && $5==id {f=1} END{exit !f}' "$CATALOG"; then echo "$id"; return 0; fi
  done < <(cat "$MERGED_SOURCES" 2>/dev/null)
}

ro_mount() {
  mountpoint -q "$2" && return 0
  mount --bind "$1" "$2" && mount -o remount,ro,bind "$2" && return 0
  umount "$2" 2>/dev/null
  log "ERROR: could not mount $1 read-only on $2"
  return 1
}

# Write the replacement list and mount it. Returns 1 without touching CoreDNS on failure.
load_unifi_adblock() {
  local tmp csv="$ADS_DIR/content_filtering_list_01.csv"
  mkdir -p "$ADS_DIR" "$UPDATER_BLOCK_DIR" || return 1
  # Keep UniFi's rows for other categories (they only apply with a subscription).
  if ! mountpoint -q "$UNIFI_LIST_DIR" || ! [ -f "$UNIFI_OTHER" ]; then
    { cat "$UNIFI_LIST_DIR"/content_filtering_list_*.csv 2>/dev/null | tr -d '\r' \
        | awk -F, 'NF == 3 && $1 != "category" && $1 != "ADVERTISEMENT"' > "$UNIFI_OTHER.tmp" && mv "$UNIFI_OTHER.tmp" "$UNIFI_OTHER"; } \
      || { log "ERROR: could not read UniFi's Ad Block list in $UNIFI_LIST_DIR"; return 1; }
  fi
  rm -f "$ADS_PREV"
  # UniFi's list was only standing in, with its updater blocked: a rollback goes back to that.
  FROM_FALLBACK=0
  if ! mountpoint -q "$UNIFI_LIST_DIR" && mountpoint -q "$UNIFI_UPDATER_TMP"; then FROM_FALLBACK=1; fi
  # Only a list that is in use now is worth going back to.
  if mountpoint -q "$UNIFI_LIST_DIR" && [ -f "$csv" ]; then cp "$csv" "$ADS_PREV"; fi
  # domain_zone rows also cover subdomains, like the block list (UniFi's own rows are exact names).
  tmp="$(mktemp "$ADS_DIR/.list.XXXXXX")" || return 1
  if ! { echo "category,host,type"; cat "$UNIFI_OTHER"; echo "ADVERTISEMENT,$AD_SENTINEL,domain_zone"
         awk '{print "ADVERTISEMENT," $1 ",domain_zone"}' "$ADS" 2>/dev/null; } | sed 's/$/\r/' > "$tmp" \
     || ! chmod 644 "$tmp" || ! mv "$tmp" "$csv"; then
    rm -f "$tmp"; log "ERROR: could not write $csv"; return 1
  fi
  ro_mount "$ADS_DIR" "$UNIFI_LIST_DIR" && ro_mount "$UPDATER_BLOCK_DIR" "$UNIFI_UPDATER_TMP" || return 1
  touch "$ADS_MOUNTED"
  log "Ad Block: $(wc -l < "$ADS" 2>/dev/null || echo 0) domains replace UniFi's own list"
}

# Give UniFi its own Ad Block list and updater back. CoreDNS picks the list up at its next start.
# Use UniFi's own list for now. Its updater stays blocked: its in-place reload
# could exceed the memory limit next to our lists.
keep_unifi_adblock() {
  # First, so that the watcher tries again if a mount fails.
  touch "$ADS_MOUNTED"
  mkdir -p "$UPDATER_BLOCK_DIR" || return 1
  if mountpoint -q "$UNIFI_LIST_DIR"; then umount "$UNIFI_LIST_DIR" || { log "ERROR: could not unmount $UNIFI_LIST_DIR"; return 1; }; fi
  rm -f "$ADS_PREV"
  ro_mount "$UPDATER_BLOCK_DIR" "$UNIFI_UPDATER_TMP" || return 1
  log "UniFi's own Ad Block list stays in use until the selected level can be downloaded"
}

release_unifi_adblock() {
  if mountpoint -q "$UNIFI_LIST_DIR"; then
    umount "$UNIFI_LIST_DIR" && log "UniFi's own Ad Block list is back" || log "ERROR: could not unmount $UNIFI_LIST_DIR"
  fi
  if mountpoint -q "$UNIFI_UPDATER_TMP"; then
    umount "$UNIFI_UPDATER_TMP" && log "UniFi's Ad Block list updates are back" || log "ERROR: could not unmount $UNIFI_UPDATER_TMP"
  fi
  rm -f "$ADS_MOUNTED"
  return 0
}

# CoreDNS runs in a memory-limited cgroup and is killed (then restarted by UniFi) when it hits the limit.
coredns_memory() {
  local cur max
  cur="$(cat "$CGROUP/memory.current" 2>/dev/null)"; max="$(cat "$CGROUP/memory.max" 2>/dev/null)"
  [[ "$cur" =~ ^[0-9]+$ && "$max" =~ ^[0-9]+$ ]] && echo "$((cur >> 20)) $((max >> 20))"
}
memory_note() {
  local cur max
  read -r cur max <<< "$(coredns_memory)"
  [ -n "${max:-}" ] && [ $((cur * 100 / max)) -ge 85 ] \
    && log "WARNING: CoreDNS uses $cur of its $max MB memory limit. Choose fewer or smaller categories."
  return 0
}

# --- block page -----------------------------------------------------------------
#
# Names on the block list are answered with 203.0.113.250, where UniFi's lighttpd
# serves a generic page from LIGHTTPD_WWW (for HTTPS with a certificate made for the
# visited name, signed by UniFi's own CA). We mount our page there read-only, with
# an index of the block list split into BP_SHARDS files by a hash of the domain.
# The page hashes the visited name and its parents the same way, fetches those few
# files from the same address and shows the category and list that matched.

BP_SHARDS=1024
BP_CHARS="abcdefghijklmnopqrstuvwxyz0123456789-._"

blockpage_wanted() { [ "${BLOCK_PAGE:-0}" = 1 ] && [ -d "$LIGHTTPD_WWW" ] && [ -f "$BLOCKPAGE_SRC" ]; }

# List names and the enabled categories behind them, as JSON for the page.
blockpage_meta() {
  local keys
  keys="$(enabled_keys | paste -sd'|' -)"
  awk -F'|' -v keys="$keys" -v ads="$EXCLUSIVE_GROUP" -v updated="$(date -r "$MERGED" '+%F %H:%M')" \
      -v shards="$BP_SHARDS" -v chars="$BP_CHARS" -v custom="$(basename "$CUSTOM_BLOCK_FILE")" '
    function js(v) { gsub(/\\/, "\\\\", v); gsub(/"/, "\\\"", v); return "\"" v "\"" }
    BEGIN { n = split(keys, k, "|"); for (i = 1; i <= n; i++) want[k[i]] = 1 }
    FILENAME != ARGV[1] { if ($2 != "") extra[++ne] = $1 "|" $2; next }
    $1 == "S" { name[$2] = $4; order[++ns] = $2 }
    $1 == "C" && ($3 in want) && $5 != "-" {
      label = $4; sub(/ \([^)]*\)$/, "", label); group = $2
      if (group == ads) { label = "Ads and tracking"; group = "Ad Block" }
      m = split($5, s, " ")
      obj = "{\"name\":" js(label) ",\"group\":" js(group) "}"
      # Test first: mawk creates cats[x] on the left of an assignment before evaluating the right.
      for (i = 1; i <= m; i++) if (s[i] in cats) cats[s[i]] = cats[s[i]] "," obj; else cats[s[i]] = obj
    }
    END {
      printf "{\"updated\":%s,\"shards\":%d,\"chars\":%s,\"sources\":{", js(updated), shards, js(chars)
      printf "\"ui\":{\"name\":\"UniFi block list\",\"categories\":[]},\"custom\":{\"name\":%s,\"categories\":[]}", js(custom)
      for (i = 1; i <= ns; i++) if (order[i] in cats) printf ",%s:{\"name\":%s,\"categories\":[%s]}", js(order[i]), js(name[order[i]]), cats[order[i]]
      for (i = 1; i <= ne; i++) { split(extra[i], e, "|"); sub(/^[a-z]+:\/\//, "", e[2]); sub(/[\/?#].*/, "", e[2]); sub(/.*@/, "", e[2]); printf ",%s:{\"name\":%s,\"categories\":[]}", js(e[1]), js(e[2]) }
      print "}}"
    }' "$CATALOG" "$MERGED_SOURCES"
}

# (Re)build the index when the block list changed, then make sure the page is mounted.
# Callers hold the lock. Failures are logged; blocking is never affected.
build_blockpage() {
  local tmp sum tab=$'\t'
  blockpage_wanted || { release_blockpage; return 0; }
  update_stage "Checking block page index"
  [ -f "$MERGED" ] && [ -f "$MERGED_SOURCES" ] || return 0
  sum="$({ cat "$BASE_DIR/blocklist.sh" "$CATALOG" "$MERGED_SOURCES" "$UI_LIST" "$ENABLED_FILE" "$BLOCKPAGE_SRC"; sha256sum < "$MERGED"
           [ -f "$CUSTOM_BLOCK_FILE" ] && cat "$CUSTOM_BLOCK_FILE"; } 2>/dev/null | sha256sum)"
  if [ "$sum" != "$(cat "$BP_SUM" 2>/dev/null)" ] || ! [ -f "$BLOCKPAGE_DIR/__ub/meta.json" ]; then
    tmp="$(mktemp -d "$STATE_DIR/.blockpage.XXXXXX")" || { log "ERROR: could not build the block page"; return 1; }
    mkdir -p "$tmp/__ub/i" "$BLOCKPAGE_DIR"
    # "domain<TAB>id,id" for every block list entry, then one file per hash bucket.
    {
      while IFS='|' read -r id _; do
        case "$id" in
          custom) [ -f "$CUSTOM_BLOCK_FILE" ] && normalise < "$CUSTOM_BLOCK_FILE" | awk '{print $1 "\tcustom"}' ;;
          *) [ -f "$CACHE_DIR/$id" ] && awk -v id="$id" '{print $1 "\t" id}' "$CACHE_DIR/$id" ;;
        esac
      done < "$MERGED_SOURCES"
      [ -f "$UI_LIST" ] && awk 'NF {print tolower($1) "\tui"}' "$UI_LIST"
    } | LC_ALL=C sort -u \
      | awk -F'\t' '$1 == p {ids = ids "," $2; next} {if (p != "") print p "\t" ids; p = $1; ids = $2} END {if (p != "") print p "\t" ids}' \
      | awk -F'\t' -v C="$BP_CHARS" -v N="$BP_SHARDS" \
          '{h = 0; n = length($1); for (i = 1; i <= n; i++) h = (h * 31 + index(C, substr($1, i, 1))) % N; print h "\t" $0}' \
      | LC_ALL=C sort -t "$tab" -k1,1n -s \
      | awk -F'\t' -v d="$tmp/__ub/i" '{if (!started || $1 != b) {if (started) close(f); f = d "/" $1; b = $1; started = 1} print $2 "\t" $3 > f}'
    if ! blockpage_meta > "$tmp/__ub/meta.json" || ! cp "$BLOCKPAGE_SRC" "$tmp/index.html"; then
      rm -rf "$tmp"; log "ERROR: could not build the block page"; return 1
    fi
    # Swap in place: the mount refers to BLOCKPAGE_DIR itself, so replace what's inside it.
    chmod -R u=rwX,go=rX "$tmp"
    rm -rf "$BLOCKPAGE_DIR/__ub.old"
    [ -d "$BLOCKPAGE_DIR/__ub" ] && mv "$BLOCKPAGE_DIR/__ub" "$BLOCKPAGE_DIR/__ub.old"
    mv "$tmp/__ub" "$BLOCKPAGE_DIR/__ub" && mv "$tmp/index.html" "$BLOCKPAGE_DIR/index.html"
    chmod 755 "$BLOCKPAGE_DIR"
    rm -rf "$BLOCKPAGE_DIR/__ub.old" "$tmp"
    echo "$sum" > "$BP_SUM"
    log "Block page: index of $(cat "$BLOCKPAGE_DIR"/__ub/i/* 2>/dev/null | wc -l) domains"
  fi
  if ! mountpoint -q "$LIGHTTPD_WWW"; then
    ro_mount "$BLOCKPAGE_DIR" "$LIGHTTPD_WWW" || return 1
    log "Block page: shows why a site is blocked"
  fi
  touch "$BP_MOUNTED"
}

# Give UniFi its own block page back.
release_blockpage() {
  # lighttpd may have a file open for a moment; a lazy unmount then detaches it once it's done.
  if mountpoint -q "$LIGHTTPD_WWW"; then
    { umount "$LIGHTTPD_WWW" 2>/dev/null || umount -l "$LIGHTTPD_WWW"; } && log "UniFi's own block page is back" || log "ERROR: could not unmount $LIGHTTPD_WWW"
  fi
  rm -f "$BP_MOUNTED"
  return 0
}

# Re-apply whenever UniFi regenerates the list (reboot, UI settings change).
# After a failed restart, wait 1, 2, 4 ... 60 minutes before trying again, since
# every attempt pauses DNS. A failed write is retried at the normal interval.
cmd_watch() {
  local fails=0 wait rc
  log "Watching $TARGET every ${WATCH_INTERVAL}s"
  while :; do
    # Pick up changes to blocklist.conf without restarting the watcher.
    # shellcheck source=/dev/null
    [ -f "$CONF_FILE" ] && . "$CONF_FILE"
    rc=""
    if [ ! -f "$MERGED" ]; then
      :   # nothing downloaded yet, the update applies the first list
    elif [ -f "$TARGET" ] && ! grep -qxF "$SENTINEL" "$TARGET"; then
      log "Block list was regenerated by UniFi, re-applying"
      cmd_apply; rc=$?
    elif [ -f "$TARGET" ] && [ -f "$ADS_MOUNTED" ] && ! right_ad_list; then
      # Only mounts we had in place; turning the setting on or off is for 'update'.
      log "The Ad Block list isn't the selected one any more (mounts changed), re-applying"
      with_lock repair_ad_list; rc=$?
    fi
    # The block page doesn't need CoreDNS: just mount it again (after a reboot, for example).
    if [ -z "$rc" ] && [ -f "$BP_MOUNTED" ] && blockpage_wanted && ! mountpoint -q "$LIGHTTPD_WWW"; then
      with_lock build_blockpage
    fi
    if [ -n "$rc" ]; then
      if [ "$rc" -eq 0 ]; then
        fails=0
      elif [ "$rc" -eq 3 ]; then
        log "Re-applying failed, trying again in ${WATCH_INTERVAL}s"
      else
        [ "$fails" -lt 6 ] && fails=$((fails + 1))
        wait=$((60 << (fails - 1))); [ "$wait" -gt 3600 ] && wait=3600
        log "Re-applying failed, trying again in ${wait}s"
        sleep "$wait"
        continue
      fi
    fi
    sleep "$WATCH_INTERVAL"
  done
}

# "Fri 2026-10-09 03:53:54 AEDT 12h left ..." from list-timers -> "2026-10-09 03:53|12h".
next_update() {
  # Newer systemd omits "left". Stop before LAST, even for multi-part durations.
  LC_ALL=C systemctl --no-pager --no-legend list-timers unifi-blocklist-update.timer 2>/dev/null | awk '
    NR == 1 && $2 ~ /^[0-9]+-/ {
      l = ""
      for (i = 5; i <= NF && $i ~ /^[0-9.]+[a-z]+$/; i++) l = l (l ? " " : "") $i
      print $2 " " substr($3, 1, 5) "|" l
      exit
    }'
}

# Last finished run of the update service (timer, menu, install or upgrade).
last_update() {
  local when result
  when="$(systemctl show unifi-blocklist-update.service -p ExecMainExitTimestamp --value 2>/dev/null)"
  result="$(systemctl show unifi-blocklist-update.service -p Result --value 2>/dev/null)"
  [ -n "$when" ] || { echo "not since boot"; return; }
  when="$(date -d "$when" '+%F %H:%M' 2>/dev/null || echo "$when")"
  [ -s "$PROBLEM" ] && { [ "$result" = success ] || [ ! -f "$MERGED" ]; } && { echo "$when (finished, but downloads failed)"; return; }
  [ "$result" = success ] && echo "$when (ok)" || echo "$when (failed, see: grep unifi-blocklist /var/log/messages)"
}

# Print a space-separated list wrapped to fit beside the status labels.
wrap_list() { fold -s -w 56 | sed 's/ *$//; 1!s/^/              /'; }

# 1234567 -> 1,234,567
commas() {
  awk '{ n=$1; tail=""; while (length(n)>3) {
    tail="," substr(n,length(n)-2) tail; n=substr(n,1,length(n)-3)
  } print n tail }'
}

# Include selected feeds only. Extra URLs may contain secrets, so show their cache IDs.
extra_id() { printf 'extra-%s\n' "$(printf '%s' "$1" | sha256sum | cut -c1-12)"; }

selected_feeds() {
  local url
  enabled_sources
  [ "${#LIST_URLS[@]}" -gt 0 ] || return 0
  for url in "${LIST_URLS[@]}"; do extra_id "$url"; done
}

cmd_feeds() {
  local now id cache age note stamp mirror total=0 warnings=0 mirrored=0
  now=$(date +%s)
  while read -r id; do
    [ -n "$id" ] || continue
    cache="$CACHE_DIR/$id"
    total=$((total + 1))
    note=""
    mirror=""
    age="-"
    if [ -s "$cache" ] && stamp=$(stat -c %Y "$cache" 2>/dev/null); then
      age=$(( (now - stamp) / 3600 ))
      [ "$age" -ge 24 ] && note="stale"
      age="${age}h"
      if [ -s "$cache.warning" ]; then
        note="${note:+$note, }using cache: $(cat "$cache.warning")"
      fi
      [ ! -s "$cache.mirror" ] || { mirror=" (from the $(cat "$cache.mirror"))"; mirrored=$((mirrored + 1)); }
    else
      note="no cache"
      [ ! -s "$cache.warning" ] || note="$note: $(cat "$cache.warning")"
    fi
    [ -z "$note" ] || warnings=$((warnings + 1))
    if [ "${1:-}" != summary ]; then
      printf '%-20s %5s  %s\n' "$id" "$age" "${note:-ok}$mirror"
    fi
  done < <(selected_feeds | sort -u)
  if [ "${1:-}" = summary ]; then
    echo "Feeds       : $total selected, $warnings warnings$( [ "$mirrored" -gt 0 ] && echo ", $mirrored from a mirror")$( [ "$warnings" -gt 0 ] && echo ' (run: blocklist.sh feeds)')"
  fi
}

# Single-source categories share the count of the underlying cached domain list.
category_label() {
  local label="$1" src="$2" count
  if [[ "$src" != "-" && "$src" != *" "* && -s "$CACHE_DIR/$src" ]]; then
    count=$(wc -l < "$CACHE_DIR/$src" | commas)
    label="$label ($count)"
  fi
  echo "$label"
}

cmd_status() {
  local pid mem notice n n_ads next left
  pid="$(coredns_pid)"
  mem="$(coredns_memory)"
  notice="$(update_notice)"
  echo "Version     : $VERSION"
  [ -z "$notice" ] || echo "$notice"
  echo "Categories  : $(enabled_keys | paste -sd' ' | wrap_list)"
  if [ -f "$MERGED" ]; then
    n="$(wc -l < "$MERGED" | commas)"; n_ads="$(cat "$ADS" 2>/dev/null | wc -l | commas)"
    [ "$n_ads" = 0 ] && n_ads=""
    echo "Domains     : $n${n_ads:+ + $n_ads Ad Block} (last changed $(date -r "$MERGED" '+%F %H:%M'))"
  else
    echo "Domains     : none downloaded yet"
  fi
  if adblock_mounted && [ -s "$ADS" ] && ads_pending; then
    echo "Ad Block    : previous level (the selected one isn't downloaded yet)"
  elif adblock_mounted && [ -s "$ADS" ]; then
    echo "Ad Block    : selected level replaces UniFi's own list"
  elif adblock_mounted; then
    echo "Ad Block    : off (no level selected, UniFi's own list isn't used either)"
  elif replacing_adblock && ads_missing; then
    echo "Ad Block    : UniFi's own list, until the selected level is downloaded"
  elif [ "${REPLACE_UNIFI_ADBLOCK:-0}" = 1 ]; then
    echo "Ad Block    : UniFi's own list (replacement not loaded yet)"
  else
    echo "Ad Block    : UniFi's own list (REPLACE_UNIFI_ADBLOCK=0)"
  fi
  if mountpoint -q "$LIGHTTPD_WWW" && [ -f "$BLOCKPAGE_DIR/__ub/meta.json" ]; then
    echo "Block page  : shows the category and list"
  elif [ "${BLOCK_PAGE:-0}" = 1 ]; then
    echo "Block page  : UniFi's own page (not loaded yet)"
  else
    echo "Block page  : UniFi's own page (BLOCK_PAGE=0)"
  fi
  if [ ! -f "$MERGED" ]; then
    echo "Applied     : NO, no lists yet (UniFi's own filter is unchanged)"
  elif ! [ -f "$TARGET" ] || ! grep -qxF "$SENTINEL" "$TARGET"; then
    echo "Applied     : NO"
  elif [ -f "$MERGED" ] && [ "$(list_sum)" = "$(cat "$APPLIED" 2>/dev/null)" ] \
       && { ! replacing_adblock || ! [ -f "$ADS" ] || ads_missing || adblock_mounted; }; then
    echo "Applied     : yes"
  else
    echo "Applied     : pending (last apply failed or still running)"
    echo "              see: grep unifi-blocklist /var/log/messages"
  fi
  if [ -n "$pid" ]; then echo "CoreDNS     : running (pid $pid${mem:+, ${mem% *} of ${mem#* } MB memory limit})"; else echo "CoreDNS     : not running"; fi
  systemctl is-active --quiet unifi-blocklist-watch.service && echo "Watcher     : running" || echo "Watcher     : stopped"
  echo "Last run    : $(last_update)"
  cmd_feeds summary
  [ ! -s "$PROBLEM" ] || cat "$PROBLEM"
  IFS='|' read -r next left <<< "$(next_update)"
  echo "Next update : ${next:-timer not running}${left:+ (in $left)}"
  echo "Emails      : $(email_state)"
}

# Units are copied (not symlinked) into /etc so systemd can read them at early
# boot; /etc/systemd/system survives firmware updates on UniFi OS.
cmd_install() {
  local u rc=0
  cmd_check || { echo; echo "Compatibility check failed, not installing. See the hints above."; return 1; }
  chmod +x "$BASE_DIR/blocklist.sh"
  [ -f "$CONF_FILE" ] || cp "$BASE_DIR/blocklist.conf.example" "$CONF_FILE"
  [ -f "$ENABLED_FILE" ] || save_enabled $DEFAULT_CATEGORIES
  for u in $UNITS; do
    [ -s "$BASE_DIR/systemd/$u" ] && sed "s#@BASE_DIR@#${BASE_DIR}#g" "$BASE_DIR/systemd/$u" > "$SYSTEMD_DIR/$u" \
      || { echo "Could not install the service $u. Run the installer again."; return 1; }
  done
  # The timers before the download, during which the user may disconnect. If the
  # retry fires at once, the download lock keeps the two apart.
  systemctl daemon-reload \
    && systemctl enable unifi-blocklist-watch.service unifi-blocklist-update.timer unifi-blocklist-retry.timer \
    && systemctl restart unifi-blocklist-watch.service \
    && systemctl start unifi-blocklist-update.timer unifi-blocklist-retry.timer \
    || { echo; echo "Could not start the background services. Run the installer again, or see: journalctl -n 30"; return 1; }
  echo
  run_update_detached quiet || rc=1
  if [ "$rc" -ne 0 ]; then
    # Without any list source the installation is still complete: the retry gets the lists later.
    [ -s "$PROBLEM" ] && [ ! -f "$MERGED" ] || return 1
    echo
    echo "Installed, but no blocklists are active yet because they can't be downloaded."
    echo "UniFi's own filter keeps working. The lists are added automatically as soon as"
    echo "they can be downloaded. You don't have to install again."
  fi
  echo
  cmd_status
  ask_email
}

# Read-only compatibility check: does this gateway use the same filtering engine?
cmd_check() {
  local ok=0 conf="${UTM_DIR}/coredns_config.conf" mem cur max
  pass() { printf '  [ OK ] %s\n' "$1"; }
  fail() { printf '  [FAIL] %s\n         %s\n' "$1" "$2"; ok=1; }
  warn() { printf '  [WARN] %s\n         %s\n' "$1" "$2"; }
  echo "Compatibility check"
  [ "$(id -u)" = 0 ] && pass "running as root" || fail "not running as root" "Log in over SSH as root."
  [ -x /usr/bin/ubios-udapi-server ] && pass "UniFi OS gateway ($(cat /usr/lib/version 2>/dev/null || echo unknown version))" \
    || fail "ubios-udapi-server not found" "This does not look like a UniFi OS gateway (UCG/UDM/UDR/UXG)."
  [ -x /usr/bin/coredns ] && pass "UniFi CoreDNS present ($(dpkg-query -W -f='${Version}' coredns 2>/dev/null))" \
    || fail "/usr/bin/coredns not found" "This firmware does not use the CoreDNS-based content filter."
  if [ -f "$conf" ] && grep -q include_domain_files "$conf"; then
    pass "content filter engine running with a custom block list ($conf)"
  else
    fail "content filter engine not running" "In UniFi Network: Settings > CyberSecure > Content Filter, turn on Ad Block for your network(s), wait a minute and run this again."
  fi
  [ -d "$(dirname "$TARGET")" ] && pass "block list directory $(dirname "$TARGET")" \
    || fail "$(dirname "$TARGET") missing" "Turn on Ad Block for at least one network (see above)."
  if [ -d "$UNIFI_LIST_DIR" ] && [ -d "$UNIFI_UPDATER_TMP" ]; then
    pass "UniFi's Ad Block list can be replaced ($UNIFI_LIST_DIR)"
  else
    warn "UniFi's Ad Block list not found ($UNIFI_LIST_DIR)" "The selected Ad Block level goes into the block list instead, next to UniFi's own Ad Block list."
  fi
  if [ -d "$LIGHTTPD_WWW" ]; then
    pass "UniFi's block page can be replaced ($LIGHTTPD_WWW)"
  else
    warn "UniFi's block page not found ($LIGHTTPD_WWW)" "Blocking works; the block page just won't show the reason."
  fi
  read -r cur max <<< "$(coredns_memory)"
  [ -n "${max:-}" ] && pass "CoreDNS memory limit: ${max} MB (using ${cur} MB)"
  if ipset list dnsfilter 2>/dev/null | sed -n '/Members/,$p' | grep -q '[0-9]'; then
    pass "filtered networks: $(ipset list dnsfilter | sed -n '/Members/,$p' | tail -n +2 | paste -sd' ')"
  else
    warn "no networks in the filter (ipset dnsfilter is empty)" "Turn on Ad Block for the networks you want covered, otherwise nothing gets filtered."
  fi
  for t in curl flock sha256sum systemctl ipset dig; do
    command -v "$t" >/dev/null || fail "missing tool: $t" "Unexpected on UniFi OS."
  done
  touch /data/.unifi-blocklist-test 2>/dev/null && rm -f /data/.unifi-blocklist-test && pass "/data is writable (survives reboots and firmware updates)" \
    || fail "/data not writable" "Unexpected on UniFi OS."
  mem=$(awk '/MemAvailable/ {print int($2/1024)}' /proc/meminfo)
  [ "$mem" -ge 300 ] && pass "memory available: ${mem} MB" \
    || warn "only ${mem} MB memory available" "Choose fewer/smaller categories, or lower MAX_ENTRIES in blocklist.conf."
  command -v dialog >/dev/null && pass "dialog present (menu available)" || warn "dialog not installed" "The menu won't work; use the categories/enable/disable commands instead."
  diagnose
  if [ "$DIAG" = ok ]; then
    pass "list sources answer (GitHub, HaGeZi)"
  else
    warn "problem with the list sources" "This doesn't affect compatibility. Lists are downloaded once it's solved."
    diagnosis_text | sed 's/^/         /'
    [ "$DIAG" != hagezi ] || echo "         HaGeZi's official mirrors are used instead, if they answer."
  fi
  DIAG=""
  echo
  [ $ok = 0 ] && echo "Result: compatible." || echo "Result: NOT compatible (see FAIL lines)."
  return $ok
}

cmd_uninstall() {
  local u
  systemctl disable --now unifi-blocklist-watch.service unifi-blocklist-update.timer unifi-blocklist-retry.timer 2>/dev/null
  systemctl stop unifi-blocklist-update.service unifi-blocklist-retry.service 2>/dev/null
  for u in $UNITS; do
    rm -f "$SYSTEMD_DIR/$u"
  done
  systemctl daemon-reload
  with_lock remove_our_entries
  log "Uninstalled. Files in $BASE_DIR were left in place."
}

# Put back only what UniFi itself had in the block list, and UniFi's own Ad Block list and block page.
remove_our_entries() {
  local changed=0
  release_blockpage
  if mountpoint -q "$UNIFI_LIST_DIR" || mountpoint -q "$UNIFI_UPDATER_TMP"; then release_unifi_adblock; changed=1; fi
  if [ -f "$TARGET" ] && grep -qxF "$SENTINEL" "$TARGET"; then
    sed "/^${SENTINEL//./\\.}\$/,\$d" "$TARGET" > "$TARGET.tmp" && mv "$TARGET.tmp" "$TARGET"
    changed=1
  fi
  [ "$changed" = 1 ] && restart_coredns
  return 0
}

# --- category selection -----------------------------------------------------

cmd_categories() {
  local group="" g key label src mark
  while IFS='|' read -r _ g key label src; do
    [ "$g" != "$group" ] && { group="$g"; printf '\n%s\n' "$group"; }
    if [ "$src" = "-" ]; then mark="  n/a"; elif is_enabled "$key"; then mark="[ON] "; else mark="[  ] "; fi
    printf '  %s %-28s %s\n' "$mark" "$key" "$(category_label "$label" "$src")"
  done < <(grep '^C|' "$CATALOG")
  echo; echo "n/a = no free list available for this category"
}

group_keys() { awk -F'|' -v g="$1" '$1=="C" && $2==g {print $3}' "$CATALOG"; }

cmd_toggle() {
  local action="$1" key keys other
  shift
  keys="$(enabled_keys)"
  for key in "$@"; do
    key="${key^^}"
    grep -q "^C|[^|]*|${key}|" "$CATALOG" || { echo "Unknown category: $key"; return 1; }
    grep -q "^C|[^|]*|${key}|[^|]*|-$" "$CATALOG" && { echo "$key has no free list (n/a)"; return 1; }
    if [ "$action" = enable ] && group_keys "$EXCLUSIVE_GROUP" | grep -qxF "$key"; then
      other="$(group_keys "$EXCLUSIVE_GROUP" | grep -vxF "$key" | grep -xF -f - <(printf '%s\n' "$keys") | head -1)"
      [ -z "$other" ] || { echo "Only one $EXCLUSIVE_GROUP level can be on. Disable $other first."; return 1; }
    fi
    if [ "$action" = enable ]; then keys="$keys"$'\n'"$key"; else keys="$(grep -vxF "$key" <<< "$keys")"; fi
  done
  # shellcheck disable=SC2086
  save_enabled $keys
  echo "Saved. Run '$0 update' to download and apply."
}

# --- lookup -----------------------------------------------------------------

# The domain and each parent that still has a dot: a.b.example.com,
# b.example.com, example.com. A list entry also blocks its subdomains.
domain_suffixes() {
  awk -F. '{for (i = 1; i < NF; i++) {s = $i; for (j = i + 1; j <= NF; j++) s = s "." $j; print s}}' <<< "$1"
}

# Enabled categories that use a source, as "group|label" (size notes dropped).
source_categories() {
  local keys
  keys="$(enabled_keys | paste -sd'|' -)"
  awk -F'|' -v id="$1" -v keys="$keys" 'BEGIN{n=split(keys,k,"|"); for(i=1;i<=n;i++) want[k[i]]=1}
    $1=="C" && ($3 in want) && index(" " $5 " ", " " id " ") {sub(/ \([^)]*\)$/, "", $4); print $2 "|" $4}' "$CATALOG"
}

# Print "Label       : value", wrapped to fit the menu and indented under the label.
field() { printf '%-12s: %s\n' "$1" "$(fold -s -w 58 <<< "$2" | sed 's/ *$//; 1!s/^/              /')"; }

# Explain why a domain is or isn't blocked: the matching list entries and their
# categories, the UniFi allow list, and what the filtering CoreDNS answers.
cmd_why() {
  local input="${1:-}" name sfx srcs id url ours="" ui="" hits allow="" applied="" cats="" src want answer="" queried="" result
  [ -n "$input" ] || { echo "Usage: $0 why DOMAIN"; return 1; }
  # Accept a pasted URL: drop the scheme, path, port and a trailing dot.
  name="$(sed -E 's#^[a-zA-Z]+://##; s#[/?\#].*$##; s#:[0-9]+$##; s#\.$##' <<< "$input" | tr 'A-Z' 'a-z')"
  [[ "$name" =~ ^([a-z0-9_]([a-z0-9_-]*[a-z0-9_])?\.)+[a-z0-9-]{2,63}$ ]] || { echo "Not a domain name: $input"; return 1; }
  sfx="$(domain_suffixes "$name")"

  # Our matches as "entry  (list)", plus the categories behind each source.
  srcs="$(enabled_sources)"
  if [ -n "$srcs" ] && [ -d "$CACHE_DIR" ]; then
    # shellcheck disable=SC2086
    ours="$(cd "$CACHE_DIR" && grep -HxF -- "$sfx" $srcs 2>/dev/null | awk -F: '{print $2 "  (" $1 ")"}')"
    for id in $(awk '{print substr($2, 2, length($2) - 2)}' <<< "$ours" | sort -u); do
      cats="$cats$(source_categories "$id")"$'\n'
    done
  fi
  for url in "${LIST_URLS[@]}"; do
    id="$(extra_id "$url")"
    [ -f "$CACHE_DIR/$id" ] && ours="$ours"$'\n'"$(grep -xF -- "$sfx" "$CACHE_DIR/$id" | awk -v u="$url" '{print $0 "  (LIST_URLS: " u ")"}')"
  done
  [ -f "$CUSTOM_BLOCK_FILE" ] && ours="$ours"$'\n'"$(normalise < "$CUSTOM_BLOCK_FILE" | grep -xF -- "$sfx" | sed 's/$/  (custom-block.list)/')"
  ours="$(grep . <<< "$ours")"
  [ -f "$UI_LIST" ] && ui="$(grep -xF -- "$sfx" "$UI_LIST" | sed 's/$/  (UniFi UI block list)/')"
  [ -f "$ALLOW_LIST" ] && allow="$(grep -xF -- "$sfx" "$ALLOW_LIST" | head -1)"
  [ -f "$MERGED" ] && applied="$(cat "$MERGED" "$ADS" 2>/dev/null | grep -xF -- "$sfx" | head -1)"
  # Most specific entry first.
  hits="$(printf '%s\n%s\n' "$ui" "$ours" | grep . | awk '{print length($1) "\t" $0}' | sort -s -k1,1nr | cut -f2-)"
  cats="$(grep . <<< "$cats" | sort -u | awk -F'|' '{a[$1] = a[$1] (a[$1] ? ", " : "") $2} END {for (g in a) print g ": " a[g]}' | sort)"

  # Ask CoreDNS the way a device on a filtered network would.
  src="$(filter_source_ip)"; want="$(block_address)"
  if [ -n "$src" ] && command -v dig >/dev/null && ip -o addr show | grep -qF " inet $src/"; then
    # Retry: a query now and then times out, mostly just after CoreDNS has loaded the lists.
    for _ in 1 2 3; do answer="$(filter_query "$src" "$name" | tail -1)" && { queried=1; break; }; done
  fi

  if [ -n "$queried" ] && [ -n "$want" ] && [ "$answer" = "$want" ]; then
    if [ -n "$hits" ]; then result="blocked by the list entries above"
    else result="blocked by UniFi itself, not by these lists"; fi
  elif [ -n "$queried" ] && [ "$answer" = "0.0.0.0" ]; then
    # Ad Block answers 0.0.0.0, not the block page address.
    if adblock_mounted && [ -n "$ours" ]; then result="blocked by Ad Block (the selected level, loaded into UniFi's Ad Block list)"
    elif adblock_mounted; then result="blocked by Ad Block (UniFi's rows kept in the Ad Block list)"
    else result="blocked by UniFi's own Ad Block list, not by these lists"; fi
  elif [ -n "$queried" ]; then
    result="not blocked"
    if [ -n "$allow" ]; then result="not blocked: on the UniFi allow list ($allow)"
    elif [ -n "$hits" ]; then result="not blocked yet: on a list, but not applied (see: $0 status)"; fi
  elif [ -n "$allow" ]; then
    result="on the UniFi allow list ($allow), which overrides these lists (could not ask CoreDNS to confirm)"
  elif [ -n "$hits" ]; then
    result="on the lists above (could not ask CoreDNS to confirm)"
  else
    result="not on any list (could not ask CoreDNS to confirm)"
  fi

  field "Domain" "$name"
  field "Lists" "${hits:-none}"
  [ -n "$cats" ] && field "Categories" "$cats"
  [ -n "$queried" ] && field "DNS answer" "${answer:-no address}$([ -n "$answer" ] && case "$answer" in "$want") echo ' (block page address)' ;; 0.0.0.0) echo ' (Ad Block)' ;; esac)"
  field "Result" "$result"
  if [ -n "$ours" ] && [ -f "$MERGED" ] && [ -z "$applied" ]; then
    field "Note" "its list was selected after the last update. Run: $0 update"
  elif [ -z "$ours" ] && [ -n "$applied" ]; then
    field "Note" "$applied is still in the applied list from a category switched off since. The next update removes it."
  fi
}

# Only the update command reports stages. The watcher can call the same
# apply functions independently. Keep transient progress off flash.
PROGRESS=/run/unifi-blocklist.progress
update_stage() {
  [ "${reporting:-0}" = 1 ] || return 0
  if [ -t 1 ]; then
    echo "$1"
  else
    echo "$1" > "$PROGRESS" || :
  fi
}

# Follow the systemd job without tying the service lifetime to SSH.
run_update_detached() {
  local unit=unifi-blocklist-update.service since job rc=0 start=$SECONDS
  local stage previous="" elapsed
  if ! systemctl cat "$unit" >/dev/null 2>&1; then
    cmd_update
    return $?
  fi
  since="$(date '+%F %T')"
  echo "Refreshing lists via systemd. You can disconnect during this step."
  if ! systemctl is-active --quiet "$unit"; then : > "$PROGRESS"; fi
  systemctl start "$unit" &
  job=$!
  while kill -0 "$job" 2>/dev/null; do
    stage="$(cat "$PROGRESS" 2>/dev/null)" || stage=""
    stage="${stage:-Starting update service}"
    elapsed=$((SECONDS - start))
    if [ -t 1 ]; then
      printf '\r[%02d:%02d] %-60.60s' "$((elapsed / 60))" "$((elapsed % 60))" "$stage"
    elif [ "$stage" != "$previous" ]; then
      echo "$stage"
    fi
    previous="$stage"
    sleep 1
  done
  wait "$job" || rc=$?
  [ ! -t 1 ] || echo
  journalctl -u "$unit" --since "$since" -o cat --no-pager | grep -v '^20' || :
  if [ "$rc" -ne 0 ]; then
    if [ -s "$PROBLEM" ] && [ ! -f "$MERGED" ]; then echo "Refresh finished without any lists."
    else echo "Refresh failed. See journalctl -u $unit -n 30"; fi
  else
    echo "Refresh finished in $((SECONDS - start))s."
  fi
  if [ "${1:-}" != quiet ] && [ -s "$PROBLEM" ]; then echo; cat "$PROBLEM"; fi
  return "$rc"
}

# Dialog height for a text, limited to the terminal (longer text scrolls).
box_height() {
  local h=$(( $(wc -l <<< "$1") + 4 )) rows
  rows="$(tput lines 2>/dev/null)" || rows=24
  [ "$h" -le $((rows - 1)) ] || h=$((rows - 1))
  echo "$h"
}

# Text UI (dialog): one checklist per UniFi category group.
cmd_menu() {
  command -v dialog >/dev/null || { echo "dialog not installed, use: $0 categories / enable / disable"; return 1; }
  local groups=() choice g i items na picked current dirty=0 keys saved kind hint notice sel
  # One character per group: dialog jumps to the next tag starting with the typed key,
  # so "1" and "10" would clash. A, L, S, E, U and Q are taken by the other menu entries.
  local tags="1234567890BCDFGHIJKMNOPRTVWXYZ"
  mapfile -t groups < <(awk -F'|' '$1=="C" && !seen[$2]++ {print $2}' "$CATALOG")
  keys="$(enabled_keys | grep -v '^$' | sort -u)"; saved="$keys"

  while :; do
    local menu=()
    for i in "${!groups[@]}"; do
      g="${groups[$i]}"
      local total on
      total=$(awk -F'|' -v g="$g" '$1=="C" && $2==g && $5!="-"' "$CATALOG" | wc -l)
      on=$(awk -F'|' -v g="$g" '$1=="C" && $2==g {print $3}' "$CATALOG" | grep -cxF -f <(echo "$keys") || true)
      menu+=("${tags:i:1}" "$(printf '%-34s %2s/%-2s on' "$g" "$on" "$total")")
    done
    menu+=("" "" "A" "Apply now (download lists + reload)" "L" "Look up why a domain is blocked" "S" "Status" "E" "Email alerts: $(email_state)" "U" "Check for updates and read release notes" "Q" "Quit$( [ $dirty = 1 ] && echo ' (unsaved changes)')")

    notice="$(update_notice)"
    choice=$(dialog --clear --title "unifi-blocklist $VERSION" --cancel-label "Quit" \
      --menu "UniFi content filter categories backed by free lists.\nChanges are saved when you leave a group; Apply downloads and reloads.${notice:+\n\nNote: ${notice}.}" \
      26 72 18 "${menu[@]}" 3>&1 1>&2 2>&3) || choice=Q

    case "$choice" in
      "") continue ;;
      A)
        save_enabled $keys; saved="$keys"; dirty=0; clear
        run_update_detached; echo; read -rp "Press Enter to return to the menu" _ ;;
      E)
        sel=$(dialog --title "Email alerts" --menu "Emails this gateway's owner through UniFi when blocking needs attention, when it's fixed, and when a new version is out.\n\nNow: $(email_state)" 15 72 3 \
          on "Turn on and send a welcome email" off "Turn off" test "Send a test email" 3>&1 1>&2 2>&3) || continue
        sel="$(cmd_email "$sel" 2>&1)"
        dialog --title "Email alerts" --cr-wrap --no-collapse --msgbox "$sel" "$(box_height "$sel")" 86 ;;
      U)
        clear
        cmd_check_update
        echo
        read -rp "Press Enter to return to the menu" _ ;;
      L)
        sel=$(dialog --title "Look up a domain" --inputbox "Domain or URL, e.g. ads.example.com" 8 60 3>&1 1>&2 2>&3) || continue
        [ -n "$sel" ] || continue
        sel="$(cmd_why "$sel" 2>&1)"
        dialog --title "Look up" --cr-wrap --no-collapse --msgbox "$sel" $(( $(wc -l <<< "$sel") + 4 )) 76 ;;
      S)
        sel="$(cmd_status 2>&1)"
        [ $dirty = 1 ] && sel="$sel"$'\n\n'"Unsaved     : $(paste -sd' ' <<< "$keys" | wrap_list)"
        dialog --title "Status" --cr-wrap --no-collapse --msgbox "$sel" "$(box_height "$sel")" 76 ;;
      Q)
        if [ $dirty = 1 ] && dialog --yesno "Apply the changed categories now?\n(downloads lists and reloads CoreDNS, DNS pauses ~10-20 s)" 8 66; then
          save_enabled $keys; clear; run_update_detached
        else
          clear
          [ $dirty = 1 ] && save_enabled $keys && echo "Saved, will be applied on the next scheduled update (or run: $0 update)"
        fi
        return 0 ;;
      *)
        i="${tags%%"$choice"*}"; g="${groups[${#i}]:-}"
        [ -n "$g" ] || continue
        items=(); na=""
        while IFS='|' read -r _ _ key label src; do
          if [ "$src" = "-" ]; then na="${na}${label}, "; continue; fi
          grep -qxF "$key" <<< "$keys" && current=on || current=off
          items+=("$key" "$(category_label "$label" "$src")" "$current")
        done < <(awk -F'|' -v g="$g" '$1=="C" && $2==g' "$CATALOG")
        # --separate-output is only valid for checklists; dialog 1.3 rejects it with --radiolist.
        kind=(--separate-output --checklist); hint="Space = toggle, Enter = OK."
        if [ "$g" = "$EXCLUSIVE_GROUP" ]; then
          # One level at a time, or off.
          kind=(--radiolist); hint="Space = select one level, Enter = OK."
          printf '%s\n' "${items[@]}" | grep -qx on && current=off || current=on
          items=(OFF "Off" "$current" "${items[@]}")
        fi
        picked=$(dialog --title "$g" --no-tags "${kind[@]}" \
          "${hint}${na:+\n\nNo free list (not shown): ${na%, }}" 24 76 14 "${items[@]}" 3>&1 1>&2 2>&3) || continue
        [ "$picked" = OFF ] && picked=""
        # Replace this group's keys with the picked ones; unsaved = differs from what's saved.
        for ((i = 0; i < ${#items[@]}; i += 3)); do keys="$(grep -vxF "${items[$i]}" <<< "$keys")"; done
        keys="$(printf '%s\n%s\n' "$keys" "$picked" | grep -v '^$' | sort -u)"
        if [ "$keys" = "$saved" ]; then dirty=0; else dirty=1; fi ;;
    esac
  done
}

cmd_help() {
  cat <<EOF
unifi-blocklist $VERSION: free blocklists in UniFi's own content filter

Usage: $0 <command>

Everyday
  menu                Choose categories in a menu and apply them
  status              Show what is selected, applied and running
  feeds               Show selected feed cache ages and download warnings
  update              Download the lists now and apply them if they changed
  why DOMAIN          Show which list and category block a domain, if any

Categories
  categories          List all categories and which ones are on
  enable KEY...       Turn categories on, e.g.: enable GAMBLING MALWARE
  disable KEY...      Turn categories off

Maintenance
  check               Check this gateway and the list sources (changes nothing)
  retry               Download only the lists that failed last time (runs hourly)
  apply               Load the downloaded list again (DNS pauses ~10 s)
  check-update        Check GitHub and read release notes without installing
  email [on|off|test] Email alerts for problems and new versions (off by default)
  upgrade [--force]   Install the newest release, keeping your settings
  version             Show the installed version
  install             Set up the background services
  uninstall           Remove the services and restore UniFi's own list

Settings: $CONF_FILE
Log:      grep unifi-blocklist /var/log/messages
EOF
}

case "${1:-}" in
  menu)       cmd_menu ;;
  categories) cmd_categories ;;
  enable)     shift; cmd_toggle enable "$@" ;;
  disable)    shift; cmd_toggle disable "$@" ;;
  install)    cmd_install ;;
  uninstall)  cmd_uninstall ;;
  update)     cmd_update ;;
  retry)      cmd_retry ;;
  email)      shift; cmd_email "$@" ;;
  apply)      cmd_apply force ;;
  watch)      cmd_watch ;;
  status)     cmd_status ;;
  feeds)      cmd_feeds ;;
  why)        shift; cmd_why "$@" ;;
  check)      cmd_check ;;
  check-update) cmd_check_update ;;
  upgrade)    shift; cmd_upgrade "$@" ;;
  version)    echo "$VERSION" ;;
  ""|help|-h|--help)
    cmd_help
    notice="$(update_notice)"
    if [ -n "$notice" ]; then
      echo
      echo "$notice"
      echo "See what changed: $BASE_DIR/blocklist.sh check-update"
    fi ;;
  *) echo "Unknown command: $1"; echo; cmd_help; exit 1 ;;
esac
