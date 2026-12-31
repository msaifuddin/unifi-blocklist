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
RUN_LOCK="$work/run.lock"
log() { :; }
diagnose() { DIAG=ok; DIAG_WHY=""; }
systemctl() { echo "$timer"; }
if [ "$(uname)" = Darwin ]; then
  stat() { command stat -f %m "$3"; }
fi
fail() { echo "check in line $1 failed" >&2; exit 1; }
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
curl() { [ "$fixture" != offline ] || { printf 503; return 22; }; printf '%s\n' "$fixture" > "$work/raw"; }
fetch() { fetch_source hg_tif mock "$work"; }
fixture=offline
if fetch; then exit 1; fi
[[ "$(cmd_feeds)" == *"no cache: HTTP 503"* ]] || fail "$LINENO"
fixture=$'a.example\nb.example\nc.example\nd.example'
fetch
expect 'Feeds       : 1 selected, 0 warnings' "$(cmd_feeds summary)"
expect 'Threats (4)' "$(category_label Threats hg_tif)"
expect 'Combined' "$(category_label Combined 'hg_tif hg_pro')"
fixture=offline
fetch
[[ "$(cmd_feeds)" == *'using cache: HTTP 503'* ]] || fail "$LINENO"
fixture=a.example
fetch
[[ "$(cmd_feeds)" == *rejected* ]] || fail "$LINENO"
expect 'Threats (4)' "$(category_label Threats hg_tif)"
fixture='# no domains'
fetch
[[ "$(cmd_feeds)" == *'using cache:'* ]] || fail "$LINENO"
fixture=$'a.example\nb.example'
fetch
expect 'Threats (2)' "$(category_label Threats hg_tif)"
expect 'Feeds       : 1 selected, 0 warnings' "$(cmd_feeds summary)"
touch -t 202001010000 "$CACHE_DIR/hg_tif"
[[ "$(cmd_feeds)" == *stale* ]] || fail "$LINENO"
LIST_URLS=('https://example.org/private')
[[ "$(cmd_feeds)" == *extra-* && "$(cmd_feeds)" != *private* ]] || fail "$LINENO"
LIST_URLS=()
echo "Timer, cache, recovery, age, counts and extra feed tests passed."

# Mirrors: used in order, only when the official download fails.
hg=https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.medium-onlydomains.txt
bunker=https://hagezi-mirror.dnsbunker.org/wildcard/tif.medium-onlydomains.txt
gitlab=https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/wildcard/tif.medium-onlydomains.txt
expect "$bunker|DNSBunker"$'\n'"$gitlab|GitLab" "$(mirror_urls "$(source_url hg_tif)")"
expect 'https://hagezi-mirror.dnsbunker.org/domains/dga7.txt|DNSBunker' "$(mirror_urls "$(source_url nrd_dga7)" | head -1)"
expect '' "$(mirror_urls "$(source_url ut1_hacking)")"
expect '' "$(mirror_urls https://example.org/list)"
expect '' "$(mirror_urls "$hg?token=secret")"
curl() {
  local url="${!#}"
  echo "$url" >> "$work/requests"
  local body=""
  case "$url" in "$hg") body=$origin ;; "$bunker") body=$first ;; "$gitlab") body=$second ;; esac
  if [ -z "$body" ]; then printf 404; return 22; fi
  printf '%s\n' "$body" > "$work/raw"
}
fetch() { : > "$work/requests"; fetch_source hg_tif "$hg" "$work"; }
four=$'a.example\nb.example\nc.example\nd.example'
rm -f "$CACHE_DIR"/hg_tif*
# No cache, as on a new install.
origin="" first=$four second=$four
fetch
expect "$hg"$'\n'"$bunker" "$(cat "$work/requests")"
[[ "$(cmd_feeds)" == *'ok (from the DNSBunker mirror, GitHub: HTTP 404)'* ]] || fail "$LINENO"
expect 'Feeds       : 1 selected, 0 warnings, 1 from a mirror' "$(cmd_feeds summary)"
first=""
fetch
[[ "$(cmd_feeds)" == *'ok (from the GitLab mirror, GitHub: HTTP 404)'* ]] || fail "$LINENO"
# A truncated mirror copy is refused and the next mirror is tried.
first=a.example
fetch
[[ "$(cmd_feeds)" == *'ok (from the GitLab mirror, GitHub: HTTP 404)'* ]] || fail "$LINENO"
expect 4 "$(wc -l < "$CACHE_DIR/hg_tif" | tr -d ' ')"
second=""
fetch
[[ "$(cmd_feeds)" == *'using cache: HTTP 404, mirrors failed too'* ]] || fail "$LINENO"
# The official source is back: no mirror is contacted.
origin=$four first=$four second=$four
fetch
expect "$hg" "$(cat "$work/requests")"
[[ "$(cmd_feeds)" == *' ok' ]] || fail "$LINENO"
# An official list that is refused keeps the cache and never goes to a mirror.
origin=a.example
fetch
expect "$hg" "$(cat "$work/requests")"
[[ "$(cmd_feeds)" == *'using cache: rejected'* ]] || fail "$LINENO"
rm -f "$CACHE_DIR"/hg_tif*
origin="" first="" second=""
if fetch; then exit 1; fi
# A web page instead of a list counts as a failed download, an incomplete list is refused.
origin='<!DOCTYPE html><html>example.com</html>' first=$'# Number of entries: 9\n'"$four" second=$four
fetch
[[ "$(cmd_feeds)" == *'ok (from the GitLab mirror, GitHub: got a web page instead of a list)'* ]] || fail "$LINENO"
origin=$'# Number of entries: 4\n'"$four"
fetch
[[ "$(cmd_feeds)" == *' ok' ]] || fail "$LINENO"
echo "Mirror order, fallback, refusal and recovery tests passed."

# The block page is visible to the whole network: only the host of an extra list, no path, login or token.
echo 'extra-abc|https://user:pw@lists.example/private/x?token=secret' > "$MERGED_SOURCES"
result="$(blockpage_meta)"
[[ "$result" == *'"name":"lists.example"'* && "$result" != *private* && "$result" != *secret* && "$result" != *pw* ]] || fail "$LINENO"
rm "$MERGED_SOURCES"

# Rollback of the Ad Block list: to the previous replacement, to UniFi's list with its
# updater still blocked, or to UniFi's list and updater.
(
  rollback_target() { :; }
  release_unifi_adblock() { echo released; }
  keep_unifi_adblock() { echo kept; }
  mkdir -p "$ADS_DIR"; rm -f "$ADS_PREV" "$ADS_FALLBACK"
  FROM_FALLBACK=0; expect released "$(rollback_files)"
  FROM_FALLBACK=1; expect kept "$(rollback_files)"; [ -e "$ADS_FALLBACK" ] || fail "$LINENO"
  rm "$ADS_FALLBACK"; echo old > "$ADS_PREV"; expect '' "$(rollback_files)"
  expect old "$(cat "$ADS_DIR/content_filtering_list_01.csv")"; rm -r "$ADS_PREV" "$ADS_DIR"
)

# Whole runs during an outage. State of each server: ok, gone (404), down (no answer).
if [ "${BASH_VERSINFO[0]}" -lt 5 ]; then
  echo "SKIPPED: outage tests need bash 5 (run this on the gateway)."
else
(
  MIN_ENTRIES=3 UPDATE_CHECK=0 PROGRESS="$work/progress" INVOCATION_ID=""
  applied() { echo "$(wc -l < "$MERGED" | tr -d ' ')+$(wc -l < "$ADS" | tr -d ' ')"; }
  with_lock() { "$@"; }
  apply_now() { echo applied >> "$work/applies"; list_sum > "$APPLIED"; }
  replacing_adblock() { [ "$replace" = 1 ]; }
  right_ad_list() { return 0; }
  curl() {
    local url="${!#}" out="" state name
    while [ $# -gt 1 ]; do [ "$1" != -o ] || out="$2"; shift; done
    echo "$url" >> "$work/requests"
    case "$url" in
      *githubusercontent.com/hagezi/*) state=$S_HAGEZI ;; *dnsbunker*) state=$S_BUNKER ;;
      *gitlab*) state=$S_GITLAB ;; *githubusercontent*) state=$S_GITHUB ;; *) state=$S_NET ;;
    esac
    case "$state" in
      ok) printf 200; [ "$out" != /dev/null ] || return 0
          name="$(basename "$url" | tr -dc a-z)"; for i in 1 2 3 4 5; do echo "$name$i.example"; done > "$out" ;;
      gone) printf 404; [ "$out" = /dev/null ] || return 22 ;;
      down) printf 000; return 7 ;;
    esac
  }
  dig() { [ "$S_NET" = ok ] && [ "$S_NAMES" = ok ] && echo 192.0.2.1; }
  servers() { S_HAGEZI=$1 S_BUNKER=$2 S_GITLAB=$3 S_GITHUB=$4 S_NET=$5 S_NAMES=ok; }
  run() { : > "$work/requests"; : > "$work/applies"; DIAG="" OFFLINE=0 HOSTS_DOWN=" "; local rc=0; update_lists "$@" > "$work/output" 2>&1 || rc=$?; return "$rc"; }
  unset -f diagnose; eval "$(sed -n '/^diagnose() {/,/^}/p' functions.sh)"
  new() { rm -rf "$STATE_DIR"; save_enabled "$@" || :; replace=1; }
  has() { grep -qF -- "$1" "$PROBLEM" || { echo "missing in report: $1" >&2; cat "$PROBLEM" >&2; exit 1; }; }

  new ADS_PRO MALWARE HACKING
  servers gone ok ok ok ok; run
  expect 10+5 "$(applied)"; [ ! -e "$PROBLEM" ]

  # New install, no source at all: nothing applied, clear cause, few requests.
  new ADS_PRO MALWARE HACKING
  servers down down down down down; if run; then exit 1; fi
  [ ! -e "$MERGED" ]; has "no internet connection"; has "Not active  : hg_pro hg_tif ut1_hacking"; has "UniFi's own list is used until then"
  [ "$(grep -c hacking "$work/requests" || :)" = 0 ]
  S_NET=ok S_NAMES=bad; if run; then exit 1; fi; has "DNS on this gateway doesn't"
  servers down down down down ok; if run; then exit 1; fi; has "GitHub can't be reached"

  # Only the Ad Block level missing: UniFi's own list, not an empty one.
  servers gone gone gone ok ok; run
  expect 5+0 "$(applied)"; ads_missing; has "mirrors were tried and failed too"; has "HaGeZi's lists are not available on GitHub (HTTP 404)"; has "UniFi's own list is used until then"
  # Retry: nothing new, nothing applied. Then only the failed lists are fetched.
  run retry; [ ! -s "$work/applies" ]; [ "$(grep -c hacking "$work/requests" || :)" = 0 ]
  servers ok ok ok ok ok; run retry
  expect 10+5 "$(applied)"; [ -s "$work/applies" ]; [ ! -e "$PROBLEM" ]; if ads_missing; then exit 1; fi
  [ "$(grep -c hacking "$work/requests" || :)" = 0 ]
  cmd_retry; [ "$(grep -c . "$work/applies")" = 1 ]

  # Existing install, all down: everything stays. Then a new level that can't be downloaded.
  servers down down down down down; run
  expect 10+5 "$(applied)"; has "saved copies of 3 lists"
  save_enabled ADS_PROPLUS MALWARE HACKING
  servers gone gone gone ok ok; run
  expect 10+5 "$(applied)"; grep -q '^proonly' "$ADS"; has "the previous level stays active"
  servers ok ok ok ok ok; run retry
  expect 10+5 "$(applied)"; grep -q '^proplus' "$ADS"
  # The same without replacing UniFi's list: the level is part of the block list.
  new ADS_PRO MALWARE; replace=0
  run; expect 10+0 "$(applied)"
  save_enabled ADS_PROPLUS MALWARE
  servers gone gone gone ok ok; run
  expect 10+0 "$(applied)"; grep -q '^proonly' "$MERGED"
  has "the previous level stays active"
  # A category that was only selected, not applied, is not part of a retry.
  save_enabled ADS_PROPLUS MALWARE HACKING; cmd_retry
  [ "$(grep -c hacking "$work/requests" || :)" = 0 ]
  # A list comes back while a change is saved but not applied: only the list changes.
  new ADS_PRO MALWARE HACKING; replace=1; servers ok ok ok ok ok; run; servers gone gone gone ok ok; run
  rm "$CACHE_DIR/hg_tif"; run; expect 5+5 "$(applied)"
  save_enabled ADS_PRO MALWARE; servers ok ok ok ok ok; : > "$work/applies"; cmd_retry > "$work/output"
  expect 10+5 "$(applied)"; [ -s "$work/applies" ]; run; expect 5+5 "$(applied)"
  # The same for an extra list that was removed from the settings but not applied.
  LIST_URLS=('https://lists.example/extra'); run; expect 10+5 "$(applied)"; servers gone gone gone ok ok; run
  LIST_URLS=(); servers ok ok ok ok ok; cmd_retry > "$work/output"; [ ! -e "$PROBLEM" ] || fail "$LINENO"; expect 10+5 "$(applied)"
  expect 0 "${#LIST_URLS[@]}"; run; expect 5+5 "$(applied)"
  # Categories changed while an update runs: the update sticks to what it recorded.
  servers ok ok ok ok ok; save_enabled ADS_PRO MALWARE
  eval "$(declare -f write_report | sed '1s/write_report/real_report/')"
  write_report() { printf 'HACKING\n' > "$BASE_DIR/categories.enabled"; real_report; }
  run; expect 5+5 "$(applied)"; [ "$(sort "$ATTEMPTED" | paste -sd' ' -)" = "ADS_PRO MALWARE" ] || fail "$LINENO"
  unset -f write_report; eval "$(declare -f real_report | sed '1s/real_report/write_report/')"; save_enabled ADS_PRO MALWARE HACKING
  # Without a record of the last full update, a retry changes nothing.
  servers gone gone gone ok ok; run; rm "$ATTEMPTED"; save_enabled MALWARE; servers ok ok ok ok ok; : > "$work/applies"; : > "$work/requests"
  cmd_retry > "$work/output"; [ ! -s "$work/requests" ] && [ ! -s "$work/applies" ] || fail "$LINENO"
  # A healthy list whose saved copy is gone is downloaded again, not dropped.
  save_enabled ADS_PRO MALWARE HACKING; servers ok ok ok ok ok; run; servers gone gone gone ok ok; run; rm "$CACHE_DIR/ut1_hacking"
  servers ok ok ok ok ok; cmd_retry > "$work/output"; expect 10+5 "$(applied)"; grep -q '^hacking' "$MERGED" || grep -q hacking "$work/requests" || fail "$LINENO"
  save_enabled ADS_PRO MALWARE; run; expect 5+5 "$(applied)"
  # Filtering is off: downloaded, but not reported as in use.
  apply_now() { return 0; }; rm -f "$ACTIVE_SINCE"; save_enabled ADS_PRO MALWARE HACKING; run; [ ! -e "$ACTIVE_SINCE" ] || fail "$LINENO"
  apply_now() { echo applied >> "$work/applies"; list_sum > "$APPLIED"; }; run; [ -e "$ACTIVE_SINCE" ] || fail "$LINENO"
  # Everything off, then only a level that can't be downloaded: not left without any ad list.
  new; servers ok ok ok ok ok; run; expect 0+0 "$(applied)"; if ads_missing; then exit 1; fi
  save_enabled ADS_PRO; servers gone gone gone ok ok; right_ad_list() { return 1; }
  if run; then exit 1; fi
  ads_missing; [ -s "$work/applies" ]; right_ad_list() { return 0; }
  # A download that can't be applied (too large) doesn't end the fallback.
  servers ok ok ok ok ok; MAX_ENTRIES=4; if run; then exit 1; fi
  ads_missing; MAX_ENTRIES=1300000; run; if ads_missing; then exit 1; fi
  # An unreadable catalog changes nothing.
  mv "$CATALOG" "$CATALOG.away"; if run; then exit 1; fi; [ ! -s "$work/applies" ]; mv "$CATALOG.away" "$CATALOG"
  # Ad Block switched off on purpose is not an outage.
  new MALWARE; servers ok ok ok ok ok; run; expect 5+0 "$(applied)"; if ads_missing; then exit 1; fi
)
echo "Outage, diagnosis, retry and kept protection tests passed."

# Emails: one per problem, one when it is over, hard limits, and nothing if switched off.
(
  EMAIL_LOCK="$work/email.lock" UPDATE_CHECK=1 T_NOW=1800000000 T_HEALTH=ok T_MAIL=sent T_NET=ok
  epoch() { echo "$T_NOW"; }
  filter_health() { echo "$T_HEALTH"; }
  probe() { if [ "$T_NET" = ok ]; then echo "0 200"; else echo "7 000"; fi; }
  curl() {
    local body="" url="${!#}"
    case "$url" in
      */users) [ "$T_MAIL" != gone ] || return 7; echo '[{"role":"admin","sso_uuid":"other"},{"role":"owner","sso_uuid":"me"}]' ;;
      */cloud/email) body="$(cat)"; echo x >> "$work/attempts"; [ "$T_MAIL" != slow ] || return 28
        [ "$T_MAIL" != sent ] || jq -r '.message | "\(.to[0].ssoId)|\(.subject)|\(.vars.body_message)"' <<< "$body" >> "$work/mails"
        printf '{"requestId":"1","payload":{"me":"{\\"status\\":\\"%s\\",\\"rejectReason\\":null}"}}\n200' "$T_MAIL" ;;
    esac
  }
  mails() { wc -l < "$work/mails" | tr -d ' '; }
  attempts() { wc -l < "$work/attempts" | tr -d ' '; }
  hours() { local i; for ((i=0; i<$1; i++)); do T_NOW=$((T_NOW + 3600)); email_check || :; done; }
  fails() { echo "warning" > "$CACHE_DIR/$1.warning"; if [ "$2" = missing ]; then rm -f "$CACHE_DIR/$1"; else echo a.example > "$CACHE_DIR/$1"; fi; DIAG=$3; record_failing; }
  works() { rm -f "$CACHE_DIR"/*.warning "$FAILING"; for i in "$@"; do echo a.example > "$CACHE_DIR/$i"; done; sleep 0.02; touch "$ACTIVE_SINCE"; }
  fresh() { rm -rf "$STATE_DIR"; mkdir -p "$CACHE_DIR"; : > "$work/mails"; : > "$work/attempts"; echo yes > "$EMAIL_CHOICE"
            save_enabled ADS_PRO MALWARE HACKING; echo a.example > "$MERGED"; : > "$ADS"; list_sum > "$APPLIED"; works hg_pro hg_tif ut1_hacking; T_HEALTH=ok T_MAIL=sent T_NET=ok; }
  last() { tail -1 "$work/mails" | grep -qF -- "$1" || { echo "expected in the last email: $1" >&2; cat "$work/mails" >&2; exit 1; }; }

  # EMAIL_PART=1, 2 or 3 runs a third of these, to run them side by side.
  part() { [ "${EMAIL_PART:-$1}" = "$1" ]; }
  if part 1; then
  # Off or never asked: nothing, whatever happens.
  fresh; rm "$EMAIL_CHOICE"; T_HEALTH=bad; fails hg_tif missing github; hours 50; expect 0 "$(attempts)"
  echo no > "$EMAIL_CHOICE"; hours 50; expect 0 "$(attempts)"; expect off "$(email_state)"
  # All well: silence.
  fresh; hours 40; expect 0 "$(attempts)"

  # Saved copies: one email after a day, one when it is over, both saying what it is about.
  fails hg_tif cached hagezi; hours 23; expect 0 "$(mails)"; hours 80; expect 1 "$(mails)"
  last "me|[unifi-blocklist] Some blocklists not updated since"; last "HaGeZi's lists can't be downloaded"
  works hg_tif; hours 30; expect 2 "$(mails)"; last "Blocklists are updating again"
  # Downloaded again while nothing is blocked: reported once blocking works.
  fresh; fails hg_tif cached github; hours 30; expect 1 "$(mails)"; works hg_tif; T_HEALTH=bad; hours 1; T_HEALTH=unknown; hours 1; expect 1 "$(mails)"
  T_HEALTH=ok; hours 1; expect 2 "$(mails)"; last "Blocklists are updating again"
  # A short failure, or one that ends without a warning, sends nothing.
  fails hg_tif cached github; hours 10; works hg_tif; hours 30; expect 2 "$(mails)"
  # A list that was deselected isn't reported as fixed.
  fresh; fails ut1_hacking cached github; hours 30; expect 1 "$(mails)"
  save_enabled ADS_PRO MALWARE; works hg_pro hg_tif; rm -f "$CACHE_DIR/ut1_hacking"; hours 30; expect 1 "$(mails)"

  # Never downloaded: after an hour, and no second email for the saved copies next to it.
  fresh; fails hg_tif missing github; hours 40; expect 1 "$(mails)"; last "Some blocklists are missing"
  # Downloaded but not applied yet is not "active".
  works hg_tif; touch -d '1 hour ago' "$ACTIVE_SINCE"; hours 3; expect 1 "$(mails)"
  touch "$ACTIVE_SINCE"; hours 30; expect 2 "$(mails)"; last "Missing blocklists are now active"

  fi; if part 2; then
  # Blocking: a short interruption is silent, then one email, one when it's back.
  fresh; T_HEALTH=bad; hours 1; T_HEALTH=ok; hours 5; expect 0 "$(mails)"
  T_HEALTH=bad; hours 60; expect 1 "$(mails)"; last "Blocking may have stopped"
  T_HEALTH=unknown; hours 5; expect 1 "$(mails)"
  T_HEALTH=ok; hours 9; expect 2 "$(mails)"; last "Blocking works again"
  # Back while the limit is reached, then bad again: no "working again" during the outage.
  fresh; T_HEALTH=bad; hours 2; T_HEALTH=ok; hours 1; T_HEALTH=bad; hours 2; expect 3 "$(mails)"; T_HEALTH=ok; hours 1; expect 3 "$(mails)"; T_HEALTH=bad; hours 60; expect 3 "$(mails)"
  T_HEALTH=ok; hours 1; expect 4 "$(mails)"; last "Blocking works again"
  # Both downloaded, but only one of them in use so far: not over yet.
  fresh; fails hg_tif cached github; fails ut1_hacking cached github; hours 30; expect 1 "$(mails)"
  works hg_tif; sleep 0.02; echo b.example > "$CACHE_DIR/ut1_hacking"; hours 5; expect 1 "$(mails)"
  touch "$ACTIVE_SINCE"; hours 5; expect 2 "$(mails)"
  # Bad, can't tell, bad again: not two failed checks in a row.
  fresh; for i in 1 2 3 4; do T_HEALTH=bad; hours 1; T_HEALTH=unknown; hours 1; done; expect 0 "$(attempts)"
  # One of two lists is back: not over yet.
  fresh; fails hg_tif cached github; fails ut1_hacking cached github; hours 30; expect 1 "$(mails)"
  rm "$CACHE_DIR/hg_tif.warning"; record_failing; touch "$ACTIVE_SINCE"; hours 30; expect 1 "$(mails)"
  works ut1_hacking; hours 30; expect 2 "$(mails)"
  # Deselected before the day is over, without a new download run: no email.
  fresh; fails ut1_hacking cached github; hours 5; save_enabled ADS_PRO MALWARE; hours 60; expect 0 "$(mails)"
  # No answer from UniFi: it may have been sent, so it isn't sent again.
  fresh; T_MAIL=slow; T_HEALTH=bad; hours 40; expect 1 "$(attempts)"
  # Going up and down all the time stays within the limits: 3 a day, 10 in 30 days.
  fresh; for i in $(seq 1 7); do T_HEALTH=bad; hours 2; T_HEALTH=ok; hours 1; done
  expect 3 "$(mails)"
  for i in $(seq 1 45); do T_HEALTH=bad; hours 2; T_HEALTH=ok; hours 1; done
  expect 10 "$(emails_in 2592000)"

  fi; if part 3; then
  # A new version: once, also after many checks. Not with UPDATE_CHECK=0.
  fresh; echo 99.1.0 > "$LATEST"; hours 60; expect 1 "$(mails)"; last "[unifi-blocklist] Version 99.1.0 is available"
  echo 99.2.0 > "$LATEST"; hours 60; expect 2 "$(mails)"
  echo 99.1.0 > "$LATEST"; hours 9; echo 99.2.0 > "$LATEST"; hours 9; expect 2 "$(mails)"
  UPDATE_CHECK=0; echo 99.3.0 > "$LATEST"; hours 60; expect 2 "$(mails)"; UPDATE_CHECK=1
  echo '<html>' > "$LATEST"; hours 5; expect 2 "$(mails)"

  # No internet: no attempts used up, and the email follows later.
  fresh; T_NET=down; T_HEALTH=bad; hours 30; expect 0 "$(attempts)"; T_NET=ok; hours 1; expect 1 "$(mails)"
  # Refused by UniFi, or its service is gone: five attempts over days, then none, and status says so.
  for m in invalid gone; do
    fresh; T_MAIL=$m; T_HEALTH=bad; hours 130; expect 5 "$(emails_in 9999999)"; hours 60; expect 5 "$(emails_in 9999999)"
    [[ "$(email_state)" == "stopped,"* ]] || fail "$LINENO"
  done
  # A working test email starts them again. A failed one changes nothing.
  T_MAIL=invalid; if cmd_email test > "$work/output"; then exit 1; fi; [[ "$(email_state)" == "stopped,"* ]] || fail "$LINENO"
  T_MAIL=sent; T_NOW=$((T_NOW + 90000)); cmd_email test > "$work/output"; expect on "$(email_state)"
  # Turning it on needs a working welcome email; pressing it over and over is limited too.
  fresh; rm "$EMAIL_CHOICE"; T_MAIL=invalid; if cmd_email on > "$work/output"; then exit 1; fi; expect off "$(email_state)"
  fresh; for i in $(seq 1 30); do cmd_email test > "$work/output" || :; done; expect 8 "$(attempts)"
  # Damaged state: nothing without a reason, a day's pause instead of a fresh start, no loop.
  for bad in 'x y z' ''; do
    fresh; mkdir -p "$EMAIL_DIR"; for f in sent failures filter missing cached version; do echo "$bad" > "$EMAIL_DIR/$f"; done
    hours 5; expect 0 "$(attempts)"
    fails hg_tif cached github; hours 40; expect 0 "$(attempts)"; hours 40; expect 1 "$(attempts)"
  done
  # Damaged count of failures: one more attempt, then it stops.
  fresh; mkdir -p "$EMAIL_DIR"; echo 'x' > "$EMAIL_DIR/failures"; T_MAIL=invalid T_HEALTH=bad; hours 60; expect 1 "$(attempts)"
  # The same while the daily limit is reached: still only one more.
  fresh; mkdir -p "$EMAIL_DIR"; : > "$EMAIL_DIR/failures"; for i in 1 2 3; do epoch; done > "$EMAIL_DIR/sent"
  T_MAIL=invalid T_HEALTH=bad; hours 90; expect 1 "$(attempts)"
  # A cut-off time in the record counts as damage.
  fresh; mkdir -p "$EMAIL_DIR"; echo 176 > "$EMAIL_DIR/sent"; T_HEALTH=bad; hours 20; expect 0 "$(attempts)"; hours 20; expect 1 "$(attempts)"
  # The clock was a year ahead for a while: a pause of a day at most, not a year.
  fresh; mkdir -p "$EMAIL_DIR"; for i in 1 2 3; do echo $((T_NOW + 31536000)); done > "$EMAIL_DIR/sent"
  T_HEALTH=bad; hours 40; expect 1 "$(attempts)"
  # Switched off while a welcome email is being sent: stays off.
  fresh; ( flock 6; sleep 1; echo yes > "$EMAIL_CHOICE" ) 6>"$EMAIL_LOCK" & sleep 0.3; cmd_email off > "$work/output"; wait; expect off "$(email_state)"
  fi
)
echo "Email tests passed${EMAIL_PART:+ (part $EMAIL_PART)}."
fi

# Scheduled checks can be disabled without disabling the explicit check.
UPDATE_CHECK=0
fixture=v99.1.0
curl() {
  case "$*" in
    */releases/latest) [ "$fixture" != offline ] || return 1
      printf '{"tag_name":"%s"}\n' "$fixture" ;;
    */RELEASE.md) echo 'Test release notes' ;;
    *) echo "Unexpected request" > "$work/unexpected"; return 1 ;;
  esac
}
check_for_update
[ ! -f "$LATEST" ]
result="$(cmd_check_update)"
[[ "$result" == *'Test release notes'* && "$result" == *'upgrade'* ]] || fail "$LINENO"
[[ "$(bash blocklist.sh)" == *'New release v99.1.0 available.'* ]] || fail "$LINENO"
expect "$VERSION" "$(bash blocklist.sh version)"
fixture=offline
if cmd_check_update >/dev/null; then exit 1; fi
[[ "$(update_notice)" == *v99.1.0* ]] || fail "$LINENO"
fixture="v$VERSION"
[[ "$(cmd_check_update)" == *'No newer stable release'* ]] || fail "$LINENO"
expect '' "$(update_notice)"
[ ! -e "$work/unexpected" ]

PROGRESS="$work/progress"
systemctl() {
  case "$1" in
    cat) return 0 ;;
    is-active) return 1 ;;
    start)
      local reporting=1
      update_stage "Feed 1/2  hg_pro"
      sleep 1.3
      return "$service_rc" ;;
    *) return 1 ;;
  esac
}
journalctl() { echo "Mock journal"; }
service_rc=0
result="$(run_update_detached)"
[[ "$result" == *'Feed 1/2  hg_pro'* && "$result" == *'Refresh finished'* ]] || fail "$LINENO"
service_rc=1
if run_update_detached > "$work/output"; then exit 1; fi
grep -q 'Refresh failed' "$work/output"
echo "Release check, notice, progress and service failure tests passed."
