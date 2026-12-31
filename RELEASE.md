- When GitHub doesn't deliver a HaGeZi list, for example while the HaGeZi
  account is suspended, the official HaGeZi mirrors are tried (DNSBunker,
  then GitLab). GitHub is always tried first.
- When downloads fail, status, update, the menu and the installer say
  what is wrong (internet, DNS, GitHub or the lists themselves), what to
  check, what is still active and when the next try is.
- Failed lists are tried again every hour instead of every 12 hours.
- A new installation completes even if no list can be downloaded. UniFi's
  own Ad Block list stays on until the lists arrive.
- Changing the Ad Block level during an outage no longer switches ad
  blocking off. The previous level stays active.
- Clearly incomplete lists and web pages sent instead of a list are refused.
- The installer checks the download before it replaces any file,
  and never installs the development version by itself.
- Optional email alerts, off by default: when lists can't be downloaded,
  when blocking may have stopped, when it's fixed, and for new versions.
  Turn them on in the menu or with
  "/data/unifi-blocklist/blocklist.sh email on". They use an undocumented
  UniFi service, are provided as is and may stop working with any UniFi
  update. Blocking doesn't depend on them.
- Updating the lists needs far less processor time. On a UCG Ultra an
  update of 9 lists took 3 to 4 minutes before and about 10 seconds now.
