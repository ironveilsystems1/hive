# Changelog

WASP Hive's own releases. Before 1.0 the Hive was part of WASP (its history is
in WASP's CHANGELOG up to 10.50).

## 2.24 — The button that names a site

- **Rename, on a site's page, is easy to find**: bronze, with a pencil, and large enough for a finger. On a site without a name of its own it says *Give it a name*.

## 2.23 — Recordings play beside an ad blocker

- **uBlock Origin and others stopped the player.** The list EasyPrivacy refuses every file called `rrweb.js`, on any site, because trackers use it too.
  The same file is called `film.js` now. If something else stops the player, it says so instead of staying empty.
- Visitors of your sites with such a blocker are still neither counted nor recorded. That is their choice, and nothing here works around it.

## 2.22 — Recordings of pages with a frame inside

- **Some recordings played blank** although all of the page was there: every page with a frame in it, and reCAPTCHA puts one in most pages with a
  form. The Hive takes such frames out, as it should, but not the message that fills them, and the player emptied the whole page for it. Recordings made
  before play too.
- **A site's first visitors stood on the first day of the month**, and on the first of the month or later could look "not counted". Umami answers a question
  for more than seven months by the month; the Hive asks for half a year at a time now. Numbers stored that way are fetched again by themselves.

## 2.21 — Recordings get past the web firewall

- **Recordings came without the picture of the page** where the website proxy has a web firewall such as CrowdSec AppSec: it refuses JSON with more
  than 1,000 fields, and every real page has more. The recorder now names its reports `text/plain`. The firewall still searches them. Found on a
  live site; nobody was banned by it.
- The manual says to give each site a key of its own in Warpgate, and that its login page can have a banner.

## 2.20 — When Warpgate does not open

- **Connect, on each site's page, says what to do when Warpgate does not open**: VPN first, by its name and never by its address, and the line
  that teaches a computer the name, for Linux, Mac and Windows, ready to copy. Type Warpgate's inside IP address once under Settings for it.
- **Settings, Warpgate: setting it up, step by step.** Where the name has to lead, why not through the website proxy, where the first password is, and that the one-time code
  has to be made **required**: adding one is not enough.
- The installer ends with the commands that show the first passwords in the Proxmox host's shell, where copy and paste work.
- The manual has a table *When something does not open*. It said to open Warpgate by the VM's address; by that it accepts the password and drops the sign-in.

## 2.19 — The two boxes, signed

- The files for the visitor counter and the gateway moved from `boxes/` to `lib/boxes/`. In 2.18 the signed list of files did not hold them, so
  `install.sh` of a signed 2.18 refused to build either, as it should. The Hive itself is the same as in 2.18.

## 2.18 — A map of your visitors, and two boxes beside the Hive

- **Visitors has a map** like the one for attacks: the last day, week or month as a film, the world by country or the United States by state,
  and new visitors as they come. For each hour the Hive keeps how many came, from which state or country, and on a phone, a computer or a
  tablet. No visitor, no address, no city. Clients see their own sites on it.
- **`install.sh` can make two more VMs**, both optional: a **visitor counter** with Umami, and a **gateway** with Warpgate, one recorded door
  to your sites' SSH. Each is a VM of its own: the Hive still takes no traffic from the internet and holds no key. [docs/BOXES.md](docs/BOXES.md)
- **Session replay and heatmaps**, off until you switch them on for a site. A visitor is asked first and nothing is recorded without a yes
  (WASP 10.90). What is typed is never recorded. Recordings go after 30 days.
- **Watch the recordings in the Hive**: Visitors, *Recordings*, or the button on a site's page. Play, jump, faster, skip the pauses, and the
  pages in it to click on. For administrators and viewers, not for a client's account, and the log says who watched which. The Hive fetches
  a recording when somebody opens it and keeps none. It takes out whatever could run, and plays it in a frame where nothing runs,
  nothing is sent, and pictures come from the recorded site only. Heatmaps stay in Umami.
- The counter lets visitors reach what the counting needs and nothing else, serves the scripts itself, and its containers cannot open a
  connection to anywhere. The gateway can open port 22 on the sites you name and nothing else. Images are named by fingerprint and run without root.
- **The Hive can know its Umami by a pin**, so a counter inside your network needs no public certificate. No password is sent before the
  certificate has been checked. For a counter made here it also shows version, memory and disk.
- **Fixed: `install.sh` hung on a host with an IPv6 address and no way out over IPv6.** It notices, and uses the mirror's IPv4 address.

## 2.17 — Who comes, and how to get in

- **Visitors**, a new page: how many people came to each site, day by day, against the time before, which pages they saw and where
  they came from. From Umami, your own server or their cloud. The same on each site's page.
- **Found on Google**: what people searched for, how often they clicked and in which place the site stood. From Google Search
  Console, with a service account that may only read. Free. Both are in the report for a client, when there are numbers.
- **Connect**, on each site's page: the line to type to get to the VM, a step-by-step for somebody who has never used SSH, and an
  SSH config for all sites to download. With a Warpgate it is a button to its sign-in, where the second factor and the recording are.
- **The Hive still holds no key to any site.** Connect is text and a link. A client's account does not see it.
- Accounts are under **Settings, Visitors and Connect**. Each change needs a fresh authenticator code, also the address of a VM:
  who can change that can send an administrator to a machine of his own.
- Only counts are kept: no visitor, no address, no cookie. Parts of a page's path that look like a secret are cut off.
- A client's account gets no numbers for a domain that a VM of another client claims too.

## 2.16 — A path can hold a secret

Found by an outside review of 2.14.

- **Look up sends the site only.** Until now it cut off what follows a `?`, but kept the path, and the link to a password reset or a private file has its
  secret there. Google Web Risk and urlscan.io were told all of it. Now they get `https://example.com/`.
- The Hive's own look opens the site only as well: opening a one-time link can use it up.
- **More of a link is a choice, with a warning first**: the page up to the first part that looks like a token, a number or a person, or the whole path.
- **No path is kept**, in no answer, not in the list of what happened, not in the browser's address line. What earlier versions kept is removed at the first start.
- It says plainly that a private scan at urlscan.io is hidden from the public, not from urlscan.io.
- "Copy for a mail" leaves out what looks private.

## 2.15 — The file that stayed behind

- **Fixed: 2.13 and 2.14 did not start after an install or an upgrade.** The installer copied its modules by name and
  `lookup.py`, new in 2.13, was not on the list. It copies every module now. No data was touched: installing 2.15 over it is enough.
- The tests ran the server from the source folder, where nothing is missing. One now runs the installer's own copy step and
  loads the server from the result.

## 2.14 — A bad certificate is an answer

Found by an outside review of 2.12.

- **Fixed: the link check went on over plain http when a certificate could not be verified**, and judged the site by what came
  back. Anybody on the way can write that. Now the bad certificate is the result, and nothing of the page is taken over.
- What plain http answers is asked apart, shown apart, and marked "not verified". It can make a link one to look at. It can
  not call it one to remove, call it fine, or become what later checks are compared with.
- So a parked domain without a certificate can move from "remove" to "look". Its nameservers, its registry record and
  Cloudflare's filter still decide by themselves.
- **A name of your own for each site.** An administrator opens a site, presses **Rename** and types what people call it. Tiles,
  lists, flaws, reports and searches show it, with the VM's own name beside it. The VM is not touched: commands and addresses keep its node name.
- **From outside** says that each VM reports about itself, and that the Hive has not checked it.

## 2.13 — Is this link bad?

- **Look up**, a new page. Paste a link, a domain, an IP address or a mail address. The Hive looks by itself, free and without
  an account: registry and age, DNS, mail records, whose network, where the page leads and what it is, Cloudflare's filter, Tor
  exits, a list of phishing sites, which of your sites link to it, and whether it attacked them.
- Links are taken out of Outlook Safe Links, Proofpoint, Base64 and `hxxp://bad[.]com` first. One button copies the address so
  that nobody can click it in a mail.
- **Outside services**, each off until an administrator adds a key: Google Web Risk, urlscan.io (always private), abuse.ch,
  AbuseIPDB, VirusTotal, Cert Spotter. The button closes at the free amount. Going on is a box to tick, with the price, a link
  to theirs, and a limit in dollars for the one that bills by use.
- abuse.ch and VirusTotal are free for some uses only: their condition has a box of its own.
- What follows a `?` or `#`, and any password, is cut off before anything is sent or stored.
- With Cert Spotter on, the Hive looks at your own domains daily and says when a new issuer made a certificate for one.
- Links on your sites that are on the phishing list are shown to look at.
- **Users** is now under **Settings**.
- Fixed: a page that was left could still draw over the one opened after it, when its answer came late.

## 2.12 — What a stranger's checker says

- **From outside**, a new page: what sites like web-check.xyz would say about every site, by point or by site, with
  what to do and whose job it is: the proxy, WASP, or the domain's DNS, with the record to add. The same is on each site's page.
  Needs WASP 10.86 on the VM, which looks once a day. Sites that have not looked yet are named.
- It does not change a site's colour. A missing DNS record is worth a line, not an alarm.
- Client accounts see their own sites only.
- Kept once per site, not in every report.

## 2.11 — A client's own view, and a report to send

- **Client accounts.** A sign-in that sees only the sites of the clients you tick, and nothing until you tick one.
  Checked on the server at every request; attacks go by the site they were aimed at.
- **Report**: a month, or any dates, for a client, a site or a word: in plain sentences, with the map, the days, the
  countries and each site's health. Your browser saves it as a PDF.
- **Downloads without a silent end.** The attack CSV stopped at 200,000 rows and did not say so. It is sent as it is read
  now, takes `from`, `to` and `client`, and has no limit. Sign-ins and changes can be downloaded too.
- One small line a site a day keeps its worst state, for as long as `RETENTION_DAYS`. It is filled from
  the reports already there, once.
- New pictures: the report being made, the fleet with many clients, the map with several locations, who sees what.

## 2.10 — A hundred sites on one screen

- **Fleet: clients first.** From 21 sites on, one line per client with its worst site and why, trouble on
  top; a click opens that client's sites. Tiles, clients or a plain list of sites is a button, and
  remembered. Smaller fleets keep their tiles.
- **A map of the fleet**, one hexagon a site, grouped by client. The state is a mark as well as a colour.
- **Flaws: what several servers share is listed once**, with the sites it is on. WASP servers run the same
  images, so 100 sites were 112 screens of the same lines; now it is two or three. The numbers on top count
  each flaw once. `/api/v1/vulns` has `nodes` (a list) in place of `node`.
- **Compliance by client**: the lowest scores first, then every control for one client at a time. The
  names of the controls stay in place while the sites scroll by.
- **A year of history in less room than 90 days took.** Every report for 7 days, one an hour to 30 days, one a
  day after that. The worst report of its hour or day is the one that stays. A site's page shows 30 days
  or 1 year. An existing Hive keeps its `RETENTION_DAYS`; raise it to 365 for the year.
- **Attack map: several locations.** `PLACES` in `hive.conf` says which VMs run where; each location has its
  point on the map and its number, and an attack is drawn to the one it hit. Before, all of them went to `HOME`.
- **Phones:** no page is wider than the screen, and the fleet reads as cards.
- Contains 2.9.

## 2.9 — A light that stays on the page

- **Fixed: a scroll bar that came and went under every page.** The light that runs along the top line slid
  past the right edge and waited there, so the page was 160 pixels too wide for more than half the
  time. It moves inside the line now and looks the same.

## 2.8 — Refused is not "seen"

- **Fixed: the attack log called refused requests "seen".** CrowdSec's web firewall answers a request
  for `/.env` or `/.git/config` with a 403 and bans nobody for it; the Hive only looked for a ban. The log
  now says `refused`, `banned` or `seen`, for what it already holds too. No VM needs an update.
- The CSV has `stopped` and `how` in place of `blocked`.

## 2.7 — A false alarm, and the reasons why

- **Fixed: a link check that cried wolf.** A registrar's own record can keep an old expiry date for
  years after the domain was renewed, and the Hive believed it: it told a site to remove its link to
  a well-known video platform. A name that is past its date for longer than the 80 days a lapse can
  take, and is still registered, was renewed.
- **The Hive moves a little.** The seal at the sign-in, a critical site's tile, the pages' background.
  Never the only sign of anything, and still for a viewer who asks for less motion.
- **The documentation was read against the code, and has moving pictures**: how reports flow, what a
  break-in at a site or at the Hive can reach, a paid plugin's way to a site, and a link that changed
  hands, with who that check helps. Corrected: what a VM's token is good for, what to copy when
  backing up the Hive, and the menu paths.
- **Proven**: a live Hive backed up to Proxmox Backup Server in 13 seconds and restored as a second
  VM in 9, with every count and the key the same.
- **Why it was built** is in the README, with the published numbers and where they come from.

## 2.6 — How to sign a theme or plugin

- **Fixed: the Hive refused signatures made the ordinary way.** minisign writes tabs into its own
  comment, and the Hive took a tab for something that does not belong in a `.minisig` file. Only a
  signature with a comment typed by hand got through. Found by following the new steps on a new VM.
- **The Library page says how to sign what you upload**, step by step, for Windows, Mac and Linux:
  get minisign, make a key once, tell each VM, sign, upload both files, install. Choose a zip and the
  page gives the command with its name in it, ready to copy.
- **Fixed: the installer said "no Proxmox backup job"** although a job set to "every VM" copies the
  Hive too, whatever you answer. It says so now.
- It says what a signature means here: this is the file you got from the vendor. A zip already in
  the library can be signed later: upload it again with its `.minisig`.

## 2.5 — One VM cannot fill the Hive

- **Fixed: a VM that was broken into could fill the Hive's disk.** One request had a limit; how
  many requests did not. With its own valid token, one VM could store gigabytes of invented
  attacks and reports an hour, until no VM's reports were taken. Each VM now has a daily limit and
  a total; past it only its own new data is refused, nothing already kept is pushed out, and the
  audit log names the VM. [Limits](docs/HIVE.md#what-one-vm-may-store-25)
- **Wrong tokens no longer fill the audit log**: one line a minute for each address. Those lines
  are now removed after `RETENTION_DAYS`.
- New tests: six VMs sending overlapping attacks at the same moment, each kept once; and a copy of
  the database taken while they write opens as a whole Hive.

## 2.4 — Flaws nobody can use

- **The Flaws page tells the flaws that matter from the ones nobody can use on that VM.** A
  flaw in a program that is never started, or that nothing from outside reaches, is marked
  "not affected", with the reason, folded under the site and counted apart. It is never left
  out. The VM checks the reason itself at every daily scan (WASP 10.82); if it no longer
  holds, the flaw counts again. [How](docs/HIVE.md#flaws-marked-not-affected-24)
- **Attacks are kept for a year** (`ATTACK_DAYS`, it was 30), whatever CrowdSec still has: it
  forgets after days, and its website shows 500 a month. The Attacks page goes back 90 days and a
  year. **An upgraded Hive keeps the number in its `hive.conf`**: change it there.
- **New: the attack log.** Every attack under the map, one by one: search it by address, country,
  network, site or scenario, or download it as CSV. `wasp-hive-report.sh history` on a VM (WASP
  10.82) sends what its CrowdSec still has from before it joined.
- **The library takes several files at once.** It kept only the last one you chose. One
  authenticator code now covers the list, and only the files in it; one that is refused does not
  stop the others.
- **Each file's SHA-256 is shown**, worked out by your browser before the upload and kept in the
  list, with how to read it on Windows, Mac and Linux, and why the one from your own computer counts.
- **The Hive looks like IronVeil**: the seal's charcoal and bronze, the shield in the bar and the
  tab, the seal at the sign-in. On a phone the menu scrolls instead of being cut off.
- **The VM's notes in Proxmox** open the dashboard, the manual and the changes, and show the few
  commands a day needs.

## 2.3 — A signed release installs on Alpine

- **Fixed: `install-hive.sh` refused every signed release.** It used an option of `sha256sum`
  that Alpine's does not have, and took the error for a changed file. A new Hive from 2.0, 2.1
  or 2.2 stops at its first start for that reason. An unsigned test build skips that step, which
  is how it went unseen; the test now runs it with Alpine's own tools.
- **The Attacks page names the VMs that are not in the picture**: no recent report, or no answer
  from their CrowdSec. An empty map could mean either.
- Made for WASP 10.81, where a site's VM sends only the attacks on its own site.

## 2.2 — Users

- **New: a Users page**, for administrators. Add somebody and pass on a setup code; they choose
  their own password and set up their own authenticator before they see anything. Require a new
  authenticator, a new password, or both, from anyone at any time: they are signed out at once.
  Each change needs a fresh code from your own authenticator. [How](docs/HIVE.md#users-22)
- **New: viewers**, who see everything and change nothing. Everyone who had a sign-in before is
  an administrator.
- **New: `WAZUH_HIDE` and `WAZUH_HIDE_GROUPS`** keep machines and rules that have no place here,
  a help desk's for example, off the Wazuh page.
- **A site's card says why it is critical or has a warning** when the numbers on it do not.
- A VM that has just joined is "waiting for its first report" on the Flaws page. It said "never
  scanned", which was not true.
- **The sites' names on the Compliance page can be read**: larger, above their column, with the
  domain first.
- `hive-admin user-add` and `user-reset` take `--code`, for a setup code instead of questions.
- The key of a new authenticator is no longer visible in the Hive's process list for a moment.

## 2.1 — What the first real install taught

2.0 was installed on a real Proxmox host, with a real WASP VM and a real Wazuh manager. It
works; these did not, or could be better.

- **Fixed: the authenticator's QR code never appeared.** Alpine's package is
  `libqrencode-tools`. The key to type was always shown.
- **Fixed: the installer said "No backup jobs on this host"** when there were some. The file
  that reads them was missing from the release.
- **Fixed: the Wazuh page asked for the wrong day** in the evening when the manager's clock
  is not on UTC. It now asks the manager which time zone it keeps.
- Rule names no longer show Wazuh's placeholders, such as `$(file)`.
- **The root password can come from a file** (`WASP_ROOT_PASS_FILE`, mode 600) for an install
  without questions.
- The installer lists guests quickly on a host with many, leaves Proxmox's own firewall
  bridges out of the bridge question, accepts the post-quantum SSH key type of OpenSSH 10.6,
  and warns when the host's kernel is open to CVE-2026-98432.
- It no longer calls the console read-only: since 2.0 the library can be written to.
- docs/HIVE.md says what the "read-only" Wazuh user can still read, and why its password file
  must stay private.

## 2.0 — Attacks, flaws, Wazuh, and a library

Needs WASP 10.80 on the VMs for the new pages; older ones go on reporting as before.

- **New: Attacks.** A world map that replays the last hour, day, week or month and shows a
  new attack when it arrives, about two minutes after it happened. Countries, what was
  tried, on which site and through which network; full screen for a wall. Below it, every
  address your own CrowdSec blocks now, why, and until when.
- **New: Flaws.** Every known vulnerability on every site in one place, by site or by flaw,
  with the version that fixes it; the server under the site as well, not only WordPress.
- **New: Wazuh.** Which machines report, alerts by hour, which rules fired and which files
  changed last, from the same read-only connection. A machine need not be a WASP VM.
- **New: a library of themes and plugins** WordPress.org does not have. Upload once; each
  VM fetches it with `wasp-library.sh`. The VM trusts your signature, or a SHA-256 you
  type, and not this server: a Hive that is broken into cannot put code on a site. Each
  upload needs a fresh authenticator code. This is the first thing the web page can write.
- Attacks are kept for 30 days in a table of their own, each once, whichever VM sends it.

## 1.0 — WASP Hive in its own repository, with its own installer

- **The Hive is its own project.** Until now it lived in WASP's repository and
  was built by WASP's installer ("2) A WASP Hive"). WASP 10.51 removes it from
  WASP; everything the Hive needs is here.
- **Its own Proxmox installer.** `install.sh` and `lib/` began as WASP's VM
  builder, cut to the Hive: the same VM, disk, storage, bridge, VLAN, network
  and SSH-key questions and checks, Alpine 3.25 built from Alpine's packages,
  the Hive's ruleset written onto the disk, the release staged for
  `install-hive.sh` on first boot. None of the WordPress parts remain
  (`test/check-no-wordpress.py`).
  - **New: the Proxmox backup job.** The installer asks which of the host's
    backup jobs copies the Hive and adds the VM to it: the Hive's database is
    the fleet's history.
  - Run from the unpacked release: the repository is private, so there is no
    curl one-liner and nothing is fetched.
  - The admin credentials file is `/root/.hive-admin-credentials`.
- **Signed like WASP**, with the same key: the manifest covers install.sh,
  lib/ and hive/. `install-hive.sh` reads the key from `install.sh` as before.
- **Tests:** the server and the compliance engine (`test-hive.py`), the link
  check (`test-linkcheck.py`), the installer's host side
  (`test-installer.sh`), the image builder (`test-alpine-image.sh`, and the
  QEMU boot in CI), and WASP's reporter end to end against this server
  (`test-hive-report.sh`, the same file as in WASP; CI fetches public WASP).
- **Not yet run on a real Proxmox host** from this repository. Its parts are
  WASP 10.50's, which built Hives the same way; the first install is the proof.
