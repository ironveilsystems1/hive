# WASP Hive — the fleet console

WASP Hive is a small web console for an MSP running many WASP VMs.
One page shows every VM's state: health, known vulnerabilities, malware
findings, file integrity, CrowdSec activity, backups, open egress and which
security controls are on. A second page maps that evidence onto five
compliance frameworks, and states plainly what a WASP VM cannot show and what
does not apply to it. Others show the attacks on a map, every known flaw, what Wazuh
sees, and a library of themes and plugins the VMs can fetch.

It is Option B in WASP's `docs/FLEET.md` (a central aggregator VM), built the
way that page insists: **it observes and cannot control.**

<!-- diagram:hive -->
<img src="diagrams/hive.svg" alt="Many sites on one page. Each site sends its own report, over a connection it opens. New attacks follow every two minutes, and are kept for a year. The Hive compares each site with what it should be. Your team sees every site on one page. A site that goes quiet is shown as stale, not as healthy. It holds no key to any site: break in, and you still cannot change one." width="100%">

<details><summary>The same in words</summary>

1. Each site sends its own report, over a connection it opens.
2. New attacks follow every two minutes, and are kept for a year.
3. The Hive compares each site with what it should be.
4. Your team sees every site on one page.
5. A site that goes quiet is shown as stale, not as healthy.
6. It holds no key to any site: break in, and you still cannot change one.

</details>
<!-- /diagram -->

![The fleet view, with made-up sites](hive-fleet.png)

---

## How it is secured

**Push, not pull.** Each WASP VM sends a report every 15 minutes
(`wasp-hive-report.sh send`, from cron) and new attacks every two (`live`). The Hive never connects to a VM and
holds no credential that could. Its database holds status, not keys. If the
Hive is broken into, the attacker can show wrong numbers; they cannot reach,
read or change anything on the fleet. A dashboard that held SSH keys or API
tokens for every client site would be the most valuable machine you own. This
one is worth very little to an attacker, by design.

**One token per VM, one power.** `hive-admin enroll` creates a random token
for a single VM. It is shown once and stored on the Hive as a SHA-256 hash,
compared in constant time. It can do two things: add that VM's own
reports and attacks, up to [a limit](#what-one-vm-may-store-25), and fetch the library packages that VM may have.
The Hive takes the node name from the token, not from the report body,
so a VM cannot write another VM's row. A VM also cannot claim evidence that
only the Hive holds (see *Wazuh*). On the VM the token sits in a 0600 file and
is passed to curl in a header file, never on a command line, where `ps` would
show it.

**Pinned key, not a certificate authority.** The Hive makes its own
self-signed key at install. Enrollment pins the SHA-256 of that public key on
each VM (`curl --pinnedpubkey`). A machine in the middle on the VLAN therefore
cannot read a report or a token, and no CA is trusted at all. If the Hive's key
changes, every VM **withholds its report** and logs *"Hive certificate does NOT
match the pinned key"*. That means the Hive was re-keyed, or someone is in the
middle. Do not re-enroll until you know which. The pin is of the key, not the
certificate, so the certificate can be renewed with the same key without
touching the VMs.

**The sign-in is hard, and there is little to do with it.**

- **Sign-in:** a password (PBKDF2-SHA256, 600,000 iterations) **and** a TOTP
  code from an authenticator app. A code cannot be used twice. Five failures
  from one address lock it out for 15 minutes. An unknown user name costs the
  same time as a known one, so response timing does not reveal which names
  exist.
- **Session cookie:** `HttpOnly; Secure; SameSite=Strict`, eight hours. It is
  stored on the Hive only as a hash.
- **Headers:** a strict Content-Security-Policy (no inline script, no
  third-party origin, `frame-ancestors 'none'`), `nosniff`, `no-referrer` and
  `no-store`. A POST is refused unless it comes from the dashboard's own
  origin.
- **Rendering:** every value comes from a VM, so all of it is treated as
  untrusted. The page builds its DOM with `textContent`, never `innerHTML`. A
  VM reporting `<img onerror=…>` as its hostname gets exactly that text
  displayed.
- **Two things can be written from the web:** the library (2.0) and the users (2.2), by an
  administrator, with a new authenticator code for every single change. No VM trusts what is
  in the library on the Hive's word: see [The library](#the-library-20). Enrolling a VM and
  revoking it happen only in `hive-admin`, on the Hive's console.

**Small.** The server is Python's standard library and nothing else: no pip,
no npm, no CDN. A console that sees the whole fleet's weak spots should not
pull a dependency tree at install time. `install-hive.sh` verifies the release
signature, then checks the `hive/` files against the signed manifest, and
refuses to install on a mismatch.

**Network.**

- **Port:** the service runs unprivileged on 8443, and nftables redirects
  443 to it. A VM with `RESTRICT_EGRESS=1` may reach tcp/443 only.
- **Inbound:** nothing else is accepted, and SSH can be limited to
  `--admin-cidr`.
- **Address limits:** `DASHBOARD_CIDRS` and `INGEST_CIDRS` in `hive.conf`
  narrow who may open the dashboard and who may send reports.
- **TLS:** the handshake runs in each connection's own thread, so one client
  that never finishes it cannot stall the others.

**What it cannot protect against.** A report is what the VM says about
itself, and a fully compromised VM can lie. The Hive makes that harder in two
ways:

- the Wazuh view, which comes from the manager, not the VM;
- staleness: a VM that stops reporting turns purple after 45 minutes.

It cannot make it impossible, and the page footer says so.

---

## Set it up

**1. A VM for the Hive.** Put it on the management VLAN, reachable from the
WASP VMs on 443 and from your admin network. There are two ways to build it.

- **With this repository's install.sh (recommended).** Copy the release to
  the Proxmox host, unpack it, and run `./install.sh` from its directory. It
  asks the usual VM, disk, network and SSH-key questions, then:
  - who may open the dashboard;
  - which networks the WASP VMs are on;
  - the name for the certificate;
  - which Proxmox backup job copies the Hive (its database is the fleet's
    history).

  It builds a 1 vCPU / 1 GB / 8 GB Alpine VM with the Hive's firewall in
  place from the first boot. That boot runs `install-hive.sh`, which verifies
  the release signature again on the VM before installing. Watch it with
  `tail -f /var/log/wasp-hive-install.log`. The launcher removes itself once
  it succeeds, and tries again on the next boot if it did not.

  Until WASP 10.51 this was a role of WASP's own installer ("2) A WASP Hive").
- **By hand, on any Alpine VM**, from the unpacked, signed release:

  ```sh
  doas sh hive/install-hive.sh --ssh-cidr 10.20.0.0/24 --dashboard-cidr 10.20.0.0/24 \
       --ingest-cidr 10.40.0.0/16 --name hive.mgmt.lan
  ```

  `--admin-cidr` sets SSH and the dashboard together. With both a dashboard
  and an ingest list, the service port is closed to every other address at
  the firewall, not only in the service.

`doas hive-admin pin` prints the Hive's key pin. Note it down.

**2. A dashboard user.** Each user has a password and an authenticator. The
code is checked before the user is saved, so a mistyped secret cannot lock
anyone out.

```sh
doas hive-admin user-add alice
```

That first user is an administrator. The others are easier on the page: [Users](#users-22).

**3. Each WASP VM.** On the Hive:

```sh
doas hive-admin enroll wp-acme-www --client "Acme Dental"
```

It prints one line. Run that line on the VM (or open menu → All tools → Security → 24 and
paste it):

```sh
doas wasp-hive-report.sh enroll https://10.20.0.5 wp-acme-www <token> <pin>
```

The first report goes out straight away, and cron sends one every 15 minutes
after that. **At install instead:** the WASP installer asks for this line (or
takes `WASP_HIVE_ENROLL`), and the VM joins as the last step of its install.
The line holds the token, so it is removed from `vars.sh` once used.

### How a VM reaches the Hive

The report is one HTTPS POST from the VM itself: `wasp-hive-report.sh`, run
by cron as root on the host, not inside WordPress. **Squid is not in the
path and has nothing to allow.** Three things decide whether it arrives:

1. **The VM's own firewall (outbound).**
   - With `RESTRICT_EGRESS=0`, nothing is blocked.
   - With `RESTRICT_EGRESS=1`, tcp/443 is already allowed, so a Hive on 443
     needs nothing.
   - A Hive on any other port needs exactly one rule, to that address and
     port: `wasp-egress.sh hive set <address>` adds it (menu → All tools → Security →
     25). It refuses Proxmox management and mail ports, which are blocked
     above the egress list on purpose.
2. **The network between them.** The firewall between the WASP VMs' VLANs and
   the Hive must allow the VMs to reach the Hive on tcp/443. In the
   NPMplus + OPNsense layout that is one rule from each site VLAN to the Hive.
   Nothing is needed the other way: the Hive never connects to a VM.
3. **The Hive's own firewall and its `INGEST_CIDRS`.** Both list the VM
   networks given at install.

**Names are resolved once.** `wasp-egress.sh hive set hive.mgmt.lan` resolves
the name, records the address, and the reporter connects to exactly that
address (`curl --resolve`), so the firewall rule and the connection always
agree. A changed DNS answer cannot redirect the report.
`wasp-egress.sh hive refresh` re-resolves deliberately. The reporter also
never uses a proxy (`--noproxy '*'`).

**Proving it.** `wasp-egress.sh hive test` (menu → All tools → Security → 26) does three
things:

- it asks the Hive for `/api/v1/ping`;
- it prints the key the Hive presents;
- it says whether that key matches the pin this VM enrolled with.

Compare that key with `hive-admin pin` before enrolling a VM. A mismatch
after enrolling means reports are being withheld, correctly, until you know
why.

**4. Open it.** Go to `https://hive.mgmt.lan/`. The browser warns about the
self-signed certificate. Compare the key with the pin printed in step 1, then
accept it.

### Users (2.2)

The **Users** page is there for administrators. Every change on it needs a new code from the
administrator's own authenticator.

![The Users page, with made-up people](hive-users.png)

- **Add a user.** You type a name and choose what they may do. You get a setup code, shown
  once, good for 72 hours and for one use. They open the Hive, choose *I have a setup code*,
  set their own password and scan their own QR code. Until both are done they see nothing.
  You never know their password.
- **Require a new authenticator** (a lost phone), **a new password**, or both. It takes effect
  at once: they are signed out everywhere and the old one is dead. You pass on a new setup
  code. With it the Hive asks for what is missing **and for the part you did not reset**, so
  somebody who intercepts the code still cannot take the account. When you reset both, the
  code is all there is: read it to them, or hand it over.
- **Disable, enable, remove**, and change what somebody may do.

| | Administrator | Viewer | Client (2.11) |
|---|---|---|---|
| Fleet, attacks, flaws, from outside, compliance, report | all sites | all sites | the sites of the clients you tick |
| Wazuh | yes | yes | no |
| Look up: what is our own | yes | yes | no |
| Look up: ask an outside service, and their settings | yes | no | no |
| Visitors and searches | all sites | all sites | the sites of the clients you tick |
| Recordings of visitors (2.18) | watch | watch | no |
| Connect: how to get to a VM | yes, and may change it | look | no |
| Rename a site | yes | no | no |
| Library | add, remove | look | no |
| Users, and the list of sign-ins | yes | no | no |

**A viewer sees every client's sites.** For somebody at a client, choose **Client**.

### A client's own account (2.11)

<!-- diagram:clients -->
<img src="diagrams/clients.svg" alt="What a client sees. The clinic signs in. An administrator has ticked what it may see. Its own sites are on the page: health, flaws, scores. An attack goes to the client it was aimed at, whoever sent the alert. It asks for the law firm&#x27;s site. The answer is the one for a site that does not exist. Once a month, the same numbers as a report. You save it as a PDF and send it, or the client makes its own." width="100%">

<details><summary>The same in words</summary>

1. The clinic signs in. An administrator has ticked what it may see.
2. Its own sites are on the page: health, flaws, scores.
3. An attack goes to the client it was aimed at, whoever sent the alert.
4. It asks for the law firm's site. The answer is the one for a site that does not exist.
5. Once a month, the same numbers as a report.
6. You save it as a PDF and send it, or the client makes its own.

</details>
<!-- /diagram -->

- **Nothing until you tick it.** The account sees the sites whose client name (`enroll --client`) you ticked, and
  an account with nothing ticked sees an empty page. A site without a client name is nobody's.
- **Checked on the server, at every request.** What you take away is gone at the next click. A new page of the Hive is
  closed to these accounts until somebody opens it to them in the code.
- **Attacks go by the site they were aimed at.** With one CrowdSec for several VMs, one client's server can send an
  alert about another's site. That alert is shown to the client it concerns. An alert that names a site the Hive does
  not know is shown to neither.
- **A lie does not open a door.** A broken-into VM can claim another client's domain. From then on alerts about that
  domain count only from each client's own VMs, so the liar sees nothing new.
- **They do not see** the address a VM reports from, Wazuh, the library, your other locations on the map, or who else has
  an account. They do see what their servers report: versions, open flaws, and which protections are on.

A client reaches the Hive only if `DASHBOARD_CIDRS` lets them. **Do not open the Hive to the internet for this.** Give them a
way in through your VPN, or send the report.

Nobody can disable, remove or demote himself, so there is always an administrator. If the only
one loses his phone: `hive-admin user-reset <name>` on the Hive's console. Users made before
2.2 are administrators.

### Day to day

| | |
|---|---|
| `hive-admin nodes` | every VM, its client, when it last reported |
| `hive-admin rotate <node>` | new token; the old one stops working. Re-enroll the VM with the new line |
| `hive-admin revoke <node>` | stop accepting that VM; it disappears from the dashboard |
| `hive-admin user-add <name> --viewer` | a user who only looks; without `--viewer` an administrator |
| `hive-admin user-add <name> --code` | prints a setup code for them, as Settings → Users does |
| `hive-admin user-reset <name>` | new password and authenticator; signs the user out everywhere. `--code` as above |
| `hive-admin user-disable <name>` | and signed out everywhere |
| `hive-admin audit 50` | the last 50 sign-ins, refusals, enrollments and changes |
| `hive-admin pin` | the key pin again |
| `wasp-hive-report.sh status` *(on a VM)* | where it reports, when it last did, the last failure |
| `wasp-hive-report.sh show` *(on a VM)* | the exact JSON it would send |
| `wasp-hive-report.sh leave` *(on a VM)* | stop reporting and delete the token |

Every report is kept for 7 days (`REPORTS_ALL_DAYS`), then one an hour up to 30 days
(`REPORTS_HOURLY_DAYS`), then one a day for a year (`RETENTION_DAYS`). The one that stays is the
worst of its hour or day, so an incident never thins away. A site's page shows 30 days or 1 year.
A year of one site is about 20 MB; a Hive installed before 2.10 has `RETENTION_DAYS=90` in
`/etc/wasp-hive/hive.conf`: raise it to 365 and restart to get the year.

The service log is
`/var/log/wasp-hive.log`, one line per request and no bodies, rotated weekly
(eight kept, sooner past 10 MB) by `/etc/logrotate.d/wasp-hive`, which
`install-hive.sh` writes. A Hive installed before 10.28 needs that stanza
added by hand (it is in section 6 of `install-hive.sh`) and `apk add
logrotate`. Restart with
`doas rc-service wasp-hive restart`.

**Backing up the Hive.** Put its VM in a Proxmox backup job: the installer asks which. Or copy
`/etc/wasp-hive/` and all of `/var/lib/wasp-hive/` (the database, and the library's files). It was
tried on a live Hive on 2026-12-29: 13 seconds to Proxmox Backup Server, 9 seconds back as a second
VM with its network unplugged, the same counts in every table and the same key. A new Hive has no
backup until the job has run once: run it by hand on the first day. If you lose the key, every VM must be
re-enrolled. If you lose the database, every VM must be re-enrolled and every
user re-added. Neither loss exposes anything on the fleet.

---


## How long attacks are kept (2.4)

The Hive stores each attack itself, for `ATTACK_DAYS` days: 365 on a new Hive. CrowdSec keeps
its own only for some days, and its website receives 500 a month on the free plan. A Hive from
before 2.4 has 30 in `/etc/wasp-hive/hive.conf`: change it, then `doas rc-service wasp-hive restart`.
A hundred thousand attacks take about 25 MB. They hold visitors' addresses, which privacy law may
count as personal data: keep them no longer than you use them.

To bring in what CrowdSec still has from before a VM joined, on that VM:
`doas wasp-hive-report.sh history`. Run twice, it counts nothing twice.

## What one VM may store (2.5)

<!-- diagram:breach -->
<img src="diagrams/breach.svg" alt="What a break-in reaches. A site broken into: it can lie about itself. The Hive broken into: it can read each site&#x27;s weak spots. A site broken into: it cannot fill the disk. The Hive broken into: it cannot get into a site. A site broken into: it cannot write for another site. The Hive broken into: it cannot slip a site a changed plugin. A site broken into: wazuh, and silence, give it away. The Hive broken into: the sites go on, and warn you themselves." width="100%">

<details><summary>The same in words</summary>

1. A site broken into: it can lie about itself. The Hive broken into: it can read each site's weak spots.
2. A site broken into: it cannot fill the disk. The Hive broken into: it cannot get into a site.
3. A site broken into: it cannot write for another site. The Hive broken into: it cannot slip a site a changed plugin.
4. A site broken into: wazuh, and silence, give it away. The Hive broken into: the sites go on, and warn you themselves.

</details>
<!-- /diagram -->

A site that was broken into has its VM's token, and could send reports without end until this
disk is full and nobody's reports arrive. So a VM has limits, in `/etc/wasp-hive/hive.conf`:

| Setting | Standard | Normal use |
|---|---|---|
| `NODE_REPORT_MB_PER_DAY` | 10 | under 2 |
| `NODE_ATTACKS_PER_DAY` | 20000 new ones | hundreds |
| `NODE_ATTACKS_KEPT` | 250000 | |

Past a limit, only that VM's new data is refused. What is stored stays, and no other VM is
affected. The audit log gets `intake-limit` with the VM's name, once a day: **look at that VM**.

## From outside (2.12)

![From outside: each point once, with the sites it is on and what to do](hive-outside.webp)

Clients send you the picture that a site like web-check.xyz makes of their website. Every VM with
WASP 10.86 looks at the same things once a day, and this page puts them together.

- **By point** is a work list: "no DMARC record", on these four sites, with the record to add. The heading says whose job it is: the proxy, WASP, or the domain's DNS.
- **By site** is one line each: how many of the points are in order.
- **It never changes a site's colour.** A missing DNS record is worth a line, not an alarm at night.
- **No answer** is its own mark. A question nobody answered is not a missing record.

The VM decides what it reports, and a broken-into VM can lie about itself here as anywhere.
[What the points mean, and what checkers complain about without reason](https://github.com/ironveilsystems1/WASP/blob/main/docs/reference/outside-check.md)

## Flaws marked "not affected" (2.4)

![The Flaws page: what the servers share is listed once, then what each site has of its own](hive-flaws.png)

A scanner lists what is in an image, not what runs. WASP 10.82 marks a flaw "not affected" when the
program that carries it cannot be used by anybody on that VM. Three are known today:

| Program | Why | What the VM checks, every day |
|---|---|---|
| `gosu` in MariaDB's image | Runs once, when the database starts, on a fixed command | It is not running, and gives nobody more rights |
| CrowdSec's notification add-ons | CrowdSec starts one only if a profile asks for it | No profile does, in the file CrowdSec really reads; none is running |
| `yq` in CrowdSec's image | Reads CrowdSec's own settings when it starts | As for `gosu` |

If a check fails or cannot run, there is no label. The same flaw in a program that does run, in
CrowdSec itself for example, is not marked. Nobody can mark a flaw by hand, here or on the VM: the
rules are in WASP's signed `wasp-host-scan.sh`. A VM that is broken into can report anything, this
included.

## What a VM reports

Nothing in the report is measured at send time except health and CrowdSec.
Everything else is read from what the scheduled jobs already recorded, so a
report costs a few file reads and three `podman exec` calls.

| Section | Source on the VM |
|---|---|
| `health` | `validate-wordpress.sh --check` (line and exit code), disk use, uptime |
| `versions` | WordPress, PHP and MariaDB, from the containers |
| `vulns` | the daily scan's saved report (`/var/cache/wp-vulns/last-report.txt`) and its state: when, complete or not, which sources, each finding with severity and CVE |
| `malware` | the last live-site scan (`/var/lib/wp-malware-scan`) |
| `integrity` | `wasp-verify-integrity.sh` (installed tooling vs the signed manifest) and the weekly core/plugin checksum verification |
| `crowdsec` | LAPI reachable, bouncer state, active bans, alerts in 24h, top five scenarios; `appsec`: on or off, listening, failure action, memory, watchdog restarts and requests blocked in 24h |
| `backups` | newest local dump, last off-VM upload, whether off-VM is configured, last error |
| `attacks`, `blocks` | what CrowdSec saw and blocked on this VM's own site; also sent every two minutes by `live` |
| `host` | the daily scan of Alpine, Podman and the running images: every flaw with a fix, and why it is "not affected" where that holds |
| `seo` | whether search engines may index the site, and pages without a description |
| `outside` | WASP 10.86: what the daily `wasp-outside.sh` found: 24 points, each in order or not, with what to do. Kept once per VM |
| `egress.temporary` | what `wasp-egress` has open temporarily, and when it closes |
| `controls` | MFA, admin IP restriction, login slug, egress proxy, VM egress restriction, profile, release signature, alert mail, heartbeat, vulnerability sources |
| `links` | 10.34: how many other sites the content links to, how many the VM's own check flagged, and whether Cloudflare's family filter was usable; once a day also `domains`, the list itself (see *Where links lead*) |

`wasp-hive-report.sh show` prints it. The schema is `1`. A field an older VM
does not send makes a compliance control **unknown**, never **fail**.

### Many clients and sites

Up to 20 sites the Fleet page shows a tile for each. From 21 on it opens as one line per client: how many
sites, the worst state among them, and what is wrong where. A click opens that client's sites. The buttons
**Tiles**, **Clients** and **Sites** change it, and your browser remembers. Above it, from 13 sites on, is
a map with one hexagon a site: ✕ critical, ! warning, … stale. Compliance opens with each client's lowest
scores; choose a client to see every control. Measured with 100 sites reporting: the fleet is one screen, the
flaws two to three.

### States on the fleet page

| State | Means |
|---|---|
| **critical** | validate says CRITICAL, or a CRITICAL malware finding, a CRITICAL known vulnerability, or installed tooling that does not match the signed manifest |
| **warning** | validate says WARN, a HIGH vulnerability or malware finding, an incomplete vulnerability scan, a core/plugin file that fails its checksum, CrowdSec unable to reach its LAPI, AppSec switched on but not listening (requests passing uninspected), or a link the Hive found leading somewhere it should not (10.34) |
| **stale** | no report for 45 minutes (`STALE_MINUTES`). Stale outranks everything: an old report describes a VM that may not exist in that state any more |
| **never** | enrolled, but no report has arrived |

---

## Where links lead (10.34, `LINKCHECK=1`)

A site links to a church, a club, a supplier. One of them lets its domain
lapse, and whoever buys it serves gambling or pornography at the old address.
Nothing on the site changed. The VM can ask Cloudflare's family filter about
each domain over plain DNS, but it may not open web pages: its egress is
limited by design. The Hive can, so it does the rest.

<!-- diagram:links -->
<img src="diagrams/links.svg" alt="A link that changed hands. A school&#x27;s page links to the church down the road. The church lets the name lapse, and somebody buys it for the links. The link still says St Mary&#x27;s Church. It opens a casino. Nothing on the school&#x27;s site changed, so a scan of it finds nothing. So WASP asks where each link leads now, every day. You hear which page and why. The link goes, the words stay." width="100%">

<details><summary>The same in words</summary>

1. A school's page links to the church down the road.
2. The church lets the name lapse, and somebody buys it for the links.
3. The link still says St Mary's Church. It opens a casino.
4. Nothing on the school's site changed, so a scan of it finds nothing.
5. So WASP asks where each link leads now, every day.
6. You hear which page and why. The link goes, the words stay.

</details>
<!-- /diagram -->

It matters most to schools, councils, clinics, charities, and anybody with years of old links:
[Who it helps](https://github.com/ironveilsystems1/WASP/blob/main/docs/WHO-IT-HELPS.md) has what was
found where.

**Off by default on an existing Hive.** A new Hive's `hive.conf` has
`LINKCHECK=1`. On a Hive installed before 10.34, add it and restart:

```sh
echo 'LINKCHECK=1' >> /etc/wasp-hive/hive.conf
rc-service wasp-hive restart
```

**How it works.**

- Each VM runs `wp-links.sh destinations` daily and sends the list of other
  sites its content links to (at most 500) with its next report. The Hive keeps
  the latest list per VM, apart from the reports.
- A background worker checks one domain at a time, `LINKCHECK_PER_HOUR` an hour
  (60), and each domain again after `LINKCHECK_DAYS` (7). A domain linked from
  several VMs is checked once. Never-checked domains go first.
- For each domain:
  - **Cloudflare's family and security resolvers**, over DNS-over-HTTPS:
    adult and malware. Only believed when the family resolver blocks its own
    test name.
  - **The registry (RDAP)**: when the domain was last registered, or that it no
    longer is; its status, expiry, registrar and nameservers; and the
    registrar's own record where the registry points to it (a registry
    auto-renews `.com` at expiry, the registrar has the real date). The
    registry for each top-level domain comes from IANA's list.
  - **The page**: fetched as a browser would, redirects and meta refreshes
    followed (at most five), and read for gambling, adult and pharmacy words in
    its title and description, the adult-content (RTA) label, domain-parking
    services and "this domain is for sale" pages.
  - **The first look is kept** as a baseline: where the page led, and who
    held the domain and ran its DNS. A domain that later leads to a different
    site, has another registrar or other nameservers is shown to look at. A
    10.34 baseline gains the registry part on its next check.
- The verdict is worked out per VM, because only the VM knows since when its
  page has carried the link. A domain registered again after that has a new
  owner, and is flagged even if its page looks ordinary.
- **A registrar's own auction keeps the registration date** (10.35). GoDaddy
  sells lapsed domains before they are deleted, so the buyer never registers
  again. Caught on the way: hold, redemption period or pending delete, or an
  expiry date passed in the registrar's record (flagged; "auto renew period"
  alone is shown to look at). Caught after: nameservers of a parking or
  domain-sale service (GoDaddy's NameFind and Afternic among them) or of a
  registrar's expired-domain service (flagged), a change of registrar or
  nameservers since the first look (to look at), and GoDaddy's expired and
  for-sale pages.
- The answer to every report carries the verdicts for that VM.
  `wp-links.sh destinations` shows them on the VM with the page, the words
  linked and the fix, and `clean --links` will remove them.
- On the fleet page a VM with a link to remove turns **warning**. The node page
  has a "Links to other sites" panel: what is to remove, what to look at, and
  how far the checking has got.

**What this changes about the Hive.** It is the first thing on the Hive that
connects out to addresses that come from the VMs, so:

- **Public addresses only, ports 80 and 443 only.** A name is resolved once,
  every address it gives is checked, and the connection goes to that checked
  address (the name still goes in the TLS SNI and Host header). A redirect is
  checked the same way before it is followed. A link in a WordPress database
  therefore cannot make the Hive fetch `http://10.0.0.1/` or a cloud metadata
  address.
- **Read, never run.** At most 512 KB of a page, ten seconds, no cookies, no
  scripts. The dashboard shows what it found as text, never as a link or HTML.
- **A compromised VM** could make the Hive visit up to 500 public sites of its
  choosing, at the worker's pace. That is the whole of what it gains.
- **A certificate that cannot be verified is the result** (2.14). The page is not judged. What plain http answers is shown apart,
  marked "not verified", and is at most a reason to look: anybody on the way can write it.
- **Sites see the Hive's address.** A site's owner can tell that the Hive
  looked at it, and a parked domain may log it. If that matters, give the Hive
  its own way out.
- The Hive needs outbound 443 (and 80, for sites without HTTPS) to the
  internet. It already had it: only inbound is filtered.

**Checking without a Hive.** `hive/linkcheck.py` runs the same checks on any
machine with Python 3: `wp-links.sh destinations --export > links.json` on the
VM, then `python3 hive/linkcheck.py links.json` (or `--domain <name>`).

| `hive.conf` | Default | |
|---|---|---|
| `LINKCHECK` | `0` (`1` in a new install) | check where the fleet's links lead |
| `LINKCHECK_DAYS` | `7` | how often each domain is looked at again |
| `LINKCHECK_PER_HOUR` | `60` | domains checked an hour, across the fleet |

---

## A name people know (2.14)

A site is shown under its VM's name, such as `wp06`. To show something better, open the site and press **Give it a name** or **Rename**, the bronze button beside its title (administrators).
It may be 60 characters long, and no two sites may share one. Everybody who sees the site sees the name, also its client's account
and the monthly report. `hive-admin`, the library and the VM itself keep the node name, which stays visible in small print.
*Back to `wp06`* takes the name away again.

## Look up (2.13)

![Look up: what the Hive finds by itself, and below it the services that can be asked](hive-lookup.webp)

Somebody forwards a strange link, or a site links to a domain that turned odd. Paste it. It needs `LINKCHECK=1`, like the links check.

**Free, by the Hive itself.** The registry (age, owner's registrar, expiry), DNS and mail records, whose network it is in, where the
page leads and what it is, Cloudflare's filter, Tor exits, and what the Hive already has: which of your sites link to it, and
whether it attacked them. [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) (MIT) is fetched whole once a day and searched here, so
nobody learns what you looked for. A link on your sites that is on it is shown "to look at": such lists are wrong now and then.

**Others, if you want them** (Settings → Outside services). None is needed.

| Service | It answers | The button closes at | Beyond that |
|---|---|---|---|
| [Google Web Risk](https://cloud.google.com/web-risk/pricing) | on Google's lists? | 100,000 a month | $0.50 for each 1,000, up to the dollars a month you set |
| [urlscan.io](https://urlscan.io/pricing) | a picture, where it leads | 50 private scans a day | a paid plan; there is no bill by use |
| [abuse.ch](https://abuse.ch/terms-of-use/) | known for malware? | 200 a day (our own limit) | not for profit only, or the paid subscription |
| [AbuseIPDB](https://www.abuseipdb.com/pricing) | how often reported (addresses) | 1,000 a day | a paid plan |
| [VirusTotal](https://docs.virustotal.com/reference/public-vs-premium-api) | how many scanners call it bad | 500 a day | **not in a business** with the free key |
| [Cert Spotter](https://sslmate.com/ct_search_api/) | which certificates exist | 10 an hour, no key | a key of theirs |

Prices and limits were read in December 2026. Theirs count.

- **Nothing is asked by itself**, except Cert Spotter for your own domains, once a day each. Then *From outside* says when an issuer
  nobody saw before made a certificate for one of them.
- **Counted before it is sent**, so a time-out can only make the count too high. If a service says "enough", the button closes too.
- **Google** counts by the month in Pacific time and for the whole billing account. If something else of yours uses Web Risk there, the
  Hive cannot know: set a quota or a budget alert at Google as well.
- **What is sent is the site only** (2.16): `https://example.com/`. A path can hold a secret as well as what follows a `?`: the link to a
  password reset, an invitation, a private file. The Hive's own look opens the site only, too, because opening such a link can use it up.
- **More, if you choose it.** For a link with a path the page offers two steps, each with what it means beside it: the page up to the first part that
  looks like a token, a number or a person, and the whole path as it is. A guess at what is private can be wrong, so read the address
  that is shown. What follows a `?` or `#`, and a password, is never sent.
- **A private scan at urlscan.io** is hidden from the public, not from urlscan.io. The same goes for every service here: whoever is asked learns what was asked.
- **No path is kept**: not in the answers (90 days), not in the list of what happened, not in the address line. Those hold the site, who asked, whom,
  and whether it was about one page. What the Hive finds on a single page is shown and not kept. 2.16 removes the paths that 2.13 to 2.15 kept; backups made
  before it still have them.
- **Keys** are in `/var/lib/wasp-hive/services.json`, readable by the Hive only, in its backup, and never shown again.

## Visitors, and what they searched for (2.17)

![Visitors and Found on Google, and beside them Connect. Made-up numbers](hive-visitors.webp)

Both are off until an administrator gives an account under Settings, *Visitors and Connect*. The Hive asks every six hours and
keeps one line a day for each site, for about two years. Only counts come here: no visitor, no address, no cookie.

**Umami**, on a server of yours or their cloud. No Umami yet? `install.sh` makes a VM with one: [BOXES.md](BOXES.md), and only step 3 is left.

1. In Umami make a team, move the websites into it, and add a user to it with the role *View only*. The Hive needs no more.
2. On each WASP VM switch it on: `doas wasp-site.sh analytics umami <script-url> <website-id>`.
3. In the Hive type the address, the user and the password. `http://` is accepted for a private address only, and the password
   then crosses your network unencrypted: use `https://` where you can. A certificate that is not trusted is refused, unless you type its pin.

A website in Umami is matched to a site by its domain, with or without `www`. The settings page names those that match nothing.

**Google Search Console**, free.

1. In Google Cloud switch on the *Search Console API*, make a service account **without any role**, and a key of the type JSON.
2. In Search Console, for each site, add the account's e-mail address as a user with the permission *Restricted*.
3. Paste the whole key file in the Hive. It asks Google for reading only, and talks to Google's own addresses, whatever the file says.

![The visitor map, the United States by state. Made-up numbers](hive-visitor-map.webp)

**The map (2.18)** needs Umami. Once in ten minutes, and every minute while somebody has the page open, the Hive asks who came in this hour and
the last, counts the answers by state or country and by device, and drops the rest. So a mark is a visitor in one hour, drawn in the middle of
his state or country; where in the hour he came is spread evenly. Somebody who stays from 10:50 to 11:10 is in both hours. The first time it
fetches two days; it keeps 31.

![A recording, with the pages the visitor opened. The example site of WASP's starter theme](hive-recording.webp)

**Recordings (2.18)**, Visitors, *Recordings*: what a visitor who said yes did on the site, played like a film. They exist only where you
switched them on, see [BOXES.md](BOXES.md).

- **The Hive keeps none.** It asks Umami when somebody opens the page, shows it, and forgets it. Its log says who watched which.
- **A recording is a web page made of what a stranger's browser sent**, so it is handled like one. The Hive takes out scripts, frames, forms'
  addresses and all that could run. The player sits in a frame of its own in which nothing but the player runs, nothing can be sent
  anywhere, and pictures and styles come from the recorded site only. Each of the two has to be enough without the other.
- What follows a `?` in an address is cut off. It can be the key to somebody's account.
- Pictures are those of the site today, and its fonts may look different.
- One recording may be 24 MB at most.

How to read the numbers:

- **Visitors are counted for each day.** Somebody who comes on two days counts twice, so a month is higher than what Umami calls
  unique visitors for the month. Days are those of UTC.
- Whoever blocks Umami's script is not counted.
- **Google is two to three days behind.** The change is worked out from as many days on both sides. Rare searches are kept back by Google.
- Parts of a page's path that look like a token, a number or a person are cut off before they are kept.
- **A client's account** sees its own sites. A VM names its own domain and can lie, so a client gets no numbers for a domain that
  another client's VM claims as well.
- The accounts are in `/var/lib/wasp-hive/traffic.json`, readable by the Hive only, in its backup, and never shown again. A stored
  password is not sent to a new address: change the address and you type it again.

## Connect: how to get to a VM (2.17)

On each site's page, for administrators and viewers. It is text: the line to type, a step-by-step for the first time, and *SSH config
for all sites*, which goes at the end of `~/.ssh/config`. **The Hive has no key, opens no connection to a VM and starts nothing on one.**

The user is the name chosen when the VM was installed. The Hive does not know it: an administrator types it once. The address is the
one the VM reports from, unless you write another. Each change needs a fresh authenticator code and is in the list of what happened,
because who can change an address can send an administrator to a machine of his own. Compare the fingerprint the first time.

**With [Warpgate](https://warpgate.null.page/)** ([BOXES.md](BOXES.md) makes a VM with it) the page has a button to it. Warpgate asks for the password and the second factor, records the
session and keeps the keys. Type its address by name and its inside IP address under Settings; each site's page then also says what to do
when Warpgate does not open. Give each target there the VM's node name; if it has another name, write
that on the site's page. The Hive has no account in Warpgate. Whoever has rights there is decided there: taking a user away from the
Hive does not take away his rights in Warpgate.

## Attacks and blocks (2.0)

Each VM sends what its CrowdSec saw: every alert with its place, network, scenario and site,
and the addresses blocked now. `wasp-hive-report.sh live` sends the last minutes every two
minutes. If your VMs share one central CrowdSec, each sends only what concerns its own site (WASP
10.81; one VM of yours can send them all: `wasp-hive-report.sh central on`). An alert that arrives
twice is kept once.

Put your server's place in `hive.conf` for the lines on the map: `HOME=41.88,-87.63,Chicago`.
Every WASP VM that reports to this Hive is in the numbers, the lists and the map, wherever it runs. If your
servers are in several places, name them, and each attack is drawn to the place it hit:

```
HOME=41.88,-87.63,Chicago
PLACES=33.45,-112.07,Phoenix: phx-* 10.40.0.0/16; 51.5,-0.12,London: ldn-*
```

After the colon: the VMs of that place, by name (`*` works) or by the network they report from, as the
node page shows it. A VM that fits none is at `HOME`. The map then has a point for each and the page counts
the attacks on each. An entry the Hive cannot read is left out, and `/var/log/wasp-hive.log` says so.
Restart after a change. A Hive installed before 2.10 has no `PLACES` line yet: add it.
The map is a film of the period you choose, not a live picture; what arrives while you watch
is drawn at once, brighter. Community blocklists are not shown: those addresses did not
attack you.

**The last column of the log** says what became of each one:

| | |
|---|---|
| `refused` | the web firewall (AppSec) refused the request with a 403, at your proxy or on the VM. The site never got it. The address is not banned for it, so it can appear again (2.8; before, these were called `seen`) |
| `banned` | the address was banned; nothing more from it gets in while the ban lasts |
| `seen` | noted, and too little for a ban by itself |

Foreign addresses are in the log although a site allows only some countries: WASP checks the
country on the VM, and the proxy in front of it sees the request, and refuses or logs it, first.

## The library (2.0)

<!-- diagram:library -->
<img src="diagrams/library.svg" alt="A paid plugin&#x27;s way to a site. You download it from the vendor, and sign it on your own computer. The Hive takes it only with a new code from your authenticator. The site asks for it. The Hive cannot push anything to a site. The site checks your signature itself. Changed on the way, or on the Hive: refused. Then the malware rules, and only then is it installed." width="100%">

<details><summary>The same in words</summary>

1. You download it from the vendor, and sign it on your own computer.
2. The Hive takes it only with a new code from your authenticator.
3. The site asks for it. The Hive cannot push anything to a site.
4. The site checks your signature itself.
5. Changed on the way, or on the Hive: refused.
6. Then the malware rules, and only then is it installed.

</details>
<!-- /diagram -->

For themes and plugins WordPress.org does not have. Upload the installable zip on the
Library page (not the vendor's whole download), for all sites or only some, then on a VM:

```sh
doas wasp-library.sh list
doas wasp-library.sh install NAME
```

**Whoever controls the files every site installs controls every site.** So the VM does not
trust the Hive:

| Package | The VM installs it if |
|---|---|
| signed | the signature is good for the key you gave that VM |
| not signed | you type its SHA-256, read on the computer you uploaded it from |

The page shows each file's SHA-256 (2.4), but a Hive that was broken into could show any number.
On your own computer: `Get-FileHash FILE.zip` (Windows PowerShell), `shasum -a 256 FILE.zip` (Mac),
`sha256sum FILE.zip` (Linux). Few vendors publish it. Signing a file you did not write is fine: it
says this is the file you got from the vendor.

Sign once per file, on your own computer. The secret key never goes to the Hive. The Library page
has the steps for Windows, Mac and Linux, and gives the command for the files you chose (2.6).
Get minisign with `winget install jedisct1.minisign`, `brew install minisign` or
`sudo apt install minisign`:

```sh
minisign -G -p library.pub -s library.key        # once
minisign -Sm theme.zip -s library.key            # each file; upload both
doas wasp-library.sh key RW...                   # once on each VM: line 2 of library.pub
```

Sign only a file from the vendor's own site, never a "nulled" copy. A file already in the library
without a signature: upload the same zip again with its `.minisig`.

The VM also refuses an older version than it has, a package whose folder is not the name it
was offered under, and one its malware rules match. It keeps what it replaces and puts it
back if the site stops answering.

What the Hive checks is for the person uploading: one theme or plugin, no path that leads
outside it, no links, and a note on code that deserves a look. A removal needs a new
authenticator code, even for somebody signed in; so does each batch of up to 20 uploads. `hive-admin audit` lists them all.

## Wazuh (optional)

**Read-only is not harmless.** Wazuh's `agent:read` also covers `GET /agents/ID/key`, the key an
agent signs in with. Whoever takes over the Hive could read it and send the manager false
events in that machine's name. So let nothing but the Hive reach port 55000.

If you run a Wazuh manager, the Hive can show, beside WASP's own data, what
the manager says about each VM:

- agent status and last keep-alive;
- the most recent file-integrity (syscheck) events;
- configuration-assessment (SCA) results, such as the CIS benchmark policy
  for the OS.

A Wazuh agent counts as a WASP VM when its name matches the node name.

The connector is **read-only**, and it is the Hive's one outbound connection.
Create a Wazuh API user with a read-only role (actions `agent:read`, `syscheck:read`,
`sca:read`, and `rules:read` and `manager:read` for the Wazuh page), then in `/etc/wasp-hive/hive.conf`:

```
WAZUH_URL=https://wazuh.mgmt.lan:55000        # siem-hive.sh setup on the manager prints these
WAZUH_USER=hive-ro
WAZUH_PASSWORD_FILE=/etc/wasp-hive/wazuh.password     # root:hive 0640
WAZUH_CERT_SHA256=<sha256 of the manager's certificate, hex>
WAZUH_POLL_MINUTES=10
WAZUH_HIDE=glpi-*                    # machines that have no place on the page, by agent name
WAZUH_HIDE_GROUPS=glpi               # and the rules that are only about them, by rule group
```

The manager counts alerts by rule and not by machine. So `WAZUH_HIDE` takes a machine and its
files off the page, `WAZUH_HIDE_GROUPS` takes its own rules out of the list and the counts, and
a general rule that fired on it (a wrong SSH password, say) still counts.

Get the certificate hash with:

```sh
openssl s_client -connect wazuh.mgmt.lan:55000 </dev/null 2>/dev/null \
  | openssl x509 -outform der | sha256sum      # the hex, without the trailing " -"
```

**Pin it.** The pin is checked *before* the password is sent. Without a pin
the connection is encrypted but not authenticated, and the dashboard marks
it **unpinned** in red.

**Central logging evidence comes from the manager, not the VM.** The CIS
8.9/8.10, PCI 10.5.1 and HIPAA 164.312(b) controls pass only when the
**manager** reports that agent as active within the last three polls. A VM
cannot claim it: the Hive drops any `_hive` key a report carries.

**Status: runs against a real Wazuh 4.14 manager** (December 2026). `test/test-hive.py` tests it
against a stand-in and proves that the pin is checked before the password is sent. The dashboard
shows the connector's last error as it is. What it asks for:

- `POST /security/user/authenticate`
- `GET /agents`
- `GET /syscheck/{agent}`
- `GET /sca/{agent}`

Vulnerability data from Wazuh is not read: its `/vulnerability` endpoint was
removed in 4.8, and WASP's own scan is shown instead.

---

## The report (2.11)

**Report** makes one page on a period: a calendar month, the last 30 days, or two dates of your choice up to a year apart.
Narrow it to a client, to one site, or to attacks that contain certain words: a country code (`NL`), a network, a part of
the reason (`wordpress`). The address in the browser holds the choice, so a report can be a bookmark.

![Choosing a client and a month: the report writes itself](hive-report.webp)

- **Print or save as PDF** uses your browser. The controls stay off the paper.
- **Its attacks as CSV** is every attack the report counts, one a line. There is no limit on the rows (before 2.11 a
  download stopped at 200,000 and did not say so).
- **List the addresses** is off by default: privacy law may count them as personal data.
- **Sign-ins and changes as CSV** is the Hive's own log, for administrators.

What the numbers mean:

| | |
|---|---|
| Attack | one alert from CrowdSec, often many requests |
| Refused or banned | the request was answered with a 403, or the address was banned |
| Health, day by day | the worst state of each day (UTC). Kept as one small line a day since 2.11, and filled in once from the reports a Hive already had |
| Open flaws | critical and high ones in WordPress, plugins and themes, on the last day of the period, and on the first if that differs |
| Now, Lowest score | today's, whatever the period |
| More or fewer than before | shown only if the Hive had attacks from the whole period before |

## Compliance

![The lowest score of each client, for each framework](hive-compliance.png)

**This is evidence mapping, not certification.** A pass means a WASP VM
reported the technical evidence for that control. It does not mean the site,
the client or the MSP is compliant: auditors assess organisations, not
dashboards. The page says this above every matrix. What the Hive is good for
is the fleet-wide answer to *"which of our sites is missing MFA / a fresh
backup / a complete vulnerability scan right now"*, and a record of it over
time.

The map is `hive/compliance.json`. It has two parts:

- **28 evidence checks**, each a test on one report field (or two, combined);
- **five frameworks**, whose controls point at those checks.

| Framework | Controls | Evidence-backed | Operator | Exempt |
|---|---|---|---|---|
| CIS Controls v8 | 30 | 20 | 8 | 2 |
| PCI DSS 4.0 | 20 | 12 | 6 | 2 |
| HIPAA Security Rule | 15 | 8 | 6 | 1 |
| SOC 2 (2017 TSC) | 13 | 8 | 4 | 1 |
| NIST CSF 2.0 | 16 | 12 | 4 | 0 |

Each control gets one of six statuses:

| Status | Means |
|---|---|
| **pass** | every check for the control passed |
| **partial** | some passed |
| **fail** | none passed |
| **unknown** | the report does not carry the evidence (an older WASP) |
| **operator** | outside what a VM can show: the MSP's process, a contract, or another system. The reason is stated |
| **exempt** | does not apply to a WASP VM. The reason is stated |

**Score** = (pass + ½ partial) ÷ (pass + partial + fail + unknown). Operator
and exempt controls are left out, so the score is never inflated by them.

### WASP-specific exemptions and deviations

These are stated on the page next to the control they affect.

**Exempt: does not apply to a WASP VM.**

- **Physical security** (PCI 9, HIPAA 164.310). A VM. It belongs to the data
  centre hosting the Proxmox node.
- **Stored cardholder data** (PCI 3). WASP's supported PCI scope is a payment
  provider's hosted page or iframe (SAQ A-type). Card data never touches the
  VM. A site that takes card numbers in its own form is not a supported WASP
  configuration, and the PCI mapping says so in its scope line.
- **Signature updates at scan time** (CIS 10.2). WASP's YARA rules change
  only with a signed release, on purpose: a rule set fetched at scan time is
  unsigned code run against every file. ClamAV, if installed, updates its own.
- **Application development** (CIS 16). WASP does not develop the
  application. Third-party code is covered by vulnerability management and
  checksum verification.
- **SOC 2 Confidentiality, Processing Integrity and Privacy categories.**
  Out of scope unless the MSP's report includes them.

**Deviations by design: evidence-backed, with a note.**

- **Unattended patching** (CIS 7.4). WASP never updates plugins unattended,
  because an unattended plugin update has itself been a supply-chain
  compromise vector. Detection plus alerting stands in: the control passes
  when nothing CRITICAL or HIGH is installed.
- **Encryption at rest** (CIS 3.11, HIPAA 164.312(a)(2)(iv), CSF PR.DS-01).
  Off-VM backups are age-encrypted. The VM's own disk is not (see TODO.md).
  Encrypt at the Proxmox storage layer if this is in scope, and document the
  addressable decision for HIPAA.
- **Log retention** (CIS 8.10, PCI 10.5.1). The VM keeps 14 days of web logs.
  90 days or 12 months needs central retention. That is what the Wazuh check
  measures.

- **Application-layer filtering** (CIS 13.10, PCI 6.4.2). It is partial
  unless AppSec is on. Log-based CrowdSec bans *after* an attempt; PCI 6.4.2
  asks for a solution that also *prevents* attacks. `wasp-appsec.sh on` adds
  in-band inspection with the light ruleset (no OWASP CRS). Both controls
  then pass, and an assessor may still expect a full WAF in front of the
  site. Why it is light, and what it costs in memory: README, *Request
  inspection*.

**Operator: the MSP's, stated per control.**

- **TLS in transit.** TLS terminates at the reverse proxy (NPMplus), so it is
  verified there.
- **People and process:** awareness training, the incident-response
  programme, penetration testing, PCI ASV scans, restore drills, risk
  analysis, and the control environment (SOC 2 CC1–CC5, CSF Govern).
- **HIPAA.** A WordPress site must not be a system of record for ePHI. The
  mapping covers a site that may receive ePHI incidentally through a form. A
  **Business Associate Agreement** is needed with the hosting MSP, the mail
  relay and the backup-storage provider before any ePHI reaches the site.

To change the map, edit `hive/compliance.json` and restart the service. It is
covered by the signed manifest like the rest of `hive/`.
`test/test-hive.py` refuses a map that has:

- a control pointing at a check that does not exist;
- an operator or exempt row without a reason;
- a check reading a field no report carries.

---

## Files

| Path | |
|---|---|
| `hive/hive_server.py` | the service (Python standard library) |
| `hive/hive_admin.py` | `hive-admin`: enroll, rotate, revoke, users, audit, pin |
| `hive/compliance.json` | checks and framework mappings |
| `hive/linkcheck.py` | where a domain leads now: family filter, registry, the page (10.34); also a workstation command |
| `hive/library.py` | what is accepted into the library, and the signature check |
| `hive/static/` | the dashboard: one HTML page, its scripts and one stylesheet, no third-party code |
| `tools/diagrams.py`, `tools/draw.py` | the moving pictures in these pages; `test/check-diagrams.py` fails if one is out of date |
| `tools/make-map.mjs` | writes `hive/static/map.js` from Natural Earth (public domain); a developer runs it |
| `hive/install-hive.sh`, `hive/hive.initd` | Alpine installer and OpenRC service |
| `install.sh`, `lib/` | the Proxmox installer: builds the Hive VM (lib/ began as WASP's) |
| `wasp-hive-report.sh`, `wasp-egress.sh hive` (in WASP) | the VM side, on every WASP VM: the report, and the path from a VM to its Hive |
| `test/test-hive.py` | server: TOTP (RFC 6238 vector), replay, throttle, sessions, CSRF, ingest limits, the compliance engine, a stalled handshake, the Wazuh connector against a stand-in manager |
| `test/test-hive-report.sh` | WASP's reporter (`WASP_TEST_WASP` = a WASP checkout; CI takes the public one) end to end against a real server: pinning, a re-keyed Hive, token rotation, cross-node writes, token never in argv, the egress path and `--resolve`, the links list sent once and the verdicts kept |
| `test/test-library.sh` | uploads, signatures and `wasp-library.sh` end to end: what must be refused, a hostile Hive included |
| `test/test-linkcheck.py` | the link check: the church that became a casino, a lapsed domain, parking and adult pages, redirects, an unreachable filter never called clean, the refusals of private addresses and other ports, and the round trip through ingest |
| `test/test-installer.sh` | install.sh, host side: the ruleset, what is staged, the first-boot launcher's arguments, unsigned releases, the notes |

On the Hive: `/opt/wasp-hive/`, `/etc/wasp-hive/{hive.conf,hive.key,hive.crt}`,
`/var/lib/wasp-hive/` (`hive.db`, and `library/` with the packages), `/usr/local/bin/hive-admin`.

### Not yet tested live

- **The library on a client's site.** On 2026-12-28 a signed plugin went from a new Hive to a new
  WASP VM and was installed; it was refused with no key and with another key. A real paid plugin
  on a production site is still to come.
The link check has met the real thing. On a live Hive (2026-12-29), of 55 linked domains,
one was no longer registered, one had been registered again after the link was
made, and a third was a false alarm, corrected in 2.7.

Everything else ran for real: the server, the dashboard in a headless browser,
the reporter against the server over pinned TLS, and a restore of the whole Hive from its backup.
