<div align="center">
  <img src="docs/diagrams/banner-hive.svg" alt="IronVeil Systems, WASP Hive: every site on one page. A moving picture: each site sends its own report, attacks follow every two minutes, a site that is quiet for 45 minutes is shown as stale, and whoever breaks in finds no key to any site." width="100%">

# WASP Hive

One page for every [WASP](https://github.com/ironveilsystems1/WASP) site you look after: what needs
you today, who is attacking, which flaws are open, and which controls are on.

[The guide](docs/HIVE.md) · [What changed](CHANGELOG.md) · [WASP](https://github.com/ironveilsystems1/WASP) · [Support the work](https://ko-fi.com/ironveilsystems)
</div>

![The attack map with three locations, made-up sites and documentation addresses](docs/hive-attacks.webp)

## What you see

| Page | It answers |
|---|---|
| **Fleet** | Which site needs me? Health, flaws, malware, file integrity, backups, and what is open. A site that stops reporting turns stale after 45 minutes. A few sites are tiles; many are a list of clients, the worst first, with a map of one hexagon a site |
| **Attacks** | Who, from where, at which site, and was it blocked? A live map with each of your locations on it, a year of history, and a log you can search or download |
| **From outside** | What sites like web-check.xyz say about each site, what to do, and whose job it is |
| **Visitors** | Where are they, on a map that plays the last day, week or month? How many people came, which pages they saw, what they searched for on Google, and is it more or fewer than before? From your Umami and Google Search Console, if you connect them. And recordings of visitors who said yes, to watch |
| **Flaws** | Every known flaw by site or by CVE, with the fix. What several servers share is listed once. One nobody can use there is marked, with the reason |
| **Look up** | Is this link, domain or address bad? The registry, DNS, the page itself, a list of phishing sites and your own attack log, free. Google Web Risk, urlscan.io, abuse.ch, AbuseIPDB, VirusTotal and Cert Spotter if you add a key, and never past the free amount unless you say so |
| **Connect**, on each site's page | How do I get into this VM? The line to type, the first time step by step, and a button to [Warpgate](https://warpgate.null.page/) if you have one. Text only: the Hive has no key |
| **Library** | Paid themes and plugins, signed by you, that each site fetches and checks itself |
| **Compliance** | The same evidence against CIS v8, PCI DSS, HIPAA, SOC 2 and NIST, and plainly what a site cannot show |
| **Wazuh** | What your SIEM sees of the same machines, if you have one |
| **Report** | A month for a client on paper: what was tried, from where, what was stopped, and how each site held up. By client, site or word; as a PDF or as numbers |
| **Settings** | Users: administrators, viewers, and clients who see their own sites only, each with a password and an authenticator. Outside services: which may be asked, and how far. Visitors and Connect: the accounts for the numbers, and your Warpgate |

![The fleet: clients with the worst on top, a map of one hexagon a site, and a client opened to its sites. Made-up sites](docs/hive-fleet.webp)

## It looks, and cannot touch

<!-- diagram:hive -->
<img src="docs/diagrams/hive.svg" alt="Many sites on one page. Each site sends its own report, over a connection it opens. New attacks follow every two minutes, and are kept for a year. The Hive compares each site with what it should be. Your team sees every site on one page. A site that goes quiet is shown as stale, not as healthy. It holds no key to any site: break in, and you still cannot change one." width="100%">

<details><summary>The same in words</summary>

1. Each site sends its own report, over a connection it opens.
2. New attacks follow every two minutes, and are kept for a year.
3. The Hive compares each site with what it should be.
4. Your team sees every site on one page.
5. A site that goes quiet is shown as stale, not as healthy.
6. It holds no key to any site: break in, and you still cannot change one.

</details>
<!-- /diagram -->

Every connection is opened by a site. The Hive holds no password, key or token that opens one.

<!-- diagram:breach -->
<img src="docs/diagrams/breach.svg" alt="What a break-in reaches. A site broken into: it can lie about itself. The Hive broken into: it can read each site&#x27;s weak spots. A site broken into: it cannot fill the disk. The Hive broken into: it cannot get into a site. A site broken into: it cannot write for another site. The Hive broken into: it cannot slip a site a changed plugin. A site broken into: wazuh, and silence, give it away. The Hive broken into: the sites go on, and warn you themselves." width="100%">

<details><summary>The same in words</summary>

1. A site broken into: it can lie about itself. The Hive broken into: it can read each site's weak spots.
2. A site broken into: it cannot fill the disk. The Hive broken into: it cannot get into a site.
3. A site broken into: it cannot write for another site. The Hive broken into: it cannot slip a site a changed plugin.
4. A site broken into: wazuh, and silence, give it away. The Hive broken into: the sites go on, and warn you themselves.

</details>
<!-- /diagram -->

## A month, for the client

Choose a month and a client, and the Hive writes what happened in plain words, with the numbers, the map,
and a line for each site that shows every day of it. Print it, or save it as a PDF: your browser makes the
file, so nothing goes to a third party. It says what it does not know: a day without reports is grey, and a
comparison with the month before appears only if the Hive was there for it.

![Choosing a client and a month: the report writes itself. Made-up sites and documentation addresses](docs/hive-report.webp)

A client can have a sign-in of its own, too. It sees nothing until you tick what it may see.

<!-- diagram:clients -->
<img src="docs/diagrams/clients.svg" alt="What a client sees. The clinic signs in. An administrator has ticked what it may see. Its own sites are on the page: health, flaws, scores. An attack goes to the client it was aimed at, whoever sent the alert. It asks for the law firm&#x27;s site. The answer is the one for a site that does not exist. Once a month, the same numbers as a report. You save it as a PDF and send it, or the client makes its own." width="100%">

<details><summary>The same in words</summary>

1. The clinic signs in. An administrator has ticked what it may see.
2. Its own sites are on the page: health, flaws, scores.
3. An attack goes to the client it was aimed at, whoever sent the alert.
4. It asks for the law firm's site. The answer is the one for a site that does not exist.
5. Once a month, the same numbers as a report.
6. You save it as a PDF and send it, or the client makes its own.

</details>
<!-- /diagram -->

## A paid plugin, without trusting the Hive

<!-- diagram:library -->
<img src="docs/diagrams/library.svg" alt="A paid plugin&#x27;s way to a site. You download it from the vendor, and sign it on your own computer. The Hive takes it only with a new code from your authenticator. The site asks for it. The Hive cannot push anything to a site. The site checks your signature itself. Changed on the way, or on the Hive: refused. Then the malware rules, and only then is it installed." width="100%">

<details><summary>The same in words</summary>

1. You download it from the vendor, and sign it on your own computer.
2. The Hive takes it only with a new code from your authenticator.
3. The site asks for it. The Hive cannot push anything to a site.
4. The site checks your signature itself.
5. Changed on the way, or on the Hive: refused.
6. Then the malware rules, and only then is it installed.

</details>
<!-- /diagram -->

The Library page has the signing steps for Windows, Mac and Linux.

## Links that changed hands

A school links to the church down the road. The church lets its name lapse, a casino buys it, and
the school's page sends children there. With `LINKCHECK=1` the Hive asks the registry about every
site your sites link to, opens the page, and tells you which link has to go. Schools are
being told to check their links regularly, and a school's website is often one busy person's extra
job: this does it every day. It helps councils, clinics, charities, libraries, and agencies
that look after all of them:
[who it helps, and what was found where](https://github.com/ironveilsystems1/WASP/blob/main/docs/WHO-IT-HELPS.md).

<!-- diagram:links -->
<img src="docs/diagrams/links.svg" alt="A link that changed hands. A school&#x27;s page links to the church down the road. The church lets the name lapse, and somebody buys it for the links. The link still says St Mary&#x27;s Church. It opens a casino. Nothing on the school&#x27;s site changed, so a scan of it finds nothing. So WASP asks where each link leads now, every day. You hear which page and why. The link goes, the words stay." width="100%">

<details><summary>The same in words</summary>

1. A school's page links to the church down the road.
2. The church lets the name lapse, and somebody buys it for the links.
3. The link still says St Mary's Church. It opens a casino.
4. Nothing on the school's site changed, so a scan of it finds nothing.
5. So WASP asks where each link leads now, every day.
6. You hear which page and why. The link goes, the words stay.

</details>
<!-- /diagram -->

## Why I built this

Looking after one site is a habit. Looking after many is where things go quiet: a backup that stopped, a
plugin that fell behind, a scan that never ran. Each site knew. Nobody asked it.

The usual answer is a dashboard that holds the keys to every site it watches. That makes it the best thing
to break into. So this one was built the other way round: the sites report to it, and it holds no key to
any of them.

Then there is what a site cannot see by itself, because nothing on it changed:

| | |
|---|---|
| School websites found with links to pornography, violence or gambling | [More than 5,000](https://www.tes.com/magazine/news/general/malicious-links-discovered-thousands-school-websites) |
| Community council links on one Scottish council's site that led to offshore gambling | [16 of 69](https://www.gambling.com/uk/news/illegal-gambling-ads-found-on-scottish-councilsite) |
| Lapsed domains sold at auction for $3,000 or more that became gambling sites | [448 of 3,692](https://www.manilatimes.net/2026/10/12/tmt-newswire/globenewswire/backlinkingcom-audits-3692-expired-domain-sales-448-became-gambling-sites-and-charity-and-campaign-domains-now-lead-to-casinos/2443853) |
| Linked domains on our own clients' sites, the first time this Hive looked | 55 checked: one free for anybody to buy, one registered again after the link was made |

Finding that takes somebody who asks the registry and opens the page, for every link, every week. No
school, clinic or church has that person. One small machine can do it for all of them, and one agency or
school trust can run that machine.

It says what it does not know, too. A site that stops reporting is shown as stale, never as healthy. A
report is only what a site says about itself, and the page tells you so.

— **IronVeil Systems DevOps**

## Install

On the Proxmox host, as root, from a signed release:

```sh
scp wasp-hive-2.21.tar.gz root@pve:/root/     # from your workstation
tar -xzf wasp-hive-2.21.tar.gz && cd wasp-hive-2.21
apt install -y minisign                       # if the host lacks it
./install.sh
```

It checks the release signature against the key pinned in `install.sh`, asks
the VM, disk, network and SSH-key questions, then who may open the dashboard,
which networks the WASP VMs are on, the certificate's name and the Proxmox
backup job. It builds a 1 vCPU / 1 GB / 8 GB Alpine 3.25 VM from Alpine's own
packages, with the Hive's firewall in place from the first packet. The first
boot runs `hive/install-hive.sh`, which verifies `hive/` against the signed
manifest again before installing. Then, on the Hive:

```sh
doas hive-admin user-add <name>                     # you: password + authenticator; others on the Users page
doas hive-admin enroll <vm> --client "<client>"     # prints the line to run on that WASP VM
doas hive-admin pin                                 # compare with the browser's certificate
```

On an Alpine VM you made yourself: `doas sh hive/install-hive.sh --help`.

## The WASP side

The reporter (`wasp-hive-report.sh`), the egress path to the Hive
(`wasp-egress.sh hive`) and the join step in WASP's installer are part of WASP,
on every WASP VM. The Hive was part of the WASP repository until WASP 10.51;
it is here now, with its own installer and releases.

## Layout

| Path | |
|---|---|
| `install.sh`, `lib/` | the Proxmox installer (lib/ began as WASP's VM builder, cut to the Hive) |
| `hive/` | the service, `hive-admin`, the compliance checks, the link check, the dashboard, `install-hive.sh` |
| `docs/HIVE.md` | how it works, how it is secured, every report field, Wazuh, links |
| `tools/` | `diagrams.py` draws the moving pictures; `make-map.mjs` made the world map |
| `test/` | `run-all-checks.sh` runs everything; `WASP_TEST_WASP=<WASP checkout>` adds the reporter end to end |
| `MANIFEST.sha256`, `.minisig` | the signed list of every shipped file |

## Releases

Signed with the same minisign key as WASP (`WASP_PUBKEY` in `install.sh`;
also published at `minisign._wasp.ironveil.systems`). Check a download:

```sh
minisign -Vm wasp-hive-2.21.tar.gz -P <key from install.sh>
```

## Licence

See [LICENSE](LICENSE).
