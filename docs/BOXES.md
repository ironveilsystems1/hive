# The two boxes beside the Hive

Both are optional, and both are a VM of their own, made by the same `install.sh`: it asks what the VM is for. They are not part of the
Hive's VM on purpose. The Hive takes no traffic from the internet and holds no key to a site, and it stays that way.

| | Visitor counter | Gateway |
|:--|:--|:--|
| Program | [Umami](https://umami.is/) and Postgres | [Warpgate](https://warpgate.null.page/) |
| Size | 2 cores, 2 GB, 20 GB | 1 core, 1 GB, 20 GB |
| Who reaches it | Visitors, through your website proxy, only what counting needs. Your admin network and the Hive | Your VPN or admin network |
| What it reaches | Nothing | Port 22 of the sites you name |
| If it is broken into | Page counts, which are not secret. It has no way on from there | **Every site you added to it** |

The programs run in containers without root, under a user without a shell or a password. A container has no privileges, cannot get new ones, and
can write only to its own data. The images are named by fingerprint in `lib/boxes/images.env`, which the release signature covers: a changed image is
refused. A new version of a program comes with a new release, not by itself.

## Visitor counter

You need its public name (one DNS record to where your websites come in), the address of your website proxy, your admin network and the Hive's address.

1. `bash install.sh`, then **2**. The first boot takes 3 to 5 minutes.
2. In the website proxy: the public name, to `https`, this VM's address, port **8443**, with a certificate for the name.
3. `doas stats-admin login hive` on the VM shows address, user, password and pin. Type them in the Hive: **Settings, Visitors and Connect**.
4. For each site `doas stats-admin add example.org`. It prints one line; run that on the site's VM.

| Command, with `doas` | |
|:--|:--|
| `stats-admin add <domain>` | A website, and the line for its VM. Again: the same line |
| `stats-admin list` | All websites |
| `stats-admin replay <domain> on` | Recordings and heatmaps for that site. `strict` also hides all text, `off` ends it |
| `stats-admin login hive` | What the Hive needs. The account can look and nothing else |
| `stats-admin login admin` | The first password for Umami's own pages, at `https://` this VM, port 443. Change it and switch on the second factor |
| `/opt/wasp-stats/run.sh logs` | What the containers say |

What is behind it:

- **Open to visitors**: `/script.js` and `/api/send`; for replay `/recorder.js`, `/api/record` and the question whether a site has it switched on.
  All else is "not found". A report may be 16 KB at most, a piece of a recording 1 MB, and one address may send ten and three a second. Cookies, sign-ins and made-up address headers are taken off before Umami sees a report.
- **The scripts on your clients' sites are copies**, taken from the image before Umami has ever run, and served by nginx. A broken Umami cannot change them.
- **The containers cannot open a connection**, not to the internet and not to your network. They only answer.
- Umami's known first password is replaced before the VM opens a port.
- The Hive knows the VM by the pin of its certificate, and sends no password before it has seen that certificate.
- Anybody can send made-up page views to a counter like this; that is so with every one. Do not bill by these numbers.
- Visitors' addresses are not logged, and Umami sets no cookie.

### Session replay

Counting is about numbers. A replay follows one person through the site: what he looks at, where the mouse goes, where he gives up. It is
useful, and it needs his yes.

1. `doas stats-admin replay example.org on`, on this VM.
2. `doas wasp-site.sh analytics replay on`, on the site's VM (WASP 10.90). Visitors now see a small question with *No* and *Yes* of the same size.
3. Say it on the site's privacy page: what is recorded, why, and that it is deleted after 30 days. A link to `#wasp-replay` there lets people
   change their answer.
4. Watch them in the Hive: Visitors, *Recordings*. Heatmaps are in Umami itself; the Hive's page of the site has a button to them.

- **Without a yes the recorder is not even loaded.** A browser that says "do not track me" is not asked. People who are signed in to the site are not recorded.
- **What is typed is never recorded.** Password and payment fields are left out, and whatever carries `data-private` in the page.
- The text of the page is recorded. Where that is personal, a customer's account say, use `strict` or leave it off.
- **Leave it off for pages about health, money, a legal matter or children.** In several US states recording visitors without their agreement has
  led to lawsuits. This is no legal advice: ask the client, and he his lawyer.
- Recordings go after 30 days, those saved in Umami too, and sooner when they take 6 GB together. At 88% of the disk no more are taken; counting goes on.
- Administrators and viewers of the Hive can watch them, and whoever can sign in to Umami. A client's account of the Hive can not.

## Gateway

**This VM holds a key to every site you add. Keep it off the internet, and install new releases soon.** Keep your own way in to each VM too: if the
gateway is down or must be switched off, you need it.

1. `bash install.sh`, then **3**. Name who may reach it (your VPN's range) and the addresses of the sites.
2. Let its name lead to this VM's inside address, by your DNS or your hosts file. **Open it by that name**: by the bare address the password is
   accepted and the sign-in forgotten at once. `doas gate-admin login` shows the first password for **admin**. Change it.
   Click your name at the top and add an authenticator app under *One-time passwords*. **Then make the code required: *Config, Authentication, MFA enforcement*: Require.** In this order, or nobody gets in. Without that
   the password alone still opens the gateway. Do both before you add a site.
3. For each site a key of its own: in Warpgate *Config, SSH*, generate one named after the site, not as default, and choose it in the site's target. Put it into
   `~/.ssh/authorized_keys` of the site's admin user as `restrict,pty,from="THIS-VM" ssh-ed25519 …`. It works from this VM's address only, and can be taken away
   alone. For a small number of sites one key for all will do: `doas gate-admin key` prints that line.
   The site's firewall has to let this VM's address in on port 22, and so does the firewall between the networks.
4. In Warpgate: a target for each site, named as the Hive names the VM, and a user for each person, with password **and** one-time code required.
5. In the Hive: **Settings, Visitors and Connect**, Warpgate: its address by name, its inside IP address, and 2222 for SSH.

- It can open port 22 on the addresses you named and nothing else, whatever happens inside it.
- An interrupted first installation starts over by itself at the next boot. A finished one is never set up again.
- Every session is recorded, on this VM. A recording shows whatever was on the screen, passwords too: decide who may watch them.
- `gate-admin state`, `gate-admin logs`.

## When something does not open

| What you see | Why, and what helps |
|:--|:--|
| `404 Not Found` at the counter's public name | Right so. It takes visits and serves its script, nothing else. Umami's own pages: `https://` and the VM's **inside** address, from your admin network |
| The VM's console in Proxmox stays black | Click into it and press Enter |
| `Login incorrect` in that console | The user there is `root`, with the password you chose at the installation. `admin` is for the web pages only |
| Nothing can be pasted into that console | You do not need it. In the Proxmox **host's** shell: `qm guest exec VMID -- gate-admin login`, or `stats-admin login admin`, `stats-admin login hive`. In the answer `\n` is the end of a line, not part of the password. Ctrl+Shift+C and Ctrl+Shift+V copy and paste there |
| Warpgate takes the password and shows the sign-in page again | You opened it by its IP address. Its sign-in belongs to its name: open it by the name |
| A recording plays blank, or has no picture | A web firewall in your website proxy refused the picture of the page. The counter sends it so that CrowdSec AppSec takes it (2.21); another firewall may need a rule for `/api/record` |
| The browser cannot find Warpgate's name | The DNS you use does not know it, or hides it: many firewalls and routers drop a public answer that leads to an inside address. Add it there (OPNsense: *Services, Unbound DNS, Overrides*), or on the computer, below. It may take half an hour until a computer forgets that it did not find it |

On one computer by hand, with your own address and name. Close the browser completely afterwards:

```
echo "10.0.8.20 gate.example.com" | sudo tee -a /etc/hosts                                              # Linux, Mac
Add-Content "$env:windir\System32\drivers\etc\hosts" "10.0.8.20 gate.example.com"                     # Windows, PowerShell as administrator
```

The Hive shows this to your people on each site's page, *Connect*, with the right name and address, if you typed both under **Settings, Visitors and Connect**.

**Do not put the gateway behind your website proxy.** Its name would then lead to the proxy, and SSH does not go through there. And the proxy is what the internet reaches,
while the gateway holds the keys to all sites.

## Afterwards

Run the installer of the box again to change an answer or to install a new release. Data, passwords and answers are kept:

```
doas sh lib/boxes/install-stats.sh --hive-ip 10.0.8.10
doas sh lib/boxes/install-gate.sh --site-cidr 10.0.1.10,10.0.2.10,10.0.3.10
```

Put both VMs into a Proxmox backup job. To remove one, delete its VM; for the gateway, take its line out of `authorized_keys` on each site first.
