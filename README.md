# WASP Hive

The fleet console for [WASP](https://github.com/ironveilsystems1/WASP)
WordPress VMs. One page shows every VM's health, known vulnerabilities, malware
findings, file integrity, CrowdSec activity, backups, open egress and which
security controls are on. A second maps that evidence onto five compliance
frameworks, and says plainly what a WASP VM cannot show. Since 2.0 it also has a map of
the attacks, every known flaw by site, what Wazuh sees, and a library of paid themes and
plugins that the VMs fetch and check themselves.

It observes and cannot control: each VM pushes a report every 15 minutes over
TLS pinned to the Hive's own key, and the Hive never connects to a VM and holds
no credential that could. The full guide is [docs/HIVE.md](docs/HIVE.md).

![The fleet view](docs/hive-fleet.png)

![The attack map, with made-up sites and documentation addresses](docs/hive-attacks.png)

## Install

On the Proxmox host, as root, from a signed release:

```sh
scp wasp-hive-2.4.tar.gz root@pve:/root/     # from your workstation
tar -xzf wasp-hive-2.4.tar.gz && cd wasp-hive-2.4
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
| `test/` | `run-all-checks.sh` runs everything; `WASP_TEST_WASP=<WASP checkout>` adds the reporter end to end |
| `MANIFEST.sha256`, `.minisig` | the signed list of every shipped file |

## Releases

Signed with the same minisign key as WASP (`WASP_PUBKEY` in `install.sh`;
also published at `minisign._wasp.ironveil.systems`). Check a download:

```sh
minisign -Vm wasp-hive-2.4.tar.gz -P <key from install.sh>
```

## Licence

See [LICENSE](LICENSE).
