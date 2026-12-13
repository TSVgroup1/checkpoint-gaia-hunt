# Check Point Gaia persistence and backdoor hunt

A free, read-only script that hunts for persistence and backdoors on Check Point Gaia gateways and management servers, and collects the evidence in one archive. Use it after an edge-device compromise, or when you need to prove a gateway is clean.

Built by the [TSV Group](https://tsvgroup.co) incident response team to help Check Point customers investigate their own devices. Not affiliated with or endorsed by Check Point Software Technologies.

| | |
|---|---|
| Script | `tsv-gaia-hunt-v4.sh` |
| Version | 4 |
| SHA-256 | `b9dedee5062a53d54fd351b345eed7eb88e7de3a5a2d676295fa0c827c16b58e` |
| Runs on | Check Point Gaia gateways, cluster members and management servers, in expert mode |

## What it checks

| Area | Examples |
|---|---|
| Process and loader tampering | `LD_PRELOAD`, deleted binaries still running, `rpm -V` drift, hidden files, odd memory maps |
| Accounts and access | `/etc/passwd`, password ages, credential file times, SSH keys, `sshd_config`, sudoers, Gaia users and roles, API status |
| Scheduled execution | All crontabs, Gaia scheduled jobs, `at`, scheduled backups |
| Boot persistence | init scripts, systemd units, kernel modules, sysctl |
| Network | Listening and established connections, the firewall connections table, routes, DNS and proxy |
| VPN | Tunnels, IKE SAs, VPN configuration, remote-access users |
| Configuration | Gaia config, SNMP, syslog, NTP, interfaces, the multiportal and Mobile Access trees |
| Management | Policy and SIC state, admin history, audit log, policy history, recently changed objects |
| Files | Recently changed system and Check Point files, `/tmp`, SUID files, immutable files, large files |
| Logs | `messages` and `secure` with all rotations, CLI audit, shell histories, `$FWDIR/log` |
| IOCs (optional) | Your indicators, searched per term across files and live connections |

## Safety

- **Strictly read-only.** No set, add or delete commands, no service control, no policy change, no reboot.
- Writes only to its own output directory (`/var/log/tsv-gaia-<host>-<time>`, or `/var/tmp` as a fallback).
- Safe to run on a live production gateway or management server.

## How to run

Run it on **every** Check Point host you can reach: each cluster member and the management server. They hold different evidence.

```sh
expert
sha256sum tsv-gaia-hunt-v4.sh
chmod +x tsv-gaia-hunt-v4.sh && ./tsv-gaia-hunt-v4.sh
```

It produces `<outdir>.tgz` plus an MD5 manifest.

**Options** are set at the top of the script:

| Setting | Default | Meaning |
|---|---|---|
| `IOC_TERMS` | empty | Your indicators, one per line (IPs, domains, file names). Empty means the IOC sections record a deliberate skip, not a clean result. |
| `LOOKBACK_DAYS` | 90 | How far back the "recently modified" sweeps look |

## Why version 4

Every change in v4 fixed a check that gave a wrong or silently empty result in a real investigation, for example `find -newermt` returning nothing on Gaia, `-xdev` never reaching `/var/log`, only the live log being collected, and `grep` skipping files with binary bytes. Every section now prints explicit markers and an explicit "(no results)", so an empty result is provably empty. The full list is in the script header.

## Related

For the PHP2Shell (sk1000302) check, see [checkpoint-php2shell-check](https://github.com/TSVgroup1/checkpoint-php2shell-check).

## Need help?

If the output shows signs of compromise, or you want a second pair of eyes on it, the [TSV Group](https://tsvgroup.co) incident response team can help: [tsvgroup.co](https://tsvgroup.co).

## License

MIT. See [LICENSE](LICENSE). Provided as is, without warranty. Test it on a non-production system first where you can, and follow your own change process.
