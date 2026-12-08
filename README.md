# b2r — boot2root + King of the Hill toolkit

A single-file bash offensive-security toolkit for **boot2root** VMs and **King of the Hill** CTF machines. Zero dependencies beyond coreutils — nmap/curl/nc are used if present, but nothing is required. No AI, no external services, no setup: copy one file, own the box.

## Why

Speed wins both games. boot2root is a recon/checklist race; KoTH is a crown-and-defense race. `b2r` compresses both workflows into instant commands — no memorizing flags, no googling reverse shells at 3am.

## Quick start

```bash
chmod +x b2r

# ---- the one-liner: full pipeline + prioritized attack plan
./b2r auto 10.10.10.5          # scan → fingerprint → auto-tests → plan

# ---- or step by step
./b2r scan 10.10.10.5          # ports
./b2r enum 10.10.10.5          # what each service is + what to try first
./b2r web http://10.10.10.5/   # web recon + dirbust
./b2r rev me 4444              # reverse shell one-liners for your IP
./b2r listen 4444              # catch it
# ---- on the target shell:
./b2r privesc                  # the get-root checklist
./b2r creds                    # loot everything

# ---- koth: after root
./b2r recon                    # who else is here, how did they get in
./b2r harden you               # evict adversaries, strip privesc paths
./b2r grabd you                # crown loop (survives logout)
./b2r parryd you               # auto-revert any backdoor they plant
```

## Commands

| group | cmd | what it does |
|---|---|---|
| one-shot | `auto <t> [full]` | the whole pipeline: ports, fingerprints, live quick-win tests (anon FTP, redis PING, docker /version, smb NULL, showmount, rsync, mongo, elastic, .git/.env probes) → prioritized ATTACK PLAN + report file |
| attack | `scan <t> [full] [-p ports]` | port scan — nmap if present, bash `/dev/tcp` fallback |
| | `enum <t>` | per-service fingerprint + first-exploit hints (ftp anon, redis RCE, docker API root, nfs no_root_squash…) |
| | `web <url> [-w list]` | headers, `.git`/`.env`/robots probes, dirbust with built-in or custom wordlist |
| | `rev <lh> [port]` | reverse shells in bash/sh/nc/python/perl/php/ruby/socat + base64 wrapper |
| | `listen [port]` | rlwrap'd nc listener + tty upgrade hint |
| | `tty` | tty upgrade cheat sheet |
| | `privesc` | sudo -l, SUID vs GTFOBins, caps, writable PATH/crons, docker groups |
| | `creds` | config/history/key/db looting |
| koth | `recon` | 10-second box layout: adversaries, uid0s, keys, listeners |
| | `grab/grabd <name>` | write the crown in a loop — foreground or detached |
| | `harden <name>` | evict ssh keys/crons/shells, strip GTFOBins SUID, lock passwords, `chattr +i` the crown |
| | `parry/parryd <name>` | continuous anti-backdoor watch: auto-locks rogue uid0s, purges re-appearing keys, strips new SUIDs, rewrites the crown |
| | `status` / `stop` / `unim` | crown state / stop daemons / remove immutable bit |
| | `install` | copy self to `/usr/local/bin/b2r` |

## Design rules

- **one file**: `scp b2r target:/tmp/` and go — nothing to install
- **no hard dependencies**: degrades gracefully when nmap/curl/nc are missing
- **no AI**: deterministic, instant, scriptable
- **overlayfs-aware**: crown writes create new files (in-place edits fail on overlay KoTH boxes)
- **logout-proof**: `grabd`/`parryd` are double-forked daemons — they keep defending after you disconnect

## Env vars

`B2R_NAME` (your crown name) · `B2R_KING` (default `/root/king.txt`) · `B2R_INTERVAL` (default 1s) · `B2R_LHOST` (your attacking IP) · `B2R_STATE` (state dir)

## License

MIT — use it on boxes you're allowed to own.
