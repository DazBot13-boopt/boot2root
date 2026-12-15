# kothFull — boîte à outils boot2root + King of the Hill

Boîte à outils de sécurité offensive en un seul script bash, pour les machines **boot2root** et les CTF **King of the Hill** : reconnaissance, exploitation, puis défense de la couronne, depuis la même invite. Rien à installer, aucun service externe, pas d'IA : bash et les outils de base d'une distribution suffisent (coreutils, grep, awk, find, procps). nmap, curl, nc, socat, python, perl, php et rlwrap sont utilisés quand ils sont présents ; sinon le script se rabat sur ce qui reste — scan TCP en pur bash sans nmap, écouteur python sans nc ni rlwrap — et le dit. Copiez un fichier, possédez la machine.

## Pourquoi

La vitesse gagne les deux jeux. boot2root est une course de reconnaissance et de checklist ; KoTH est une course à la couronne et à la défense. `kothFull` compresse les deux workflows en commandes instantanées — plus besoin de mémoriser des options ni de chercher un reverse shell à 3 h du matin.

## Démarrage rapide

```bash
chmod +x kothFull

# ---- la ligne unique : pipeline complet + plan d'attaque priorisé
./kothFull auto 10.10.10.5          # scan → empreinte → tests auto → plan

# ---- ou étape par étape
./kothFull scan 10.10.10.5          # ports
./kothFull enum 10.10.10.5          # nature de chaque service + quoi tenter d'abord
./kothFull web http://10.10.10.5/   # reconnaissance web + dirbust
./kothFull rev me 4444              # reverse shells en une ligne pour votre IP
./kothFull listen 4444              # réception
# ---- sur le shell de la cible :
./kothFull privesc                  # la checklist pour devenir root
./kothFull creds                    # récolte de tout

# ---- koth : après root
./kothFull recon                    # qui d'autre est là, comment il est entré
./kothFull harden you               # évince les adversaires, supprime les chemins de privesc
./kothFull grabd you                # boucle couronne (survit à la déconnexion)
./kothFull parryd you               # annule automatiquement toute backdoor posée
```

## Commandes

| groupe | cmd | ce que ça fait |
|---|---|---|
| coup unique | `auto <t> [full]` | tout le pipeline : ports (+ `9999` KoTH par défaut), empreintes, tests de gains rapides en direct (FTP anonyme, PING redis, docker /version, SMB NULL, showmount, rsync, mongo, elastic, sondes .git/.env/backdoor/admin/login, lecture du service roi, commentaires et flags exposés en HTML/CSS/JS) → PLAN D'ATTAQUE priorisé + fichier de rapport |
| attaque | `scan <t> [full] [-p ports]` | scan de ports — nmap si présent, sinon repli bash `/dev/tcp` |
| | `enum <t>` | empreinte par service + premiers indices d'exploitation (ftp anon, RCE redis, root via API docker, nfs no_root_squash, service roi KoTH sur 9999…) |
| | `web <url> [-w liste]` | en-têtes, sondes `.git`/`.env`/robots, extraction des commentaires HTML/CSS/JS et des flags exposés, dirbust avec liste intégrée (dont `backdoor`, `api/login`…) ou personnalisée |
| | `rev <lh> [port]` | reverse shells en bash/sh/nc/python/perl/php/ruby/socat + wrapper base64 |
| | `listen [port]` | écouteur nc avec rlwrap + indice d'amélioration du tty |
| | `tty` | aide-mémoire d'amélioration du tty |
| | `privesc` | sudo -l, SUID vs GTFOBins, caps, PATH/crons inscriptibles, groupes docker |
| | `creds` | récolte de configs/historique/clés/bases |
| koth | `king <cible>` | interroge le service roi sur le port `9999` et affiche le nom du roi actuel |
| | `recon` | disposition de la machine en 10 secondes : adversaires, uid0, clés, écoutes, persistance (systemd, ld.so.preload, profils, sshd) |
| | `grab/grabd <nom>` | écrit la couronne en boucle — au premier plan ou détaché |
| | `harden <nom>` | évince clés ssh/crons/shells, verrouille `~/.ssh` et les mots de passe, retire les SUID GTFOBins, évince `ld.so.preload`, signale un `sshd_config` permissif, `chattr +i` sur la couronne |
| | `parry/parryd <nom>` | surveillance anti-backdoor continue : verrouille les uid0 pirates, purge les clés réapparues, retire les nouveaux SUID, compare ports/unités systemd/`ld.so.preload` à la base, réécrit la couronne |
| | `status` / `stop` / `unim` | état de la couronne / arrête les démons / retire le bit immuable |
| | `install` | copie l'outil dans `/usr/local/bin/kothFull` |

## Version Rust (`koth-blue` / `koth-red`)

`rust/` contient une réécriture en deux binaires statiques, **sans aucune
dépendance externe** :

| binaire | tourne sur | rôle |
|---|---|---|
| `koth-blue` | la cible, une fois root | couronne, intégrité de la persistance, chasse aux backdoors |
| `koth-red` | la machine d'attaque | scanner epoll, empreinte, recon web, reverse shells, écouteur pty |

```bash
rustup target add x86_64-unknown-linux-musl
cd rust && cargo build --release --target x86_64-unknown-linux-musl
```

Pourquoi deux binaires : `kothFull` embarque les deux rôles dans un seul
script, ce qui oblige à charger du code offensif sur la cible. La version Rust
sépare les deux — le défenseur est petit, silencieux et sans réseau, l'attaquant
reste chez vous.

Détails, mesures et limites connues : [`rust/README.md`](rust/README.md).

## Règles de conception

Valables pour le script `kothFull` ; la version Rust a ses propres compromis,
décrits dans [`rust/README.md`](rust/README.md).

- **un seul fichier** : `scp kothFull cible:/tmp/` et c'est parti — rien à installer
- **aucune dépendance dure** : se dégrade proprement quand nmap/curl/nc manquent
- **pas d'IA** : déterministe, instantané, scriptable
- **compatible overlayfs** : les écritures de couronne créent de nouveaux fichiers (les éditions sur place échouent sur les machines KoTH en overlay)
- **résistant à la déconnexion** : `grabd`/`parryd` sont des démons double-fork — ils continuent à défendre après votre déconnexion

## Variables d'environnement

`KOTHFULL_NAME` (nom de votre couronne) · `KOTHFULL_KING` (défaut `/root/king.txt`) · `KOTHFULL_INTERVAL` (défaut 1 s) · `KOTHFULL_LHOST` (votre IP d'attaque) · `KOTHFULL_STATE` (répertoire d'état) · `KOTHFULL_EXTRA_PORTS` (ports à sonder en plus du scan, défaut `9999`)

## Licence

MIT — utilisez-le sur les machines que vous êtes autorisé à posséder.
