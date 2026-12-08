# koth-toolkit (Rust)

Réécriture en Rust de `kothFull`, découpée par rôle :

| binaire | tourne sur | rôle |
|---|---|---|
| `koth-blue` | la cible, une fois root | garder la couronne, annuler la persistance, chasser les reverse shells |
| `koth-red` | la machine d'attaque | scanner, empreindre, générer des shells, recevoir |

Aucune dépendance externe : chaque appel système est déclaré à la main dans
`sys.rs` / `net.rs`. La chaîne d'approvisionnement reste vide et le binaire est
autonome.

## Compilation

```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
# target/x86_64-unknown-linux-musl/release/koth-blue   (~517 Ko, statiquement lié)
# target/x86_64-unknown-linux-musl/release/koth-red    (~589 Ko, statiquement lié)
```

Le profil `release` active déjà `lto`, `panic = "abort"` et `strip` : pas besoin
d'un `strip` supplémentaire.

## koth-blue

```bash
./koth-blue <pseudo> --daemon          # survit à la déconnexion, cadences par défaut
./koth-blue <pseudo> --once --dry-run  # inspecte, ne modifie rien
./koth-blue --help
```

### Modules

**Gardien de la couronne** (`--king`, `--interval-ms`, 500 ms par défaut) — lit
la couronne et, si elle ne contient pas votre pseudo : retire le drapeau
immutable, réécrit le fichier, repose le drapeau. Le drapeau passe par
`FS_IOC_GETFLAGS` / `FS_IOC_SETFLAGS` en direct, donc `chattr` n'a pas besoin
d'exister sur la cible. Quand la couronne est déjà à vous, la boucle ne fait
aucune écriture.

**Surveillance d'intégrité** (`--watch`, `--watch-dir`, `--verify-secs`) —
empreinte en mémoire au démarrage (contenu, mode, propriétaire, drapeau
immutable), puis surveillance inotify :

- `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/gshadow`, `/etc/sudoers`
- `/etc/crontab`, `/etc/cron.d`, `/etc/cron.{hourly,daily,weekly,monthly}`
- `/etc/sudoers.d`, `/etc/profile.d`, `/etc/systemd/system`
- `/etc/ssh/sshd_config`, `/etc/ld.so.preload`, `/etc/rc.local`
- `/root/.ssh/authorized_keys` et `/home/*/.ssh/authorized_keys`

Sur écriture, troncature, changement d'attributs, suppression ou remplacement
par un lien symbolique, le fichier est restauré sur place (inode conservé, donc
la surveillance survit) avec son mode et son propriétaire d'origine. Une passe
complète toutes les `--verify-secs` rattrape les événements manqués par inotify.
Les nouveaux fichiers déposés dans un dossier surveillé sont signalés, et
supprimés avec `--purge-new`.

**Chasseur de backdoors** (`--proc-interval-ms`, 2000 ms par défaut) — lit
`/proc` au lieu de lancer des commandes. Les nouveaux pid (suivis par pid *et*
starttime, donc la réutilisation de pid ne peut pas cacher un processus) sont
comparés à des motifs de reverse shell : `/dev/tcp`, `nc -e`, `socat ... EXEC`,
`bash -i`, `mkfifo`, `fsockopen`, `python` + `socket`, `curl | sh`, mineurs,
tunnels. Un binaire délié après son démarrage est aussi signalé. Il compare
également `/proc/net/tcp{,6}` aux sockets présentes au démarrage et signale
toute nouvelle connexion établie avec le pid propriétaire.

### Garde-fous

- `--dry-run` signale sans écrire ; `--kill` et `--kill-conns` sont optionnels.
- `--purge-new` est optionnel : sans lui, un fichier inattendu est seulement journalisé.
- Rien n'est supprimé dans `/etc` s'il n'est pas apparu après l'empreinte.
- Journaux horodatés en UTC, vers stderr et vers `--log` si fourni.

### Mesures

Sur cette machine (Debian, noyau 6.8), les trois modules à 200–500 ms
d'intervalle : **0 tick CPU sur 6 s** (`utime+stime` dans `/proc/<pid>/stat`),
soit moins de 0,2 % d'un cœur. 22 tests unitaires couvrent les parseurs
`/proc`, le découpage des événements inotify, les chemins de restauration et
l'analyse des arguments.

## koth-red

```bash
./koth-red scan 10.10.10.5 --ports 1-1000 --concurrency 512
./koth-red enum 10.10.10.5
./koth-red web http://10.10.10.5:8080/ -w /usr/share/wordlists/dirb/common.txt
./koth-red rev me 4444
./koth-red listen 4444
./koth-red tty
```

- **scan** : connect scan non bloquant piloté par `epoll`, un seul thread, des
  milliers de sockets en vol, aucun nmap requis. 10 000 ports sur loopback en
  **0,21 s**.
- **enum** : scanne si nécessaire, récupère les bannières et donne pour chaque
  port l'indice de premier essai (redis, docker API, nfs, smb, winrm…).
- **web** : en-têtes, fichiers standards (`.git/HEAD`, `.env`, `server-status`…),
  énumération de répertoires avec liste intégrée ou personnalisée. HTTP est
  parlé nativement ; HTTPS passe par curl quand il est présent.
- **rev** : 11 shells en une ligne (bash, sh+nc, nc -e, python2/3, perl, php,
  ruby, socat, powershell) plus la variante base64.
- **listen** : écouteur sur un vrai pty (`openpty` + `TIOCSCTTY`) — readline et
  job control fonctionnent, sans rlwrap ni `script`.

16 tests unitaires couvrent l'analyse des ports, les bannières, le parseur
d'URL, le parseur de réponses HTTP et le générateur de shells.

## Limites connues

- Le drapeau immutable exige `CAP_LINUX_IMMUTABLE`. Dans un conteneur non
  privilégié ou un espace de noms utilisateur, le noyau répond `EPERM` même en
  root ; l'outil le journalise une fois et continue. Sur une vraie VM, c'est le
  comportement normal de `chattr +i`.
- `chattr +i` n'arrête pas root : un joueur qui connaît l'astuce retire le
  drapeau. Le bit ne casse que les boucles naïves `echo nom > king.txt` et fait
  gagner les secondes qui décident.
- `--proc-name` change `comm` (la colonne COMMAND de `ps`) mais `argv` reste
  lisible dans `/proc/<pid>/cmdline`. Ne comptez pas là-dessus pour vous cacher.
- La surveillance d'intégrité annule aussi les modifications légitimes :
  éditer `/etc/sudoers` à la main pendant qu'elle tourne sera défait.
- La détection sortante est bruyante sur un hôte actif : utilisez
  `--allow-port 443 --allow-port 80` pour taire le trafic connu.
- Les pairs loopback sont ignorés volontairement (outillage local, pas un joueur
  distant).

## Structure

```
crates/koth-blue/src/
  main.rs       câblage, threads, --once
  cli.rs        analyse des arguments, écrite à la main
  sys.rs        appels système bruts (ioctl, inotify, prctl, fork, kill)
  king.rs       gardien de la couronne
  integrity.rs  empreinte + inotify + restauration
  hunter.rs     différentiel processus et sockets
  procfs.rs     parseurs /proc et /proc/net/tcp
  log.rs        journalisation horodatée

crates/koth-red/src/
  main.rs       répartition des commandes
  net.rs        scanner epoll + bannières
  ports.rs      analyse des spécifications de ports
  enum.rs       indices par service
  web.rs        client HTTP minimal, reconnaissance
  shells.rs     générateur de reverse shells, base64
  listen.rs     écouteur pty
```
