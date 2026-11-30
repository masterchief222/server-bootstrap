# Server bootstrap

Scripts to take a fresh Debian/Ubuntu server from "root password from the provider"
to a hardened, key-only box with Docker. Run from Windows with PowerShell 7.

| File | What it does |
|---|---|
| `new-server-ssh-config.ps1` | Creates the admin user, installs every `*.pub` in this folder, moves sshd to a new port, key-only login, ufw, unattended-upgrades, sysctl hardening, optional Docker, and adds a `Host` entry to your local `~/.ssh/config`. |
| `install-docker.sh` | Docker Engine + compose/buildx from Docker's apt repo, log rotation and an optional Docker Hub mirror in `daemon.json`. Also usable on its own. |
| `*.pub` | Public keys that get access to every new server. One file per machine. |

## Use

```powershell
pwsh -File .\new-server-ssh-config.ps1 -Server 1.2.3.4 -ServerAlias myserver -SshPort 2552 -InstallDocker
```

Add `-DryRun` first to validate everything without connecting. It asks for the
root password (checked by a real login), then for the new user's sudo password.

Needs the `Posh-SSH` module (installed automatically) and the Windows OpenSSH client.

### Safety order

1. Nothing touches the server until all local input validates and you confirm.
2. Key login as the new user is proven **before** root/password login is disabled.
3. ufw opens the new SSH port **before** sshd moves to it; the old port closes only
   after key login on the new port works.
4. `/etc/ssh` is backed up; if key login on the new port fails, it is restored
   automatically over the still-open root session.

Ubuntu 22.10+ (incl. 24.04) runs sshd through `ssh.socket`; the script moves the
port in the socket unit, because `Port` in `sshd_config` is ignored in that mode.

### Options worth knowing

| Option | Default | Notes |
|---|---|---|
| `-NewUser` | `alireza` | |
| `-ExtraAllowPorts 80,443` | none | extra ufw ports |
| `-InstallDocker` | off | runs `install-docker.sh` at the end |
| `-DockerMirror` | `https://mirror.cloud.ir` | Docker Hub mirror; `none` to skip |
| `-RateLimitSsh` | off | `ufw limit`; every retry refreshes the ban, easy to lock yourself out |
| `-InstallFail2ban` | off | **not recommended** (see below) |
| `-KeepRootLogin`, `-KeepPasswordAuth`, `-SkipAllowUsers`, `-SkipFirewall`, `-SkipAutoUpdates`, `-SkipSysctl` | | opt out of single steps |

### After it finishes

- `ssh <alias>` works from the machine that ran the script. Add the same `Host`
  block to `~/.ssh/config` on your other machines.
- To give another machine access later, drop its `.pub` here, commit, and append
  it to `~/.ssh/authorized_keys` on existing servers.

## Notes

- **fail2ban** is off by default. With key-only login it blocks nothing that matters,
  and its bans (plus `ufw limit`) have locked our own automation out of servers.
- **Docker bypasses ufw**: a published container port is open to the internet no
  matter what ufw says. Publish on `127.0.0.1:` or put a reverse proxy in front.
- **Iran**: Docker Hub is rate-limited/blocked. `mirror.cloud.ir` (cloud.ir /
  Asiatech) is a working pull-through mirror. `download.docker.com` (the apt repo)
  is reachable at the time of writing; if not, set `DOCKER_APT_URL` to a mirror with
  the same layout, or route apt through a proxy.
- The reachability probe can report success through a local VPN in TUN mode even
  when the host is down; the root login that follows is the real test.
