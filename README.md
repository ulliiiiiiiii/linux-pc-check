# linux-pc-check

A read-only inventory and security check for Debian and Ubuntu machines. It writes a text report for reading and a
JSON file for scripts, and it changes nothing on the system. One Python file, no dependencies.

It does not run any program it finds: package versions of Python environments come from their metadata files.
Only `--pip-check` starts each environment's own Python to run `pip check`; use it for environments you trust.

```sh
pipx install git+https://github.com/ulliiiiiiiii/linux-pc-check
linux-pc-check report.txt details.json             # full check, about half a minute
linux-pc-check report.txt details.json --offline   # the same without the OSV lookup
linux-pc-check report.txt details.json --pip-check # also check dependencies in every environment
```

Both output files must be new; they are created readable for your user only, because they list keys, ports and
start commands.

Run it as your normal user. It reads what that user may read; parts that need root (other users' processes, some
units) are counted rather than shown. A part that cannot be checked (a missing tool, a timeout) says so in the
report instead of reporting nothing found, and it does not stop the other parts.

## What it checks

| Area | What the report shows |
|---|---|
| Packages | broken dpkg states, held packages, removed packages with leftover configuration, `dpkg --audit`, `apt-get check` |
| Origin | every APT source and key with the package that brought it, packages from third-party sources, packages that no configured source offers (installed by hand, or their source was removed) |
| Updates | when the package index was refreshed, upgradable packages and how many come from the security archive, whether automatic updates are set up |
| Outside APT | `/usr/local`, `/opt`, `~/.local/bin`, Cargo, Go, uv and pipx tools, Flatpak, Snap, global npm packages, AppImages, Docker containers |
| Python and npm | every virtual environment in your home folder and `/opt` (up to 6 folders deep) and every `package-lock.json` in your home folder (up to 5 deep); with `--pip-check` also `pip check` (or `uv pip check`) per environment |
| OSV | all those PyPI and npm package versions looked up in the [OSV database](https://osv.dev): known vulnerabilities with the versions that fix them, and packages reported as malicious (`MAL-` entries) |
| Autostart | `/etc/ld.so.preload`, cron, systemd units no package owns, user units, desktop autostart, `/etc/profile.d`, PAM, shell start files with patterns such as `curl ... | bash` or `/dev/tcp` |
| Special rights | SUID/SGID files and file capabilities, each flagged if no package owns it; programs in `/usr/bin` and `/usr/sbin` that no package owns; executables in `/tmp`, `/var/tmp` and `/dev/shm` |
| Runtime | processes running from deleted files or temporary or hidden folders, ports open on all interfaces, SSH `authorized_keys`, kernel modules outside the kernel package, browser extensions of Chromium-based browsers |

Ownership checks know that `/bin` and `/usr/bin` are the same folder on current systems, and links into
`/etc/alternatives` count as owned. Set `PC_CHECK_BROWSER_PROFILE_DIR` to also scan a browser profile outside
`~/.config`.

## OSV and privacy

Without `--offline`, the names and versions of all PyPI and npm packages found are sent to `api.osv.dev` in
batches of 500. That includes the names of private or internal packages, and, as with any request, the service sees
your IP address. Nothing else from the report is sent. With `--offline` nothing leaves the machine.

## Reading the report

The report lists findings; whether a finding is a problem is for you to judge. A package "in no configured
source" is often just a newer or older version than the mirror has, or a `.deb` you installed on purpose. An
unowned file in `/usr/local` is normal. A process running from `/tmp`, a SUID file no package owns or a
`MAL-` entry deserve a closer look.

## Tried with

Debian 13 on a desktop with Python environments, npm projects, Docker and Flatpak: the check finished in under
half a minute without errors. Its counts matched independent commands: 2,365 installed packages (`dpkg-query`), 30
SUID/SGID files and 11 Python environments (`find`). The OSV lookup reported 12 known vulnerabilities for
`jinja2 2.10` with their fixed versions.

## Development

```sh
pip install -e ".[dev]"
pytest          # parsing and lookups with recorded data, no system changes, no network
ruff check .
```

## License

MIT
