# navi Ensemble on your own Linux server

One command installs the console as a service on a physical or virtual server, with HTTPS, accounts and a nightly sync.

## What you need

- **Linux with systemd:** Ubuntu 22.04 or newer, Debian 12 or newer, or Red Hat Enterprise Linux 9 or newer (also Rocky and Alma).
- **Administrator rights** (`sudo`).
- **Outgoing HTTPS** to `cloud.tenable.com`, `github.com`, `raw.githubusercontent.com`, `pypi.org` and `files.pythonhosted.org`, directly or
  through a web proxy.
- **Disk:** twice the size of navi.db, in `/var/lib/ensemble`. One environment with 108,000 assets and compliance results is 148 GB, so start
  with 500 GB for one like it. To use a separate disk, mount it at `/var/lib/ensemble` before you install. Use an SSD.
- **Memory:** 8 GB for a small environment, 32 GB for a few hundred GB of navi.db. These are starting points, not measured limits.

## 1. Install

```
curl -fsSL https://raw.githubusercontent.com/packetchaos/ensemble/main/deploy/server/install.sh | sudo bash
```

Options go after `bash -s --`:

```
curl -fsSL https://raw.githubusercontent.com/packetchaos/ensemble/main/deploy/server/install.sh | sudo bash -s -- --name ensemble.example.com --port 8443
```

| Option | What it's for |
|---|---|
| `--name HOST` | The name or address people type. Repeat it for more; the first is the one shown. Otherwise the server's own name and address |
| `--port N` | The HTTPS port, 443 unless you say otherwise |
| `--cert FILE`, `--key FILE` | Your own certificate and its key, in PEM, without a password. They are copied, so run the installer again when you renew them. Otherwise the console makes its own, and browsers warn the first time |
| `--proxy URL` | The web proxy this server needs to reach the internet |
| `--fast-dir DIR` | A folder on a fast local disk you have mounted, for a big navi.db (below) |
| `--version REF` | A branch, tag or commit instead of the newest |
| `--repo URL` | Your own mirror of the repository |

If this server has a firewall, the installer prints the command that opens the port. It doesn't run it.

## 2. Set it up

```
sudo ensemble setup
```

It asks for your Tenable API keys, shows the first account's temporary password once, starts the console and the first sync, and schedules
a sync for every night at 2:00 by the server's clock. Change the time and what it fetches in **Automation Station → Run the Ensemble**.

## Run it

| Command | What it does |
|---|---|
| `sudo ensemble status` | Is it running, when the next nightly sync starts, how full the disk is |
| `sudo ensemble sync-log` | Watch the first sync, or one you started here |
| `sudo ensemble sync` | Copy new data from Tenable now |
| `sudo ensemble sync-full` | Copy everything again, not only what changed |
| `sudo ensemble users reset admin` | Forgot the password |
| `sudo ensemble writes on` | Let the console tag assets and change ACR in Tenable. Off at first |
| `sudo ensemble update` | Get the newest version |
| `sudo ensemble log` | The console's messages |

Run the installer again at any time to change an option. It keeps navi.db, the keys, the accounts and every setting you don't name.

## A fast disk for a big navi.db

Queries on hundreds of GB are limited by how fast the disk reads. Put navi.db on a dependable disk and add a local NVMe disk of at least
the same size: format it, mount it at boot, and give the installer a folder on it with `--fast-dir /mnt/nvme`. After each sync the server makes a
checked copy there, and the console reads that. If the fast disk fails, the console goes back to the normal copy by itself and shows
**FALLBACK** at the top.

## Back it up

Everything that is yours is in `/var/lib/ensemble` and `/etc/ensemble.env`. navi.db can be downloaded again from Tenable; the accounts and
settings can't. `/var/lib/ensemble` also holds your Tenable keys, so protect the backup.

## Remove it

```
sudo systemctl disable --now ensemble
sudo rm -r /opt/ensemble /etc/systemd/system/ensemble.service /etc/systemd/system/ensemble-sync.service /usr/local/bin/ensemble
sudo systemctl daemon-reload
```

Your data stays in `/var/lib/ensemble` until you delete that too.

## When something is wrong

| You see | Do this |
|---|---|
| `another program already uses port 443` | Choose another with `--port 8443` |
| The download stops or times out | The server can't reach GitHub or PyPI: check the firewall, or use `--proxy` |
| `The console did not start` | The lines under it say why. `sudo ensemble log` shows more |
| The page doesn't open from another computer | The server's or the network's firewall. Open the port for the people who need it |
| "Host header not allowed" | Run the installer again with a `--name` for every name people use |
| The console is empty | The first sync isn't done, or the keys are wrong: `sudo ensemble sync-log`, then `sudo ensemble keys` |
