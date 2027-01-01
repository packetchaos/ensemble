# navi Ensemble on Google Cloud, for a test

One small server, set up for you. You need a web browser, a Google Cloud account and a set of Tenable API keys. You type
a few commands into Google's own browser terminal (Cloud Shell), so there's nothing to install.

Google has no CloudFormation. Its equivalent is **Infrastructure Manager**, which builds what `main.tf` describes;
`gcp.sh` runs it for you.

**Who can reach it:** only your own IP address, over HTTPS. Terminal access goes through your Google sign-in.
**What it costs:** the small size is about **$68 a month** if it runs all the time (server ≈ $49, 150 GB disk ≈ $15, address ≈ $4). A new
account's $300 free credit covers it for the 90 days the credit lasts. See [Pause or delete it](#pause-or-delete-it).
**How long it takes:** about 20 minutes, plus the first sync.

## Choosing a size

| Size | For | Server and disk | A month |
|---|---|---|---|
| **small** | A test, navi.db up to about 50 GB | e2-standard-2, 150 GB | ≈ $68 |
| **standard** | navi.db up to about 300 GB | e2-standard-8, 500 GB | ≈ $250 |
| **large** | navi.db up to about 600 GB | z3-highmem-8-highlssd, 1,000 GB plus a fast local disk | ≈ $945 |

Put it in front of the command in step 2, for example `SIZE=standard bash gcp.sh`. The prices are estimates. Size by the navi.db file, not by the number of assets, and allow more disk if
compliance results will be added. Standard and large may be above a new project's limits: check **IAM & Admin → Quotas** for SSD storage and CPUs. A free trial can't raise them. Not every zone has z3 machines; try another with `ZONE=`. Set `BUDGET=` too, or the cost alert arrives at once.

**How large works.** navi writes navi.db to the normal disk, which survives a stop: the *landing copy*. After each sync the
server copies it to the fast local disk, checks it, and the console reads that. A stop erases the fast disk, and so does a
hardware fault. The console then reads the landing copy, slower but complete, shows **FALLBACK** at the top, and makes a new
fast copy by itself. For 600 GB that takes roughly 40 minutes. A copy that lost more than half its assets, findings or tags is
held back, and people keep the previous one: check the last sync, then `bash gcp.sh run copy --force` if it is right.

**The nightly sync** fetches the findings seen or changed since the last run, all assets and tags, and everything once a week. It starts at 2:00 Phoenix time; an admin changes the
time, the days and what it fetches in **Automation Station → Run the Ensemble**. Time the first sync on a big
environment before you promise a nightly refresh.

## 1. Before you start

1. Sign up or sign in at <https://console.cloud.google.com>. Turn on **2-Step Verification** for that Google account.
2. **Make a project just for this.** Click the project name at the top → **New project** → name it `ensemble` →
   **Create**, then select it. A project is a box that holds everything, so deleting it later deletes everything.
3. Check that it has billing: menu (☰) → **Billing**. If it says the project has no billing account, choose **Link a
   billing account**. The free trial's account counts.
4. Open <https://checkip.amazonaws.com> and note the address. If you use a VPN, connect it first.
5. Have your Tenable **access key** and **secret key** ready (Tenable → Settings → My Account → API Keys).

## 2. Create the server

1. With the `ensemble` project selected, click the **Activate Cloud Shell** icon (`>_`) at the top right. A terminal
   opens at the bottom of the page. Choose **Authorize** if it asks.
2. Paste this:

   ```
   git clone https://github.com/packetchaos/ensemble
   cd ensemble/deploy/gcp
   bash gcp.sh
   ```

   If it says to choose a project first, copy the ID from the list it shows into the command it gives you.
3. Type the IP address you noted, then `y`. Wait for **The server is ready**, about 15 minutes. Keep the tab open.

## 3. Set it up

1. In the same terminal:

   ```
   bash gcp.sh setup
   ```

2. Paste your Tenable access key, then the secret key. Nothing shows as you paste. That's normal.
3. Copy the **temporary password** it prints for `admin`. It's shown once.
4. Copy the address and the **fingerprint** too.

The first sync starts by itself. Watch it with `bash gcp.sh run sync-log`. It can take from minutes to hours, depending
on how much Tenable data you have.

## 4. Open the console

1. Open the address it printed, starting with `https://`.
2. Your browser warns that the connection isn't private, because the certificate was made by the server itself. View the
   certificate in the browser, check that its SHA-256 fingerprint matches the one you copied, then continue.
3. Sign in as `admin` with the temporary password and choose your own.
4. Click your name at the top to add other people. To let them in from another network, use `allow` below.

## Everyday tasks

In Cloud Shell. If it's a new session, type `cd ensemble/deploy/gcp` first.

| Command | What it does |
|---|---|
| `bash gcp.sh allow` | Your IP address changed, or a colleague needs access. `bash gcp.sh block ADDRESS` undoes it |
| `bash gcp.sh url` | The address of the console |
| `bash gcp.sh run status` | Is it running, when the next nightly sync starts, how full the disk is |
| `bash gcp.sh run sync` | Copy new data from Tenable now (the nightly one is set in Automation Station) |
| `bash gcp.sh run sync-full` | Copy everything again, not only what changed |
| `bash gcp.sh run compliance weekly` | Fetch compliance results too, with each weekly full sync. Also `nightly`, or `off` (the default) |
| `bash gcp.sh run copy` | Large servers: copy navi.db to the fast disk now |
| `bash gcp.sh run users reset admin` | Forgot the password |
| `bash gcp.sh run writes on` | Let the console tag assets and change ACR in Tenable. Off at first |
| `bash gcp.sh run update` | Get the newest version from GitHub |
| `bash gcp.sh run log` | The console's messages |
| `bash gcp.sh terminal` | A terminal on the server, where the same commands are `sudo ensemble …` |

**Times** in the console are Phoenix time. For another zone, open the terminal, change `TZ=` in `/etc/ensemble.env` and
run `sudo ensemble restart`.

## Servers made before 3.47.584

`update` brings the new code, but not the newer server commands (`sync-full`, `compliance`, `copy`) or the new nightly sync. For those,
run this once in the server's terminal instead. It keeps your data, keys, accounts and settings, and moves the 2:00 sync into
Automation Station:

```
curl -fsSL https://raw.githubusercontent.com/packetchaos/ensemble/main/deploy/server/install.sh | sudo bash
```

## Pause or delete it

- **Pause:** `bash gcp.sh stop`. You then pay only for the disk and address, about $22 a month. `bash gcp.sh start` brings
  it back at the same address, with your data.
- **Keep a copy:** Compute Engine → **Snapshots** → **Create snapshot** → disk `ensemble`. A snapshot holds your exposure
  data and your Tenable keys, so never share it.
- **Delete everything:** if the project holds only this, menu (☰) → **IAM & Admin** → **Settings** → **Shut down**.
  Otherwise `bash gcp.sh delete` removes the server, its network and its data, but not the `ensemble-deploy` service
  account, the cost alert, or the small storage bucket with Google's build records.
  Then delete the API keys in Tenable if you made them for this test.

**When the free trial ends** (90 days, or $300 spent), Google stops the server, and deletes it and its data 30 days later
unless you upgrade to a paid account. Upgrade before then if you want to keep it.

## If something goes wrong

After fixing the cause, run `bash gcp.sh` again; it picks up where it stopped.

| What you see | What to do |
|---|---|
| "no billing account" | Step 1.3 above |
| `ZONE_RESOURCE_POOL_EXHAUSTED`, or "does not have enough resources" | That zone is full right now: `ZONE=us-west1-b bash gcp.sh` |
| `QUOTA_EXCEEDED` | A new account's limit. Try another region: `ZONE=us-central1-a bash gcp.sh` |
| "Permission denied" while creating | New permissions can take a few minutes. Wait, then run it again |
| "Setup failed while …" | `bash gcp.sh terminal`, then `sudo tail -50 /var/log/ensemble-setup.log`. Restarting the server (`stop`, then `start`) tries the setup again |
| The terminal won't connect | Wait two minutes and try again. You need to be the project's owner |
| The console page never loads | Your IP address probably changed: `bash gcp.sh allow` |
| The console is empty | The first sync isn't done, or the keys are wrong: `bash gcp.sh run sync-log`. Fix keys with `bash gcp.sh run keys`, then `bash gcp.sh run sync` |

## What this is not

It's a test setup: one server, no automatic backups, a self-signed certificate and access by IP address. For regular use
by a team, put it behind a load balancer with your own domain and certificate, or behind a VPN, and schedule disk
snapshots.
