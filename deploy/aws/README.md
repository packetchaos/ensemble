# navi Ensemble on AWS, for a test

One small server, set up for you by `ensemble.yaml`. You need a web browser, an AWS account and a set of Tenable
API keys. There's nothing to install and no AWS access keys to create.

**Who can reach it:** only your own IP address, over HTTPS. There's no SSH.
**What it costs:** the small size is about **$85 a month** if it runs all the time (server ≈ $70, 150 GB disk ≈ $12, address ≈ $4;
Oregon and N. Virginia prices). See [Pause or delete it](#pause-or-delete-it).
**How long it takes:** about 15 minutes, plus the first sync.

## Choosing a size

| Size | For | Server and disk | A month |
|---|---|---|---|
| **small** | A test, navi.db up to about 50 GB | m7i-flex.large, 150 GB | ≈ $85 |
| **standard** | navi.db up to about 300 GB | m7i-flex.2xlarge, 500 GB | ≈ $325 |
| **large** | navi.db up to about 600 GB | i7i.4xlarge, 1,000 GB plus a fast local disk | ≈ $1,220 |

Choose it under **Server size** in step 2. Leave **Disk size** blank to get the size's own disk. The prices are estimates. Size by the navi.db file, not by the number of assets, and allow more disk if
compliance results will be added. Standard and large need AWS's paid plan. Large needs 16 vCPUs, which a new account may have to request (Service Quotas → EC2 → Running On-Demand Standard instances). Raise the **Monthly budget** too, or the cost alert arrives at once.

**How large works.** navi writes navi.db to the normal disk, which survives a stop: the *landing copy*. After each sync the
server copies it to the fast local disk, checks it, and the console reads that. A stop erases the fast disk, and so does a
hardware fault. The console then reads the landing copy, slower but complete, shows **FALLBACK** at the top, and makes a new
fast copy by itself. For 600 GB that takes roughly 40 minutes. A copy that lost more than half its assets, findings or tags is
held back, and people keep the previous one: check the last sync, then `sudo ensemble copy --force` if it is right.

**The nightly sync** fetches the findings seen or changed since the last run, all assets and tags, and everything once a week. It starts at 2:00 Phoenix time; an admin changes the
time, the days and what it fetches in **Automation Station → Run the Ensemble**. Time the first sync on a big
environment before you promise a nightly refresh.

## 1. Before you start

- Sign in at <https://console.aws.amazon.com>. If this is a brand-new account, turn on MFA for the main ("root")
  user: click your account name at the top right → **Security credentials** → **Assign MFA device**.
- At the top right, choose the region **US West (Oregon)**. Everything you create lives in the region shown there, so
  if things seem to vanish later, check it first.
- Open <https://checkip.amazonaws.com> and note the address. If you use a VPN, connect it first.
- Have your Tenable **access key** and **secret key** ready (Tenable → Settings → My Account → API Keys).

## 2. Create the server

1. In the search box at the top, type **CloudFormation** and open it.
2. **Create stack** → **With new resources (standard)**.
3. Choose **Choose an existing template** → **Upload a template file** → **Choose file**, pick `ensemble.yaml`, **Next**.
4. **Stack name:** `ensemble`.
5. **Your IP address:** the address you noted, with `/32` added, for example `203.0.113.7/32`.
6. **Email for cost alerts:** your email. Leave the rest as it is. **Next**.
7. At the bottom of the next page, tick **I acknowledge that AWS CloudFormation might create IAM resources**
   (it's what lets AWS open a terminal on your server), then **Next** and **Submit**.
8. Wait for **CREATE_COMPLETE**. It takes 5 to 10 minutes; use the refresh button.

## 3. Set it up

1. In the stack, open the **Outputs** tab and click the **Step1Terminal** link. A terminal opens in your browser.
2. Type this and press Enter:

   ```
   sudo ensemble setup
   ```

3. Paste your Tenable access key, then the secret key. Nothing shows as you paste. That's normal.
4. Copy the **temporary password** it prints for `admin`. It's shown once.
5. Copy the **fingerprint** too.

The first sync starts by itself. Watch it with `sudo ensemble sync-log`. It can take from minutes to hours, depending
on how much Tenable data you have.

## 4. Open the console

1. Back in **Outputs**, click **Step2Console**.
2. Your browser warns that the connection isn't private, because the certificate was made by the server itself. View the
   certificate in the browser, check that its SHA-256 fingerprint matches the one you copied, then continue.
3. Sign in as `admin` with the temporary password and choose your own.
4. Click your name at the top to add other people. To let them in from another network, see the next section.

## Everyday tasks

In the terminal (the **Step1Terminal** link):

| Command | What it does |
|---|---|
| `sudo ensemble status` | Is it running, when the next nightly sync starts, how full the disk is |
| `sudo ensemble sync` | Copy new data from Tenable now (the nightly one is set in Automation Station) |
| `sudo ensemble sync-full` | Copy everything again, not only what changed |
| `sudo ensemble compliance weekly` | Fetch compliance results too, with each weekly full sync. Also `nightly`, or `off` (the default) |
| `sudo ensemble copy` | Large servers: copy navi.db to the fast disk now |
| `sudo ensemble users reset admin` | Forgot the password |
| `sudo ensemble writes on` | Let the console tag assets and change ACR in Tenable. Off at first |
| `sudo ensemble update` | Get the newest version from GitHub |
| `sudo ensemble log` | The console's messages |

**Your IP address changed, or someone else needs access.** In **Outputs**, click the **Firewall** link → **Edit inbound
rules** → **Add rule** → Type **HTTPS**, Source **My IP** (or their address with `/32`) → **Save rules**. Don't open
it to `0.0.0.0/0`, and don't use CloudFormation's *Update stack* for this: that can replace the server and its data.

**Times** in the console are Phoenix time. For another zone, change `TZ=` in `/etc/ensemble.env` and run
`sudo ensemble restart`.

## Servers made before 3.47.584

`update` brings the new code, but not the newer server commands (`sync-full`, `compliance`, `copy`) or the new nightly sync. For those,
run this once in the server's terminal instead. It keeps your data, keys, accounts and settings, and moves the 2:00 sync into
Automation Station:

```
curl -fsSL https://raw.githubusercontent.com/packetchaos/ensemble/main/deploy/server/install.sh | sudo bash
```

## Pause or delete it

- **Pause:** EC2 → **Instances** → tick `ensemble` → **Instance state** → **Stop**. You then pay only for the disk and
  address, about $16 a month. **Start** brings it back at the same address, with your data.
- **Keep a copy:** EC2 → **Volumes** → tick the 150 GB one → **Actions** → **Create snapshot**. A snapshot holds your
  exposure data and your Tenable keys, so never share it. Snapshots aren't deleted with the stack.
- **Delete everything:** CloudFormation → tick `ensemble` → **Delete**. The server, its disk and all data on it are gone.
  Then delete the API keys in Tenable if you made them for this test.

## If something goes wrong

| What you see | What to do |
|---|---|
| The stack says **ROLLBACK** | Open its **Events** tab, find the first **CREATE_FAILED** and read the reason. Delete the stack before trying again |
| "not supported in your requested Availability Zone" | Create it again with **Zone** set to `1` |
| "not eligible for Free Tier" or a vCPU limit | Keep **Server size** at `small`, or move the account to the paid plan |
| The terminal says the instance isn't connected | Wait five minutes after CREATE_COMPLETE, then reload |
| The console page never loads | Your IP address probably changed: see above. Also check that the address starts with `https://` |
| The console is empty | The first sync isn't done, or the keys are wrong: `sudo ensemble sync-log`. Fix keys with `sudo ensemble keys`, then `sudo ensemble sync` |

## What this is not

It's a test setup: one server, no automatic backups, a self-signed certificate and access by IP address. For regular use
by a team, put it behind a load balancer with your own domain and certificate, or behind a VPN, and schedule disk
snapshots.
