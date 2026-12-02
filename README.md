# AegisZero X

A self-hosted security platform that detects threats, predicts attack paths, and contains
threats only after approval. Use it only on systems you are authorized to monitor.

Tested on 2026-11-30 with the demo and a throwaway copy; see "Verification" in `STATE.md` for
what was not tested. Containment is in dry-run mode by default.

## Requirements
Docker with Compose 2.24.4 or newer, and OpenSSL. Your account must be able to use Docker.
The agent also needs `uv` and systemd. The enforcer needs Python 3 and systemd.

Run every command below from the project folder.

## Start
```bash
./aegis.sh init
./aegis.sh start
./aegis.sh create-user YOUR_NAME admin
```
Open http://127.0.0.1:3000. With 12 GB of RAM, use `./aegis.sh start --lite` if memory is
low: it leaves out AI detection, the twin and deception. The GPU is optional (`--gpu`, which
needs the NVIDIA Container Toolkit). Stop with `./aegis.sh stop`, which keeps your data.

## Try the demo
```bash
./aegis.sh demo start
./aegis.sh demo create-user YOUR_NAME admin
./aegis.sh demo run intrusion
```
Open http://127.0.0.1:3100. Stop the main platform first if memory is low, or add `--lite`
(the `ai` scenario then can't run). The scenarios are `intrusion`, `decoy`, `ai` and `miner`.
They also run by themselves, starting after about a minute and repeating roughly every 35
minutes. Repeating one within 10 minutes may not create new alerts.

The demo only creates event records: nothing is attacked. It has its own database, keys and
networks, always uses dry-run, and labels its devices "Simulated". Decoy activity is made up,
so it doesn't match an entry in the decoy list. `./aegis.sh demo stop` deletes its data.

## Monitor this device
1. Run `./infra/install-agent.sh`. It shows the device's asset ID.
2. Add the asset ID to `AEGIS_AUTHORIZED_ASSETS` in `.env` and `/etc/aegiszero/agent.env`,
   then run `./aegis.sh start` again with your usual options.
3. Enroll the device, replacing `ASSET_ID`, then start the agent:
   ```bash
   sudo cat /etc/aegiszero/agent-token | docker compose --env-file .env -f infra/compose.yaml exec -T backend python -m backend.admin enroll-agent ASSET_ID
   sudo systemctl enable --now aegis-agent
   ```
4. For predictions and the twin, describe your systems in `config/infrastructure.toml`, then
   run `./aegis.sh recover SERVICE` for `prediction`, `response`, `twin` and `deception`.
   Skip `twin` and `deception` if you use `--lite`.

For containment, run `./infra/install-enforcer.sh`, review `/etc/aegiszero/enforcer.toml`,
then run `sudo systemctl enable --now aegis-enforcer`. Keep dry-run on until you have reviewed
its results. Real actions need enforce mode on both the platform and the device, plus approval.

## Back up and restore
```bash
./aegis.sh backup
./aegis.sh restore backups/FOLDER
```
- A backup has the database, audit position, models, `.env` and `config/`. Services stop
  briefly. Queued events, Neo4j, `datasets/` and decoy files are not included. Neo4j is only
  a copy of the graph.
- Backups are not encrypted and contain private security data. `secrets/` is **not** included:
  keep a copy of it somewhere secure, apart from the backups. Without it, you can't restore.
- On a new computer, copy `secrets/` and `.env` here, then run `./aegis.sh init` and
  `./aegis.sh restore FOLDER --no-backup`.
- Restore replaces all saved data and clears queued events. It first backs up the current
  data, unless you add `--no-backup`. It doesn't change `.env` or `config/`.
- Afterwards, everyone is signed out and the emergency stop is on. Tokens revoked after the
  backup work again, and old accounts, passwords and roles return, so check them before an
  admin clears the stop.
- If a restore fails, the platform won't start until one succeeds. Run it again, adding
  `--no-backup` if needed.

## If the audit log is invalid
Containment stays blocked. **Find out why first: this can mean someone changed the records.**
If you have a good backup, restoring it may be better. To archive the log and start a new one:
```bash
./aegis.sh audit-reset "What happened and why this is safe"
```
The old log is saved in `backups/`, and its fingerprint becomes part of the new log. Nothing is
removed unless the saved copy matches exactly. The emergency stop stays on until an admin
clears it. This doesn't replace lost secrets.

## Fix problems
```bash
./aegis.sh status
./aegis.sh logs SERVICE
./aegis.sh recover SERVICE
```
If the dashboard doesn't open, start with `./aegis.sh logs frontend`. See `STATE.md` for how
everything works and its limits.
