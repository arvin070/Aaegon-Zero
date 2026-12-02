# AegisZero X: state

## Current status
Every phase is written. The user asked for a full check on 2026-11-30, despite the "do not
verify" rule in AGENTS.md. See "Verification" for the results. Migrations 0001 to 0008 were
not applied during development. The containers started on 2026-11-30 use the old foundation
images.

### Verification (2026-11-30)
Tested in the isolated demo, and in a throwaway copy with its own project name, ports and data:
- **Builds:** every image except the GPU one. TypeScript, lint and OPA policy checks pass. The
  models match migrations 0001 to 0008. Pyright still reports errors (69 at the last full run).
  The ones reviewed look like library or Pydantic typing limits. Nothing failed at runtime there.
- **Demo:** every scenario, the dashboard APIs, role limits, dry-run approval, emergency stop,
  reports, twin replay, decoys, live updates and every page, including on a phone. It used about
  1.1 GB of memory in total.
- **Failures:** containment is refused without OPA, but the emergency stop still works. Recovery
  workflows open and close. Incidents survive restarts.
- **Copy:** upgrade from the old foundation setup, backup, damaged and interrupted restores, wrong
  key, tampered audit log, audit reset, and the Neo4j copy of the graph. Also the real agent,
  a dry-run enforcer, real FTP and file decoys, and model training, approval, loading and rollback.
- **Firewall rules:** loaded, expired and removed in a separate network namespace.
- **Fixed:** migration 0007 stopped every new installation. Also fixed the chart legend order,
  the "IP" label, tags that broke on phones, an unused import, and ONNX Runtime's usage
  telemetry, which is now off.
- **Not tested:** enforce-mode containment on a device, the systemd installers and services, GPU,
  transformer models, XGBoost and GNN training (only the GNN import was checked), the other five
  decoy services, scheduled retraining, long or heavy use, and the user's own installation.
- **Isolation Forest:** it failed the approval check with two sets of made-up data, missing most
  or all of the test attacks, so it can't be turned on. Its scores match scikit-learn's. The
  autoencoder passed. Neither has been tested on enough real activity.

### Modules from the last phases
- Containment: `response/` (OPA policy, signed approvals, audit log, emergency stop),
  `response/enforcer/` (runs on the device, standard library only), `policies/response/`,
  `infra/aegis-enforcer.service`, `infra/enforcer.toml.example`, `infra/install-enforcer.sh`.
- Accounts and access: `backend/auth.py`, `backend/api/auth.py`, `backend/passwords.py`.
- `learning/`: feedback, drift, training data safeguards, scheduled retraining, approved
  promotion, recovery workflows and incident reports.
- Dashboard data: `backend/api/assets.py`, `GET /alerts/summary`, `GET /events/recent`.
- SOC dashboard: `frontend/` (React, TypeScript, Vite, Cytoscape.js, Recharts). See "Dashboard"
  below.
- Deployment: `aegis.sh`, `infra/compose.yaml`, `infra/compose.gpu.yaml`,
  `infra/python.Dockerfile`, and the API gateway in `infra/nginx.conf`.

- Demo: `demo/` (scenarios, simulator, settings and made-up infrastructure) and
  `infra/compose.demo.yaml`.
- Backup, restore and audit reset: `aegis.sh` and `response/manage.py`.
- `README.md`: setup and recovery instructions.

### Demo, backup and recovery
- `./aegis.sh demo start|run|create-user|status|logs|stop` uses the separate `aegiszero-demo`
  project, `secrets/demo/` and port 3100. Only its gateway is published or can reach the
  internet. `demo stop` deletes its data.
- `python -m demo [intrusion|decoy|ai|miner]` runs only in demo mode. Device events and AI checks
  use the normal APIs. Decoy activity uses `deception.interactions`, with no saved decoy. The
  simulated enforcers always report dry-run and never carry out a command. They use the demo's
  own master key.
- `./aegis.sh backup` stops everything except storage, so the database and audit position match.
  It also saves models, `.env` and `config/`, but not `secrets/`, Redis, Neo4j, `datasets/` or
  decoy files.
- `./aegis.sh restore FOLDER [--no-backup]` checks the files and master key first, and loads the
  database separately before replacing the current one. It then clears Redis, applies the
  migrations, ends all user sessions and turns on the emergency stop. Until it finishes,
  `backups/.restore-incomplete` blocks `start`, `recover` and `audit-reset`. Agent, application
  and operator tokens revoked after the backup work again and must be checked.
- `./aegis.sh audit-reset REASON` turns on the emergency stop and archives the log. It removes
  the old records only if the archive matches exactly. The new log's first record has the
  archive's SHA-256 and the old log's check result. Only `response.manage` may do this.
- The response service no longer replaces the saved audit position while the log is invalid.
  Before, the next write could hide that the newest records were missing.

### These replace older notes below
- **Start-up:** use `./aegis.sh`. The separate Python Dockerfiles are gone; all Python services
  use `infra/python.Dockerfile` with `EXTRAS` and `PACKAGES`.
- **Ports:** every operator and application API is at `http://127.0.0.1:3000/api/v1/...`. Only
  3000, 8000 (agents) and 8006 (enforcers) are published, plus optional Neo4j and decoys. Ports
  8001 to 8005 and 8007, PostgreSQL and Redis are internal. API docs are off by default, and
  the gateway does not serve them.
- **Networks:** most services use an internal network with no internet access. `frontend`,
  `backend`, `response` and Neo4j also use `edge`. OPA, the twin and the sensor have their own.
- **Secrets:** stored as files in `secrets/` (0700 folder) and mounted only where needed. `.env`
  has settings only. `AEGIS_SECRETS_MOUNT` is where containers read them. The twin no longer
  gets the Redis password. Never replace `response_master_key`: it signs commands, approvals
  and the audit log.
- **Roles:** "operator" below now means these permissions, checked by every service:
  - viewer: `view`
  - analyst: also `analyze` (feedback, simulations, proposals, reports and emergency stop)
  - responder: also `respond` (approve, reject and undo actions and decoys; audit log)
  - admin: also `admin` (promote models, retrain, clear the stop, replay dead letters)
  - operator API tokens, for scripts: the same as responder
  Use `ViewerCredential`, `AnalystCredential`, `ResponderCredential` or `AdminCredential`.
  Identify people with `credential.actor_id`, so two sessions never count as two people.
- **Models:** training and import commands never activate a model, and their `activate` commands
  and `train-anomaly` are gone. Only `learning.promotion` may call `ModelRegistry.activate`. It
  needs an administrator, the reviewed manifest hash and passed checks. Promote an older version
  to roll back. Active versions without a recorded approval are ignored.
- **Response actions:** only `suspend_process`, `restrict_session`, `block_address` and
  `isolate_host`, and all can be undone. Targets and limits are in `shared/response.py`.
  `ProcessPayload` now has `start_ticks` and `boot_id`. Update the backend before the agent,
  because the old backend rejects these fields.
- **Authorization:** simulated assets are allowed only in demo mode, and real ones only outside
  it.

### New interfaces
- `/api/v1/auth`: `login`, `me`, `logout`, `password`. Sessions last 8 hours.
- `/api/v1/system/info` (public), `/api/v1/assets`, `/api/v1/assets/{id}/resources`.
- `/api/v1/response`: `status`, `actions` (propose, then `approve` with its `action_hash`,
  `reject` or `rollback`), `emergency-stop`, `emergency-stop/clear`, `audit`, `audit/verify`.
- `/api/v1/enforcer/poll` (port 8006 only): messages signed with each device's own key.
- `/api/v1/learning`: `feedback`, `drift`, `training`, `models`, `promotions`.
- `/api/v1/recovery`: `services`, `workflows`, `replay-dead-letters`.
- `/api/v1/reports`: list, create (`/incidents/{id}`) and download as Markdown.

### Dashboard
- `frontend/src/pages/`: one file per page, loaded when first opened. `App.tsx` has the page
  list, menu, containment mode and emergency stop. Addresses look like `#/page/item`.
- Shared code: `api.ts` (`get`, `post`, `download`), `hooks.ts` (`usePoll`, `useAction`,
  `useRoute`, `link`), `session.tsx` (`useSession`, `can`), `live.tsx` (`useLive`), `ui.tsx`
  (including `useReason`, which asks for a reason before a change), `events.tsx`, `Review.tsx`,
  `charts.tsx` and `GraphCanvas.tsx`. Keep `types.ts` in step with the Python responses.
- The page only hides what a role can't do. The services enforce permissions.
- The violet striped edge (`simulated`, `SimulatedTag`) is only for simulated, dry-run and demo
  items, and always has a written label. Simulated chart lines are dashed. Predictions have
  their own label. Every chart and graph also has its data as text or a table.
- The gateway's security policy blocks inline scripts and outside files. Cytoscape's own styles
  may be blocked too, so `.graph` is sized in `styles.css`.
- `npm run build` doesn't check types, so a type error can't stop the gateway image from
  building. Use `npm run typecheck` for that.
- Limits: the live feed keeps 200 events and skips resource and heartbeat events. The detection
  type filter covers only the current page of alerts. `suspend_process` and `restrict_session`
  can't be proposed by hand, because they need an exact target from an alert. Simulation starts
  can be the internet or user access on one device; use the API for others.

### Containment and learning limits
- An action needs all of these: fixed limits, OPA, a signed approval, a valid audit log, both
  sides in enforce mode, and the device's policy in `/etc/aegiszero/enforcer.toml`. Both sides
  default to dry-run. Only recent alerts can lead to suggestions; predictions never do.
- Restrictions last up to 1 hour. They are undone when they expire, the enforcer stops or
  restarts, or contact is lost. Network rules also expire in the kernel. If the enforcer
  crashes while its settings are invalid, a paused process or frozen session can stay that way
  until the settings are fixed. `sudo touch /etc/aegiszero/enforcer.stop` is the local stop.
- Isolation needs `trusted_networks`. On the device that runs the platform, include Docker's
  networks, or it will lose contact and undo the isolation.
- The audit log can reveal tampering but cannot prevent it. Restoring an older database blocks
  new actions, because its newest audit records are missing. `./aegis.sh restore` avoids this
  by restoring the matching audit position. Otherwise, see `audit-reset` above.
- Scheduled retraining covers only the anomaly models. It needs 1,000 usable windows from 3 or
  more days, and skips the last 24 hours. A slow attack that was never detected can still
  affect training.
- Recovery workflows cannot restart containers. They give an `./aegis.sh recover` command.
- The GPU option covers only `ai-detection`, and needs the NVIDIA Container Toolkit.

## Implemented modules
- `shared/`: event contracts, core settings, JSON logging.
- `backend/`: FastAPI factory, PostgreSQL and Redis clients, request logging, health routes.
- `backend/pipeline/`: Redis Streams producer, normalization, consumers, retention and live
  broadcast. `backend/worker.py` runs the consumers and retention as a separate service.
- `backend/`: also token authentication, the admin CLI, ORM models and Alembic migrations
  (`backend/alembic.ini`). Compose runs `migrate` before `backend` and `worker`.
- `detection/`: features, rolling baselines, TOML rules, Isolation Forest, autoencoder, XGBoost
  classifier, risk scoring, model registry, dataset adapters, service and training commands.
- `detection/ai/`: checks for prompt injection, data leaks, phishing, URLs and code; agent action
  policy; automation tracking; optional ONNX transformers; combined verdicts; API and model
  commands. `detection/alerts.py` builds alerts for both engines.
- `deception/`: decoy catalog, lifecycle, risk-based placement, local files with inotify,
  OpenCanary config and log reading, events and alerts, controller and API.
- `infra/deception.Dockerfile`: image for `deception` (127.0.0.1:8005).
- `infra/sensor/`: `decoy-sensor` image with OpenCanary 0.9.10. It starts only with
  `--profile decoys`. `sensor.tac` loads six services; `supervisor.py` enforces the lease.
  `requirements.txt` is hash-locked, separate from `uv.lock`, and uses newer `simplejson`. It
  leaves out `ntlmlib`, `gitpython` and `redis`, which these services do not use.
- `twin/`: twin model, simulated defences, attack and decoy simulation, strategy search, telemetry
  sync, topology, snapshots, replay and API.
- `infra/twin.Dockerfile`: image for `twin`. It runs on an internal Docker network shared only
  with PostgreSQL and the web proxy, with no internet access or published ports.
- `prediction/`: infrastructure metadata, attack graph, top-K paths, asset reach simulation,
  stage sequences, next-stage baseline, optional temporal GNN, service, API and commands.
- `infra/prediction.Dockerfile`: image for `prediction` (127.0.0.1:8003) and the on-demand
  `prediction-trainer`, which adds CPU PyTorch. `config/infrastructure.toml` is mounted
  read-only.
- `intelligence/`: entity resolution, event extraction, NetworkX graph, MITRE mapping, risk
  propagation, alert correlation, attack chains, PostgreSQL storage, optional Neo4j copy and API.
- `infra/intelligence.Dockerfile`: image for `intelligence` (127.0.0.1:8002). `neo4j` is an
  optional Compose profile.
- `infra/ai.Dockerfile`: image for `ai-detection` (127.0.0.1:8001) and the on-demand `ai-models`
  service. `config/ai-policy.toml` is mounted read-only.
- `infra/detection.Dockerfile`: image for `detection` (models mounted read-only) and the
  on-demand `trainer` service. `datasets/` is mounted read-only and ignored by Git.
- `frontend/`: the dashboard (see above). It uses Vite 6 because local Node is 20.18.
- `infra/`: Compose stack (PostgreSQL, Redis, backend, frontend), Dockerfiles, nginx.
- `agent/`: resource, process, network, journal, file integrity and heartbeat collectors;
  SQLite offline buffer; batched sender with retry.
- `infra/`: also `aegis-agent.service`, `agent.env.example` and `install-agent.sh`, which
  installs to `/opt/aegiszero-agent` and `/etc/aegiszero`.

## Interfaces
- `shared.events.Event`: v1.0 envelope; `payload` is discriminated by `kind` (process, network,
  file, authentication, resource, system_log, heartbeat, detection, prediction, deception,
  response). `NetworkPayload` byte counts are now optional; `FilePayload` has mode, uid, gid
  and size.
- `shared.events.EventBatch`: request body, up to `MAX_BATCH_EVENTS` (500) events. The agent
  aims for `MAX_BATCH_BYTES` (512 KiB) of events, but a single larger event is sent alone.
- `shared.config.CoreSettings`: `AEGIS_*` settings; `is_authorized(asset_id)` denies by default.
- `shared.logs`: `configure_logging(service, level)`, `request_id_var`.
- `backend.config.BackendSettings`: extends `CoreSettings` with database and Redis settings.
- `backend.database`: `Base`, `Database`, `get_session` (callers commit).
- `backend.broker`: `create_redis`, `get_redis`.
- `GET /api/v1/health/live`, `GET /api/v1/health/ready` (503 if a dependency is down).
- `POST /api/v1/events` (agent token, `EventBatch` body up to 1 MiB): 202 means the whole batch
  is queued. 401/403 token, asset or scope problem; 408 slow body; 413/422 bad batch, which the
  agent splits, dropping a lone rejected event; 503 full queue or failed dependency. The agent
  retries everything except 413/422 with backoff.
- `WS /api/v1/events/ws` (operator): send `{"token": "..."}` within 5 seconds; receive
  `{"type": "ready"}`, then `{"type": "event", "data": NormalizedEvent}`. Best effort. Up to 20
  viewers; slow ones are disconnected. Tokens are rechecked every 60 seconds.
- `GET /api/v1/pipeline/metrics` (operator): status, queue depth, age, worker and counters.
- `backend.auth`: `AgentCredential`, `ApplicationCredential`, `OperatorCredential`, `authenticate`,
  `hash_token`. `backend.models`: `Role`, `Credential`, `EventRecord`, `DeadLetter`.
- `python -m backend.admin`: `enroll-agent`, `create-application` (IDs start with `app-`),
  `create-operator`, `list-credentials`, `revoke`,
  `replay-dead-letters`.
- `backend.pipeline.streams`: `QUEUE` holds unprocessed events, deleted once processed. `LIVE`
  holds about 5,000 `NormalizedEvent` JSON entries in the `event` field. It is trimmed
  and can miss events, so use it only for live views. Modules that need every event should
  follow detection and track progress in PostgreSQL.
- Alerts are `Event`s with `source=detection` and a `DetectionPayload` (category, confidence,
  risk score, explanations, evidence and techniques). They are stored in `events` and
  published to `LIVE`.
- `GET /api/v1/alerts` (operator): `asset_id`, `min_severity`, `limit`, and `before_time` with
  `before_id` for the next page.
- `backend.pipeline.records`: `to_row`, `from_record`. `backend.models`: also
  `EventRecord.analyzed_at`, `UNANALYZED` and `FeatureWindowRecord`.
- `shared.ai`: `ContentRequest`, `ActionRequest`, `Verdict` and related types. On port 8001, with
  an application token whose asset is in `AEGIS_AUTHORIZED_ASSETS`:
  - `POST /api/v1/ai/content`: check a prompt, retrieved content, tool output, model output,
    message or code, up to 32,768 characters.
  - `POST /api/v1/ai/actions`: check an agent's tool call before it runs.
  - Retry with the same `request_id`. Verdicts are advice that the application must enforce.
    Continue with an action only if both `authorization` and `recommendation` are `allowed` and
    `allow`. Treat errors as `review`, or as `block` for actions.
- AI alerts use `method=ai`, put `request_id` in `correlation_id`, and include `ai_scores`:
  `maliciousness`, `automation_likelihood` and `authorship`. None is calculated from another.
  Authorship never affects findings, alerts or recommendations.
- `detection.ai.policy`: deny-by-default `config/ai-policy.toml`, loaded at startup.
- `detection.ai.transformer`: tasks `prompt_injection`, `phishing` and `ai_authorship`, stored in
  the `ai/` folder of the model volume. `python -m detection.ai.manage`: `import`,
  `list-models`, `activate`.
- Graph API (operator, port 8002, read-only), using the in-memory window:
  - `GET /api/v1/graph/stats`
  - `GET /api/v1/graph/nodes`: `kind`, `asset_id`, `text`, `min_risk`, `limit`.
  - `GET /api/v1/graph/nodes/{id}`
  - `GET /api/v1/graph/nodes/{id}/neighborhood`: `depth`, `since`, `until`, `limit`.
  - `GET /api/v1/graph/path`: `source`, `target`, `since`, `until`, `max_hops`.
- Incident API (same port): `GET /api/v1/incidents` (`min_severity`, `asset_id`, `min_alerts`,
  `limit`, and `before_time` with `before_id`) and `GET /api/v1/incidents/{id}`, which includes
  the attack chain. Merged incident IDs return the incident they were merged into.
- `intelligence.model`: `NodeKind`, `Relation`, `Node`, `Edge`, `Delta`, `node_id`. IDs are
  deterministic. A new relation needs a weight in `intelligence.risk.WEIGHTS`; add it to
  `intelligence.graph.CAUSAL` only if an attack could move along it.
- `intelligence.graph.ThreatGraph`: `temporal_path`, `neighborhood`, `ancestors`, `owner`.
  `intelligence.risk.propagate`, `intelligence.correlation.link` and
  `intelligence.chains.reconstruct`.
- `intelligence.mitre`: a built-in subset. Add each new technique that a detection uses.
- `backend.models`: also `GraphNodeRecord`, `GraphEdgeRecord`, `IncidentRecord`,
  `IncidentAlertRecord`, `EventRecord.graphed_at`, `UNGRAPHED` and `GRAPH_REVISION`.
  `backend.pipeline.retention.delete_in_batches` is shared.
- Prediction API (operator, port 8003, read-only), under `/api/v1/predictions`: `/status`,
  `/incidents`, `/incidents/{id}`, `/assets` (`min_risk`), `/paths` (`k` up to 20, `target`) and
  `/graph`.
- Predictions are `Event`s with `source=prediction` and a `PredictionPayload`, saved in `events`
  and published to `LIVE`. `target` is `next_stage` (probability of at least 0.3, with the
  incident ID in `correlation_id`) or `asset_risk` (risk of at least 40, where `probability` is
  the chance of user access or higher). They must never trigger a response by themselves.
- `prediction.infrastructure.Infrastructure`: validated metadata for assets, services,
  vulnerabilities, reachability and identities. The digital twin should reuse it.
- `prediction.attack_graph`: `State` (asset and access level), `Step`, `build_attack_graph`.
  `prediction.paths`: `top_paths`, `asset_reach`. `prediction.evidence.find_starts`.
- `prediction.sequences`: `StageSequence`, `transitions`, `OUTCOMES` (MITRE tactics and `none`).
  Change `prediction.gnn.FORMAT_VERSION` if the GNN's inputs or calculation change, and keep
  `gnn.py` and `gnn_train.py` the same. GNNs are stored in the model volume's `prediction/`
  folder.
- `python -m prediction.manage`: `check-metadata`, `evaluate`, `train-gnn`, `list-models`,
  `activate`.
- `backend.pipeline.publish`: `save_events` and `publish_events`, for any event the platform
  creates. They replace the versions that were in `detection.alerts`.
- Twin API (operator, through the web proxy on port 3000), under `/api/v1/twin`:
  - `GET /state`, `GET /topology`, and `GET /health` (no token needed).
  - `POST /snapshots` (`label`), `GET /snapshots` (`limit`), `GET /snapshots/{id}`.
  - `POST /simulations` (`SimulationRequest`), `GET /simulations` (`limit`),
    `GET /simulations/{id}`, `POST /simulations/{id}/replay`.
- `twin.model.TwinModel`: immutable state. `twin.model.content_hash` checks saved data.
- `twin.actions`: `Action` types `restrict_connection`, `isolate_asset`, `revoke_access`,
  `require_mfa`, `remove_session`, `patch_vulnerability`, `disable_service` and `place_decoy`;
  `check_action`, `apply_actions` (changes a copy) and `estimate_disruption`. These are separate
  from `shared.events.ResponseAction` and must never be executed directly.
- `twin.schemas`: `Scenario`, `Strategy`, `GenerateOptions`, `SimulationResult`.
  `twin.strategies.StrategyPlanner(model, request).run()` does no I/O, and response planning can
  reuse it. Strategies always have `requires_approval=true`.
- Change `twin.ENGINE_VERSION` whenever the same inputs could give different results.
- `prediction.attack_graph.Step` now also has `endpoint`, `vulnerability` and `identity`.
- `backend.models`: also `TwinSnapshotRecord` and `TwinSimulationRecord`.
- Deception API (operator, port 8005), under `/api/v1/decoys`: `GET /status`,
  `GET /recommendations`, `GET` and `POST` on the collection, `POST /retire-all`, `GET /{id}`,
  `GET /{id}/history`, `GET /{id}/file` (manual files only), and `POST /{id}/approve`,
  `/reject`, `/retire`, `/confirm-placement` and `/confirm-removal`.
- `shared.events.DeceptionPayload`: `source=deception`. The event's `asset_id` is where the
  interaction happened; `placed_on` is where the decoy was placed. `DecoyInteraction` lists the
  types. It never includes submitted content.
- Decoy alerts are `rule:DECOY-1xx` (services) or `rule:DECOY-2xx` (files). Keep this difference:
  `prediction.evidence` ignores 1xx alerts, because they are evidence about the visitor, not the
  device hosting the decoy.
- `deception.lifecycle`: `Status`, `set_status` (always records history), `propose`, `approve`
  and `retire`. Only `approve` can lead to deployment, so never skip it.
- `deception.sensor`: `write_config` (also renews the lease), `read_status`, `SensorLog`. The
  container ports, config hash and paths must match `infra/sensor/supervisor.py`, and the ports
  must match `infra/compose.yaml`. Never give the sensor `env_file` or another network.
- Graph: new `NodeKind.DECOY`, `Relation.INTERACTED_WITH` (IP to decoy) and `Relation.PLACED_ON`
  (decoy to device). `UNGRAPHED` now includes deception events.
- `backend.models`: also `DecoyRecord` and `DecoyHistoryRecord`.
- `detection.risk.combine`, `backend.errors.install_error_handlers` and
  `backend.api.body.read_body` are shared helpers.
- `detection.features`: `FEATURES`, `NETWORK_FEATURES`, `FeatureWindow`, `NetworkWindow`. Change
  `FEATURE_VERSION` whenever a feature changes; older windows and models are then ignored.
- `detection.risk`: `Signal` and `assess`. New window detectors return a `Signal` and need a
  `RELIABILITY` entry. Risk is 100 x impact x confidence: 20 low, 40 medium, 65 high, 85
  critical.
- `detection/rules.toml`: rules as data, without regular expressions. Update `version` on change.
- `detection.models.registry.ModelRegistry`: `publish`, `activate` (also rolls back), `verify`.
  Models are `.npz` (no pickle) or XGBoost JSON, with SHA-256 manifests. The service checks for
  newly activated versions every 60 seconds.
- `python -m detection.manage`: `train-anomaly`, `train-classifier`, `list-models`, `activate`.
- `shared.events.NormalizedEvent`: use `event_time` for analysis. It is `occurred_at`, or
  `received_at` if the device clock was more than 5 minutes ahead.
- `agent.identity.device_asset_id()`: `host-` plus a keyed hash of `/etc/machine-id`. Print it
  with `python -m agent identity`.
- `agent.collectors.base`: `Collector`, `Collection`, `Observation`, `clean`. Register new
  collectors in `agent.runner.run`.
- `agent.buffer.EventBuffer`: saves events and collector state in one transaction. When full,
  it drops the oldest events and reports the count in heartbeats.
- Python dependencies: root `pyproject.toml`, one extra per deployable component.

## Not yet enforced
- The agent and ingestion both enforce `is_authorized`. `containment_mode` has no callers;
  response executors must check both.
- `ResponsePayload` checks only that `approval_id` is present. Executors must verify it
  against an approval store, which does not exist yet.
- There are only agent, application and operator tokens: no user accounts, login, finer-grained roles or
  audit log. There is no TLS, so keep published ports on loopback.
- There is no approval store, so AI tools that need approval always return
  `approval_required` and cannot be approved yet.
- AI applications have no request rate limit, only shared limits on simultaneous work.
- No per-agent rate limit: one enrolled agent can fill the shared queue.

## Pipeline guarantees
- Accepted events are synced to the Redis append-only file before the 202 response. Consumers
  acknowledge them only after the PostgreSQL commit, so events can be processed twice but are
  stored once, by (`asset_id`, `event_id`), while the first copy is retained.
- Outages are retried without limit. Events that fail validation, that the database rejects, or
  that are delivered more than 10 times go to `dead_letters`.
- Backpressure: 503 once the queue would exceed `AEGIS_PIPELINE_MAX_QUEUE` (20,000) or Redis
  reaches 256 MB. If Redis is full, saved events may never reach `LIVE`; counters may be low.
- Ingestion needs PostgreSQL to check tokens, so agents buffer during a database outage.
- Retention runs at worker startup and hourly, using `received_at` (30 days by default).

## Detection behaviour and limits
- `detection` must run as one copy. Each batch saves alerts and feature windows, and marks its
  events analyzed, in one transaction. Alert IDs are deterministic. After a restart, it replays
  up to 30 minutes of events (50,000 at most) to rebuild rule counts and open windows.
  Behavioural alert cooldowns are not restored.
- Rules work immediately. Baselines need 120 one-minute windows per asset. Isolation Forest and
  the autoencoder need 1,000 windows and `train-anomaly`; one model covers all assets.
- The classifier uses connection patterns that live data and datasets share, not bytes, packets
  or durations. Live agent data still differs: it is sampled, and misses failed connections and
  most UDP. Dataset results do not predict live accuracy, so validate on live data before
  trusting it. It needs at least 5 connections in a window and a threat score of 0.8.
- Datasets are split by 10-minute block, but both splits still come from the same captures.
- Confidence is evidence strength, not a calibrated probability. Detector weights, impacts and
  rule thresholds are hand-set and have not been tuned.
- Baselines include unusual windows, so slow changes by an attacker can become normal. Model
  training skips windows with a risk of 40 or more, but undetected attacks can still be included.
- A device or agent restart reports every open connection at once, which can look unusual.
- Rules that need program paths rarely match other users' processes, because the agent cannot
  read those paths. Name-based rules are easy to evade by renaming a program.
- There is no alert triage or suppression, detection metrics, or way to mark false positives.

## AI detection behaviour and limits
- `ai-detection` must run as one copy. A restart clears automation history and action limits.
- Submitted text is not stored or logged, code is never run and URLs are never opened. Alerts
  contain rule details and estimated site names, but not matching text. Actor IDs must not be
  personal data.
- Only submitted content and reported actions are checked. An application can skip checks or
  leave out resources, and the platform cannot stop it. Path checks do not resolve symbolic
  links, and URL checks do not cover redirects or DNS.
- Rules work without models. Most phrase rules are in English. They miss new or reworded attacks
  and can flag security discussions. `allow` does not mean safe. Strengths are hand-set.
- URL checks have no reputation feeds or public suffix list, so site names are estimates.
  Static analysis parses only Python; other languages use a few patterns.
- If analysis hits a limit or an active model fails, `complete` is false and the recommendation
  is at least `review`. A model that was never installed is `unavailable`, which does not.
- A model is activated automatically only if it passes on held-out data: recall of at least 0.7
  and at most 5% false positives; for authorship, at least 85% coverage and at most 5% of human
  text called likely AI. `activate` can override this. Results apply only to similar content.
- Authorship needs an installed model and 100 words. It targets 90% coverage and says
  `inconclusive` when unclear. Do not use it to make decisions about people.
- Automation needs an actor ID and 8 requests in 10 minutes. An alert also needs a score of 0.7
  and either 3 harmful requests or 5 denied actions.

## Graph behaviour and limits
- `intelligence` must run as one copy. Each batch saves graph changes and incidents, and marks
  its events graphed, in one transaction. After a failure, the graph is reloaded from
  PostgreSQL, and graph queries return 503 until it is ready.
- It needs `detection` running, because agent events are graphed only after they are analyzed.
- PostgreSQL keeps the graph and incidents for 30 days by default. NetworkX holds the last 24
  hours, up to 200,000 edges. Older chains can be missing paths; see `graph_complete`.
- Edges combine activity by hour. Times come from device clocks, limited to the receive time.
  Paths follow time order, but that does not prove cause.
- Users, files and programs are separate for each device. A program name is never matched to a
  path. Files are not matched by hash.
- Public addresses are shared between devices. Private ones are separate unless they are in
  `AEGIS_SHARED_NETWORKS`, which is needed to link devices by private address. An address with
  more than one possible owner is not matched to a device.
- A PID is matched to a process by time and reboot. Processes that started before the agent,
  or that were never recorded, cannot be matched. Most connections have no PID.
- Only rule evidence can link alerts by a shared process, file, address or user. Other evidence
  is context only. Root accounts and addresses with more than 20 neighbours do not link alerts.
- An alert joins an incident at a link score of 0.5; merging incidents needs 0.8. Merges cannot
  be undone. An incident takes no more alerts after 500.
- Link weights, incident points and risk propagation weights are hand-set. Propagated risk
  shows what to check first, not what is compromised. It halves every 24 hours and covers 3 hops.
- MITRE mapping is a static subset. ATLAS techniques are placed under the closest tactic here.
- Neo4j is a one-way copy that can lag. It never affects the main graph, is not used by the
  APIs, and does not include incidents. If PostgreSQL is reset, Neo4j can keep old data.
- Incidents cannot be assigned, closed or edited, and are not sent to the live feed. No
  external threat intelligence feeds are used.

## Prediction behaviour and limits
- Nothing is scanned, tested or contacted. Only authorized assets are used, and one unauthorized
  asset in the metadata stops the service from starting. Incidents that include an unauthorized
  asset are ignored. Metadata changes need a restart.
- Paths depend on hand-entered metadata. A missing path does not mean an asset is safe. After 30
  days without a review, ranges get wider and confidence drops.
- Observed connections add reachability only between listed assets, only to listed services,
  and only if the address clearly belonged to one device. For private addresses, that needs
  `AEGIS_SHARED_NETWORKS`.
- Paths start from the internet, if anything is listed as reachable from it, or from active
  alerts. Step likelihoods, alert weights, impacts and the 0.3 internet threat are hand-set.
  EPSS covers exploitation anywhere, not success against this system.
- Path risk is 100 x likelihood x impact. Multiplying likelihoods and the 2,000-run simulation
  both assume independent steps. Low and high values are sensitivity ranges, not statistical
  confidence intervals. Attack paths have no time limit.
- The path search checks up to 500 candidates with at most 10 steps; `complete` is false if it
  hits the candidate limit or the graph was cut to 5,000 steps.
- The baseline starts from a fixed attack order and learns from all stored incidents each time
  it runs. Active incidents never count as having no next stage. Links and stages may be wrong,
  so this is not trained on confirmed attacks.
- Stage ranges (5% to 95%) cover limited transition data only, not timing, metadata or model
  errors. Confidence is the amount of support, not accuracy. Live predictions are not checked
  against what happens next.
- The GNN needs 200 incidents with stage data. It is activated automatically only if blending it
  with the baseline lowers log loss by at least 2% on newer incidents, with at least 50 test
  transitions. `activate` can override this. If it fails, the baseline is used.
- Results update every 60 seconds. If an update fails, the last results stay available; check
  `generated_at`.

## Twin behaviour and limits
- The twin has no code to run exploits, contact assets or apply defences. Attack steps are only
  probabilities and delays. It syncs in read-only transactions and writes only to its own two
  tables, but uses the main database account. Code, not database permissions, limits its writes.
- The twin, like the other Python services, gets every value in `.env` as an environment
  variable.
- It needs `config/infrastructure.toml`. Metadata changes need a restart. Unlisted assets,
  services and accounts are not modelled. Snapshots with an asset that is no longer authorized
  cannot be opened, used or replayed, but their saved data stays until it expires.
- It syncs every 60 seconds. New snapshots are refused if the last sync is more than 5 minutes
  old, or 3 sync intervals if that is longer. An asset is monitored if it sent a heartbeat in
  the last 5 minutes.
- Step delays average 4 hours (exploit), 2 (privilege escalation) and 1 (credential use).
  Detection is 35% for each newly reached monitored asset, or 5% if unmonitored, after 1 hour on
  average. Decoy contact is 50% (credential) or 40% (service), after 2 hours on average. By
  default, response takes 4 hours and works 80% of the time, stopping the attacker everywhere.
  These values, disruption scores and impacts are hand-set.
- Starting access does not trigger normal detection, but can lead to decoy contact. Steps and
  detections are treated as independent. Attackers do not adapt to defences or recognize decoys.
- Blocking steps can also prevent detections, so a defence can sometimes increase risk.
- Isolation blocks network connections but not local steps, and does not remove existing
  access. Patching affects only the listed vulnerability. Decoys only affect detection.
- Every strategy is compared with no change using the same draws. Generated strategies are
  checked with new ones. `recommended` needs a positive score and a risk reduction above 2
  standard errors at low, middle and high likelihoods. This does not validate the assumptions.
- Ranges cover step and start likelihoods only. Disruption ranges are +/-40% assumptions.
- Generation uses up to 20 paths, 30 candidate actions, 5 combinations kept per round and 3
  actions. It can miss the best strategy, especially if an action only helps when combined.
  Work limits never use time. `complete` covers only these limits, not the whole strategy space.
- Replay checks the saved hashes and uses the same snapshot, seed and request. Results can differ
  if the engine, NumPy or processor type changes. Hashes do not protect against someone who can
  also change them.
- Only one simulation runs at a time. If a client disconnects, the calculation may finish without
  its result being saved. Snapshots and their simulations are deleted 30 days after the snapshot
  was created.

## Deception behaviour and limits
- Dry-run is the default. Enforce mode needs an authorized `AEGIS_DECEPTION_ASSET_ID`. Every
  decoy needs separate approval in both modes. The same operator can propose and approve one.
- The controller does not use Docker and shares no network with the sensor. It writes config to
  one volume and has read-only access to the sensor's log and status volume. Sensor data is
  untrusted.
- Docker publishes all six ports while the sensor container is running, even in dry-run or when
  no service is active. They accept only local connections by default.
- The sensor has no secrets, runs as a non-root user with no capabilities and a read-only
  filesystem, and is limited to 256 MB, half a CPU and 64 processes. Its outbound traffic is
  restricted but not fully firewalled: it may still reach this machine, and some traffic may
  leave it. Add firewall rules before letting other devices connect.
- Decoy usernames are random, contain 48 random bits and must never be created on a real system.
  Passwords are random. The database and decoy files contain these synthetic credentials.
- Submitted passwords, commands and other content are not saved by the controller. OpenCanary's
  log may hold them in memory (up to about 4 MB) until it rotates or every container using its
  volume stops. Its console output is discarded. Redis command text is never logged.
- A decoy account is recognized only by username, only on a decoy service, and only until its
  record is deleted (90 days after the decoy closes). It does not show who read the file.
- Service decoys run only on the sensor's device, one for each of six types. File decoys there
  are placed automatically, with up to 20 open in total. On other authorized devices, a person
  must place and remove them, and only use of the account is detected.
- inotify shows that a local file was used, but not by whom, and can have false positives. It
  misses anything that happens while the controller is stopped.
- Placement uses up to 20 attack paths, active alerts and 7 days of decoy activity. Every 10
  minutes, it proposes decoys that score at least 20 if fewer than 5 proposals are waiting, and
  they are rejected after 24 hours without approval. Scores are hand-set.
- Approved decoys expire after 72 hours by default, and files expire no later than the service
  they use. Retiring a service early does not retire its files. Cleanup deletes only unchanged
  files; changed ones are kept, marked `failed` and need review. If the controller, or its
  database access, stops, the sensor's lease ends and services stop within about a minute. Local
  files stay until the controller is working again. Manual files always need a person to remove
  them.
- Repeated events are combined for 1 minute and alerts for 10. At most 300 events are stored a
  minute, with use of decoy accounts kept first; `events_dropped` counts the rest. Very heavy
  traffic can also rotate the log before it is read, which is logged as `sensor_log_gap`.
- Local connections, and some Docker setups, show Docker's address instead of the visitor's.
  Authorized scans also create alerts. Source addresses are leads, not proof of identity.

## Agent privacy and coverage
- Never collected: command lines, environments, packet contents, file contents, typed
  usernames that aren't real accounts, or service log text. Kernel log text is withheld if
  it's an audit record or looks sensitive; this filter is best effort.
- Processes and connections that start and end between polls are missed. Byte counts aren't
  measured, and unconnected UDP isn't covered.
- Without CAP_SYS_PTRACE (deliberately not granted), other users' processes show a name
  instead of a path, and their connections have no PID.
- File monitoring covers up to 5,000 entries and hashes readable files up to 32 MiB. Other
  entries use metadata only, and `ProtectHome` hides home directories. Hashes use SHA-256.

## Next steps
1. Start the main platform, then install the agent and enforcer, keeping both in dry-run.
2. Collect at least 3 days of activity, older than 24 hours. Then review new models before
   approving any. Check whether Isolation Forest is useful on real activity.
3. Test enforce mode only on a device that is safe to disrupt.
