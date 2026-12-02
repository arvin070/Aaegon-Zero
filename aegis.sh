#!/usr/bin/env bash
# Sets up, starts, stops and recovers AegisZero X. Run it as your normal user.
set -euo pipefail
caller=$PWD
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"

usage() {
    cat <<'TEXT'
Usage: ./aegis.sh COMMAND
  init                     Create .env and secrets. Keeps existing passwords.
  start [OPTIONS]          Build and start. Options: --lite (no AI detection, twin or
                           deception), --decoys, --neo4j, --gpu
  stop                     Stop everything. Saved data is kept.
  status                   Show every service.
  logs SERVICE             Follow a service's logs.
  recover SERVICE          Replace one service's container. Saved data is kept.
  create-user NAME ROLE    Roles: viewer, analyst, responder, admin

  backup                   Save the database, audit position, models and settings in
                           backups/. Services stop briefly. Back up secrets/ separately.
  restore FOLDER [--no-backup]
                           Replace all saved data. Backs up the current data first.
  audit-reset REASON       Archive the audit log and start a new one.

  demo start [--lite]      Start the isolated demo, which has only made-up data.
  demo run SCENARIO        Run intrusion, decoy, ai or miner now.
  demo create-user NAME ROLE
  demo status
  demo logs SERVICE
  demo stop                Stop the demo and delete its data.
TEXT
    exit 64
}

project=aegiszero-x
env_file=.env
secrets_dir=secrets
files=(-f infra/compose.yaml)
# "start" refuses to run while this file exists.
restoring=backups/.restore-incomplete

compose() {
    docker compose -p "$project" --env-file "$env_file" "${files[@]}" "$@"
}

fail() {
    echo "$1" >&2
    exit 1
}

# Print a value from .env, without any quotes around it.
old_value() {
    sed -n "s/^$1=//p" "$env_file" | tail -n 1 | sed -e "s/^['\"]//" -e "s/['\"]\$//"
}

# Containers use different user IDs, so each file is readable. The folder itself can
# be opened only by you.
save_secret() {
    printf '%s\n' "$2" >"$secrets_dir/.new"
    chmod 0444 "$secrets_dir/.new"
    mv -f -- "$secrets_dir/.new" "$secrets_dir/$1"
}

# Use the saved secret, then the old value in .env, then a new random value. Never
# create a new password for storage that already exists.
ensure_password() {
    local name=$1 key=$2 volume=$3 value
    [[ -s secrets/$name ]] && return
    value=$(old_value "$key")
    if [[ -z $value ]]; then
        if docker volume inspect "aegiszero-x_$volume" >/dev/null 2>&1; then
            fail "Saved data exists in $volume, but its password is missing. Put the
original password in secrets/$name, then try again."
        fi
        value=$(openssl rand -hex 24)
    fi
    save_secret "$name" "$value"
}

init() {
    umask 077
    docker info >/dev/null 2>&1 || fail "Docker is not running, or you cannot use it."
    mkdir -p secrets
    chmod 0700 secrets
    [[ -e .env ]] || cp -- .env.example .env

    ensure_password aegis_db_password AEGIS_DB_PASSWORD postgres_data
    ensure_password aegis_redis_password AEGIS_REDIS_PASSWORD redis_data
    ensure_password aegis_neo4j_password AEGIS_NEO4J_PASSWORD neo4j_data
    save_secret redis_auth "requirepass $(<secrets/aegis_redis_password)"
    save_secret neo4j_auth "neo4j/$(<secrets/aegis_neo4j_password)"
    if [[ ! -s secrets/response_master_key ]]; then
        # A new key cannot verify the existing audit log or control installed enforcers.
        if docker volume inspect aegiszero-x_audit_anchor >/dev/null 2>&1; then
            fail "An audit log exists, but its key is missing. Restore
secrets/response_master_key from a backup, then try again."
        fi
        save_secret response_master_key "$(openssl rand -hex 32)"
    fi

    # Every password is now in secrets/, so remove the copies from .env.
    sed -i -E '/^AEGIS_(DB|REDIS|NEO4J)_PASSWORD=/d' .env
    echo "Ready. Back up secrets/ somewhere safe: saved data cannot be opened without it."
}

# Older versions used a network with internet access, which must be replaced.
replace_old_network() {
    local network
    network=$(docker network inspect aegiszero-x_default -f '{{.Internal}}' 2>/dev/null || true)
    if [[ $network == false ]]; then
        echo "Replacing the old network. Saved data is kept."
        compose --profile '*' down --remove-orphans
    fi
}

start() {
    local profiles=(--profile full) option
    for option in "$@"; do
        case $option in
            --lite) profiles=("${profiles[@]:2}") && export AEGIS_OPTIONAL_SERVICES=false ;;
            --decoys) profiles+=(--profile decoys) ;;
            --neo4j) profiles+=(--profile neo4j) ;;
            --gpu) files+=(-f infra/compose.gpu.yaml) ;;
            *) usage ;;
        esac
    done
    [[ -s secrets/response_master_key ]] || fail "Run ./aegis.sh init first."

    [[ ! -e $restoring ]] || fail "A restore did not finish. Run it again first."

    replace_old_network
    if [[ ${AEGIS_OPTIONAL_SERVICES:-true} == false ]]; then
        compose --profile full stop ai-detection twin deception
    fi
    compose "${profiles[@]}" up -d --build --remove-orphans
    echo "Started. Open http://127.0.0.1:$(port)"
}

port() {
    local value
    value=$(old_value AEGIS_PORT)
    echo "${value:-3000}"
}

# Backup, restore and audit reset

paused=()

# Stop one service, or everything except storage, and remember what was running.
pause_services() {
    local id service
    while read -r id service; do
        [[ $service == postgres || $service == redis ]] && continue
        [[ -z ${1:-} || $service == "$1" ]] && paused+=("$id")
    done < <(docker ps --filter "label=com.docker.compose.project=$project" \
        --format '{{.ID}} {{.Label "com.docker.compose.service"}}')
    if ((${#paused[@]})); then
        docker stop "${paused[@]}" >/dev/null
    fi
}

resume_services() {
    if ((${#paused[@]})); then
        docker start "${paused[@]}" >/dev/null
    fi
    paused=()
}

# Run tar or a short script on a volume, without network access.
with_volume() {
    local volume=$1 access=$2
    shift 2
    docker run --rm -i --network none -v "${project}_$volume:/data:$access" \
        --entrypoint sh postgres:17-alpine -ec "$1"
}

manage_response() {
    # Build separately first, so build messages never mix with exported records.
    compose run --rm --no-deps -T response python -m response.manage "$@" </dev/null
}

confirm() {
    local answer=""
    read -r -p "$2 Type $1 to continue: " answer || true
    [[ $answer == "$1" ]] || fail "Cancelled. Nothing was changed."
}

backup() {
    local folder draft volume
    umask 077
    [[ -s secrets/response_master_key ]] || fail "Run ./aegis.sh init first."
    compose exec -T postgres true </dev/null 2>/dev/null ||
        fail "PostgreSQL is not running, so nothing was backed up."
    for volume in audit_anchor models; do
        docker volume inspect "${project}_$volume" >/dev/null 2>&1 ||
            fail "The $volume data is missing, so nothing was backed up."
    done
    folder=backups/$(date -u +%Y%m%dT%H%M%SZ)
    draft=$folder.partial
    mkdir -p backups
    mkdir "$draft"

    # The database and audit position must match, so nothing can write to them now.
    trap resume_services EXIT
    echo "Stopping services for the backup."
    pause_services
    compose exec -T postgres sh -ec \
        'exec pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc' \
        </dev/null >"$draft/database.dump"
    for volume in audit_anchor models; do
        with_volume "$volume" ro 'exec tar -C /data -czf - .' \
            </dev/null >"$draft/$volume.tar.gz"
    done
    cp -- .env "$draft/settings.env"
    cp -r -- config "$draft/config"
    # Shows which key this backup needs, without saving the key.
    sha256sum <secrets/response_master_key >"$draft/key.sha256"
    (cd -- "$draft" && find . -type f ! -name SHA256SUMS -exec sha256sum {} + >SHA256SUMS)
    mv -- "$draft" "$folder"
    resume_services
    trap - EXIT
    echo "Saved $PWD/$folder"
    echo "It contains private security data. Keep a copy elsewhere, apart from secrets/."
}

restore() {
    local source file save_first=true volume
    umask 077
    [[ $# -ge 1 && $# -le 2 ]] || usage
    if [[ $# -eq 2 ]]; then
        [[ $2 == --no-backup ]] || usage
        save_first=false
    fi
    source=$(cd -- "$caller" && realpath -e -- "$1") || fail "That folder does not exist."

    # Check everything before changing anything.
    for file in database.dump audit_anchor.tar.gz models.tar.gz key.sha256; do
        grep -Eq "^[0-9a-f]{64}  \./$file\$" "$source/SHA256SUMS" ||
            fail "The backup is incomplete: $file is missing."
    done
    (cd -- "$source" && sha256sum --check --strict --quiet SHA256SUMS) ||
        fail "The backup is damaged."
    [[ -s secrets/response_master_key ]] ||
        fail "Copy the secrets/ folder for this backup here, then run ./aegis.sh init."
    [[ $(sha256sum <secrets/response_master_key) == "$(<"$source/key.sha256")" ]] ||
        fail "This backup needs a different secrets/response_master_key."
    confirm restore "This replaces ALL saved data, including the audit log, with $source."

    if $save_first; then
        echo "Backing up the current data. If it is too damaged, use --no-backup."
        backup
    fi
    mkdir -p backups
    : >"$restoring"
    replace_old_network
    pause_services
    # Creates the storage for a new installation.
    compose create --build response learning
    compose up -d --wait postgres redis

    # Load into a separate database first, so a bad file cannot damage the current one.
    compose exec -T postgres sh -ec '
        dropdb -U "$POSTGRES_USER" --maintenance-db=postgres --if-exists --force \
            aegis_restore </dev/null
        createdb -U "$POSTGRES_USER" --maintenance-db=postgres -T template0 \
            aegis_restore </dev/null
        exec pg_restore -U "$POSTGRES_USER" -d aegis_restore --no-owner \
            --no-privileges --exit-on-error --single-transaction
    ' <"$source/database.dump"
    compose exec -T postgres sh -ec '
        dropdb -U "$POSTGRES_USER" --maintenance-db=postgres --if-exists --force \
            "$POSTGRES_DB"
        echo "ALTER DATABASE aegis_restore RENAME TO :\"name\";" |
            psql -U "$POSTGRES_USER" -d postgres -v ON_ERROR_STOP=1 \
                -v name="$POSTGRES_DB"
    ' </dev/null
    for volume in audit_anchor models; do
        with_volume "$volume" rw \
            'find /data -mindepth 1 -delete; exec tar -C /data -xzf -' \
            <"$source/$volume.tar.gz"
    done
    # Queued events belong to the data that was replaced.
    compose exec -T redis sh -ec '
        REDISCLI_AUTH="$(sed "s/^requirepass //" /run/secrets/redis_auth)"
        export REDISCLI_AUTH
        exec redis-cli -e FLUSHALL
    ' </dev/null
    compose build migrate response
    compose run --rm --no-deps -T migrate </dev/null
    manage_response after-restore
    rm -f -- "$restoring"
    cat <<TEXT
Restored. The emergency stop is on and everyone is signed out.
1. Compare .env and config/ with the copies in $source. They were not changed.
2. Run ./aegis.sh start, with the options you normally use.
3. Revoke any agent, application or API tokens that you revoked after this backup. Also
   check accounts, roles, active models and decoys.
4. When you are sure it is safe, an admin can clear the emergency stop.
TEXT
}

audit_reset() {
    local archive digest
    [[ $# -eq 1 && -n $1 && ${#1} -le 256 ]] || usage
    umask 077
    [[ ! -e $restoring ]] || fail "A restore did not finish. Run it again first."
    confirm reset "Find out why the audit log is invalid first. This archives it, turns on
the emergency stop and starts a new log."
    mkdir -p backups
    compose build response
    archive=backups/audit-$(date -u +%Y%m%dT%H%M%SZ).jsonl
    trap resume_services EXIT
    pause_services response
    # Undo active restrictions before their records are archived.
    manage_response stop "Audit reset: ${1:0:200}"
    manage_response export-audit >"$archive"
    digest=$(sha256sum <"$archive")
    manage_response reset-audit "${digest%% *}" "$1"
    resume_services
    trap - EXIT
    echo "The old log is in $PWD/$archive. Keep a copy somewhere else."
    echo "The emergency stop is on. An admin can clear it after a review."
}

# The demo

use_demo() {
    # Real settings must never reach the demo.
    unset "${!AEGIS_@}" "${!COMPOSE_@}"
    project=aegiszero-demo
    env_file=demo/demo.env
    secrets_dir=secrets/demo
    files+=(-f infra/compose.demo.yaml)
    export AEGIS_ENV_FILE=$PWD/demo/demo.env
    export AEGIS_CONFIG_DIR=$PWD/demo/config
    export AEGIS_SECRETS_DIR=$PWD/secrets/demo
}

start_demo() {
    local profiles=(--profile full) password
    if [[ ${1:-} == --lite && $# -eq 1 ]]; then
        profiles=()
        export AEGIS_OPTIONAL_SERVICES=false
    elif [[ $# -gt 0 ]]; then
        usage
    fi
    umask 077
    mkdir -p "$secrets_dir"
    chmod 0700 secrets "$secrets_dir"
    if [[ ! -s $secrets_dir/response_master_key ]]; then
        # Demo data from older passwords cannot be opened, and is all made up.
        compose --profile '*' down --volumes --remove-orphans
        save_secret aegis_db_password "$(openssl rand -hex 24)"
        password=$(openssl rand -hex 24)
        save_secret aegis_redis_password "$password"
        save_secret redis_auth "requirepass $password"
        password=$(openssl rand -hex 24)
        save_secret aegis_neo4j_password "$password"
        save_secret neo4j_auth "neo4j/$password"
        # Saved last, because it shows that every other secret is ready.
        save_secret response_master_key "$(openssl rand -hex 32)"
    fi
    if [[ ${AEGIS_OPTIONAL_SERVICES:-true} == false ]]; then
        compose --profile full stop ai-detection twin deception
    fi
    compose "${profiles[@]}" up -d --build --remove-orphans
    echo "Demo started. Open http://127.0.0.1:$(port)"
    echo "The first scenario starts in about a minute."
}

demo() {
    local action=${1:-}
    [[ $# -gt 0 ]] && shift
    use_demo
    case $action in
        start) start_demo "$@" ;;
        run)
            [[ $# -eq 1 ]] || usage
            compose exec simulator python -m demo "$1"
            ;;
        create-user)
            [[ $# -eq 2 ]] || usage
            compose exec backend python -m backend.admin create-user "$1" "$2"
            ;;
        status) compose --profile '*' ps -a ;;
        logs)
            check_service "${1:-}"
            compose --profile '*' logs -f --tail 200 "$1"
            ;;
        stop) compose --profile '*' down --volumes --remove-orphans ;;
        *) usage ;;
    esac
}

check_service() {
    [[ ${1:-} =~ ^[a-z][a-z0-9-]*$ ]] || usage
}

command=${1:-}
[[ $# -gt 0 ]] && shift
[[ $EUID -ne 0 ]] || fail "Run this as your normal user, not root."
case $command in
    init) init ;;
    start) start "$@" ;;
    stop) compose --profile '*' down ;;
    status) compose --profile '*' ps -a ;;
    logs)
        check_service "${1:-}"
        compose --profile '*' logs -f --tail 200 "$1"
        ;;
    recover)
        check_service "${1:-}"
        [[ ! -e $restoring ]] || fail "A restore did not finish. Run it again first."
        compose --profile '*' up -d --no-deps --force-recreate "$1"
        ;;
    create-user)
        [[ $# -eq 2 ]] || usage
        compose exec backend python -m backend.admin create-user "$1" "$2"
        ;;
    backup) backup ;;
    restore) restore "$@" ;;
    audit-reset) audit_reset "$@" ;;
    demo) demo "$@" ;;
    *) usage ;;
esac
