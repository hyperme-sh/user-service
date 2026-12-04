#!/usr/bin/env bash
set -euo pipefail

# This script runs inside the disposable PostgreSQL job service.
export DEBIAN_FRONTEND=noninteractive
apt-get -qq update
apt-get -qq install --no-install-recommends -y pgbouncer

psql -X -v ON_ERROR_STOP=1 -U postgres -d postgres <<'SQL'
CREATE ROLE user_inbox LOGIN PASSWORD 'inbox-test-only' NOSUPERUSER NOBYPASSRLS;
CREATE SCHEMA user_inbox AUTHORIZATION user_inbox;
ALTER ROLE user_inbox SET search_path TO user_inbox, public;
SQL

config=$(mktemp -d /tmp/user-pgbouncer.XXXXXX)
cat > "$config/users.txt" <<'USERS'
"user_inbox" "inbox-test-only"
USERS
cat > "$config/pgbouncer.ini" <<CONF
[databases]
postgres = host=127.0.0.1 port=5432 dbname=postgres
[pgbouncer]
listen_addr = 0.0.0.0
listen_port = 6432
unix_socket_dir =
auth_type = scram-sha-256
auth_file = $config/users.txt
admin_users = user_inbox
pool_mode = transaction
default_pool_size = 2
reserve_pool_size = 0
max_prepared_statements = 200
pidfile = $config/pgbouncer.pid
logfile = $config/pgbouncer.log
CONF
chown -R postgres:postgres "$config"
chmod 600 "$config/users.txt"
gosu postgres pgbouncer -d "$config/pgbouncer.ini"

export PGPASSWORD=inbox-test-only PGCONNECT_TIMEOUT=2
for attempt in {1..20}; do
    if psql -X -h 127.0.0.1 -p 6432 -U user_inbox -d postgres -Atc 'SELECT 1'; then
        settings=$(psql -X -h 127.0.0.1 -p 6432 -U user_inbox -d pgbouncer -Atc 'SHOW CONFIG')
        awk -F'|' '
            $1 == "pool_mode" { transaction = ($2 == "transaction") }
            $1 == "default_pool_size" { pool = ($2 == "2") }
            $1 == "reserve_pool_size" { reserve = ($2 == "0") }
            $1 == "max_prepared_statements" { prepared = ($2 == "200") }
            END { exit !(transaction && pool && reserve && prepared) }
        ' <<< "$settings"
        pgbouncer --version
        exit 0
    fi
    sleep 1
done
cat "$config/pgbouncer.log" >&2
exit 1
