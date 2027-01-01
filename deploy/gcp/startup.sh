#!/bin/bash
# First boot: installs navi and navi Ensemble, then reports how it went (gcp.sh waits for that report).
# Google runs this at every boot; after a finished setup it does nothing.
set -Eeuo pipefail
[ ! -e /etc/ensemble.installed ] || exit 0
exec > >(tee -a /var/log/ensemble-setup.log) 2>&1
META=http://metadata.google.internal/computeMetadata/v1/instance
meta() { curl -sSf --retry 10 --retry-connrefused -H 'Metadata-Flavor: Google' "$META/$1"; }
signal() { curl -sS --retry 5 -X PUT -H 'Metadata-Flavor: Google' --data "$1" "$META/guest-attributes/ensemble/status" || true; }
STEP='starting'
trap 'signal "failed while $STEP"' ERR
IP=$(meta network-interfaces/0/access-configs/0/external-ip)
REF=$(meta attributes/ensemble-version)

STEP='waiting for the network'
for _ in $(seq 60); do curl -sS -o /dev/null -m 5 https://github.com && break; sleep 5; done

STEP='installing Ubuntu packages'
export DEBIAN_FRONTEND=noninteractive
APT='apt-get -o DPkg::Lock::Timeout=600 -y -q'
$APT update
$APT install git python3-venv openssl

STEP='creating the ensemble user'
id ensemble >/dev/null 2>&1 || useradd --system --home-dir /var/lib/ensemble --shell /usr/sbin/nologin ensemble
install -d -o ensemble -g ensemble -m 0700 /var/lib/ensemble /opt/ensemble

STEP='downloading navi Ensemble'
[ -d /opt/ensemble/src ] || runuser -u ensemble -- git clone -q https://github.com/packetchaos/ensemble /opt/ensemble/src
runuser -u ensemble -- git -C /opt/ensemble/src checkout -q "$REF"
STEP='checking the version of navi Ensemble (3.47.583 or newer is needed)'
grep -q '^def main' /opt/ensemble/src/navi-agents/core/release_pipeline.py

STEP='installing navi'
runuser -u ensemble -- env HOME=/var/lib/ensemble python3 -m venv /opt/ensemble/venv
runuser -u ensemble -- env HOME=/var/lib/ensemble /opt/ensemble/venv/bin/pip install -q navi-pro cryptography

STEP='writing the settings'
cat > /etc/ensemble.env <<EOF
TZ=America/Phoenix
HOUNDS_MODE=service
HOUNDS_BIND=0.0.0.0
PORT=443
HOUNDS_ALLOWED_HOSTS=$IP
HOUNDS_CONFIG=/var/lib/ensemble/hounds.config.json
NAVI_DB_PATH=/var/lib/ensemble/navi.db
NAVI_CWD=/var/lib/ensemble
NAVI_CACHE_DIR=/var/lib/ensemble/cache
NAVI_BIN=/opt/ensemble/venv/bin/navi
EOF
chmod 0640 /etc/ensemble.env

cat > /etc/systemd/system/ensemble.service <<'EOF'
[Unit]
Description=navi Ensemble console
After=network-online.target ensemble-fast-disk.service
Wants=network-online.target
[Service]
User=ensemble
WorkingDirectory=/opt/ensemble/src/navi-agents
EnvironmentFile=/etc/ensemble.env
Environment=HOME=/var/lib/ensemble
ExecStart=/opt/ensemble/venv/bin/python run.py
Restart=on-failure
RestartSec=5
UMask=0077
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/ensemble /opt/ensemble -/mnt/ensemble-fast
[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/ensemble-sync.service <<'EOF'
[Unit]
Description=Copy the latest data from Tenable into navi.db
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
User=ensemble
WorkingDirectory=/var/lib/ensemble
EnvironmentFile=/etc/ensemble.env
Environment=HOME=/var/lib/ensemble PYTHONUNBUFFERED=1
ExecStart=/opt/ensemble/venv/bin/python /opt/ensemble/src/navi-agents/tools/nightly_sync.py
TimeoutStartSec=infinity
UMask=0077
NoNewPrivileges=yes
EOF

# a large server comes with a fast local disk: mount it at every boot, and read navi.db from there
install -m 0755 /opt/ensemble/src/deploy/server/ensemble-fast-disk /usr/local/lib/ensemble-fast-disk
if /usr/local/lib/ensemble-fast-disk --find >/dev/null; then
  cat > /etc/systemd/system/ensemble-fast-disk.service <<'EOF'
[Unit]
Description=Mount the fast local disk for navi Ensemble
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/lib/ensemble-fast-disk
[Install]
WantedBy=multi-user.target
EOF
  echo 'NAVI_FAST_DIR=/mnt/ensemble-fast' >> /etc/ensemble.env
  systemctl daemon-reload
  systemctl enable -q --now ensemble-fast-disk
fi

cat > /usr/local/bin/ensemble <<'EOF'
#!/bin/bash
set -euo pipefail
[ "$(id -u)" = 0 ] || exec sudo -- "$0" "$@"
APP=/opt/ensemble/src/navi-agents DATA=/var/lib/ensemble BIN=/opt/ensemble/venv/bin
as_app() { ( umask 077; set -a; . /etc/ensemble.env; HOME=$DATA; set +a; cd "$1"; shift; exec runuser -u ensemble -- "$@" ); }
port() { . /etc/ensemble.env; [ "${PORT:-443}" = 443 ] || echo ":$PORT"; }
wait_up() {
  for _ in $(seq 40); do
    [ "$(curl -sk -o /dev/null -w '%{http_code}' "https://localhost$(port)/" || true)" = 401 ] && return 0; sleep 1
  done
  echo 'The console did not start. Its last messages:'; journalctl -u ensemble -n 30 --no-pager; exit 1
}
address() {
  . /etc/ensemble.env
  echo; echo "Open       https://$(echo "$HOUNDS_ALLOWED_HOSTS" | cut -d, -f1)$(port)/"
  [ -z "$(grep "^HOUNDS_TLS_CERT=." /etc/ensemble.env)" ] || return 0
  echo 'Your browser warns about the certificate the first time. Its SHA-256 fingerprint must be:'
  echo "           $(as_app "$APP" "$BIN/python" -c 'from core import service; print(service.fingerprint())')"
}
case "${1:-}" in
  setup)
    echo '1 of 3  Your Tenable API keys. What you type is not shown.'
    as_app "$DATA" "$BIN/navi" config keys
    echo '2 of 3  The first account'
    as_app "$APP" "$BIN/python" run.py users
    echo '3 of 3  Starting the console and the first sync'
    as_app "$APP" "$BIN/python" -m core.release_pipeline nightly 02:00
    systemctl enable -q ensemble
    systemctl restart ensemble
    wait_up
    systemctl start --no-block ensemble-sync
    address
    echo; echo 'The first sync runs in the background. Watch it with:  sudo ensemble sync-log' ;;
  url)      address ;;
  users)    shift; as_app "$APP" "$BIN/python" run.py users "$@" ;;
  keys)     as_app "$DATA" "$BIN/navi" config keys ;;
  sync)     systemctl start --no-block ensemble-sync; echo 'Started. Watch it with:  sudo ensemble sync-log' ;;
  sync-log) echo 'Ctrl+C stops watching, not the sync.'; journalctl -u ensemble-sync -n 40 -f ;;
  sync-full) as_app "$DATA" touch .full_sync; "$0" sync ;;
  copy)     as_app "$APP" "$BIN/python" -m core.fastcopy refresh ${2:+"$2"} ;;
  compliance)
    as_app "$APP" "$BIN/python" -m core.release_pipeline compliance "${2:-}" ;;
  log)      echo 'Ctrl+C stops watching.'; journalctl -u ensemble -n 40 -f ;;
  status)   systemctl --no-pager --lines=0 status ensemble || true; df -h "$DATA"; ls -lh "$DATA/navi.db"
            as_app "$APP" "$BIN/python" -m core.release_pipeline status
            as_app "$APP" "$BIN/python" -m core.fastcopy status ;;
  restart)  systemctl restart ensemble; wait_up; echo 'Running.' ;;
  writes)
    case "${2:-}" in on) v=1 ;; off) v=0 ;; *) echo 'usage: sudo ensemble writes on|off'; exit 2 ;; esac
    sed -i '/^NAVI_ALLOW_WRITES=/d' /etc/ensemble.env; echo "NAVI_ALLOW_WRITES=$v" >> /etc/ensemble.env
    systemctl restart ensemble; wait_up; echo "Tag and ACR writes to Tenable are $2." ;;
  update)
    as_app "$DATA" git -C /opt/ensemble/src pull --ff-only
    as_app "$DATA" "$BIN/pip" install -q -U navi-pro cryptography
    systemctl restart ensemble; wait_up; echo 'Updated.' ;;
  *) echo 'usage: sudo ensemble COMMAND
  setup            first run: Tenable keys, the admin account, start, first sync
  url              the address and the certificate fingerprint
  users ...        list accounts; users add NAME viewer|operator|admin; users reset NAME
  keys             change the Tenable API keys
  sync, sync-log   copy new data from Tenable now; watch it
  sync-full        copy everything again, not only what changed
  compliance ...   off, weekly or nightly: fetch compliance results too (off at first)
  copy [--force]   large servers: copy navi.db to the fast disk now
  log, status      the console log; is it running, how full is the disk
  restart, update  restart; get the newest version from GitHub
  writes on|off    allow tagging and ACR changes in Tenable (off at first)'; exit 2 ;;
esac
EOF
chmod 0755 /usr/local/bin/ensemble

systemctl daemon-reload
STEP='finishing'
touch /etc/ensemble.installed
signal ready
