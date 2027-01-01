#!/bin/bash
# Installs navi Ensemble as a service on your own Linux server, physical or virtual:
#
#   curl -fsSL https://raw.githubusercontent.com/packetchaos/ensemble/main/deploy/server/install.sh | sudo bash
#   sudo ensemble setup
#
# Options go after "bash -s --":
#   --name HOST       a name or address people open it with; repeat for more (default: this server's own)
#   --port N          the HTTPS port (default 443)
#   --cert F --key F  your certificate and its key, PEM (default: the console makes its own)
#   --proxy URL       the web proxy this server needs to reach Tenable and GitHub
#   --fast-dir DIR    a folder on a fast local disk you have mounted, for a big navi.db
#   --version REF     a branch, tag or commit (default: main, or what is installed)
#   --repo URL        your own mirror of the repository
#
# Run it again to change an option or to repair an install. It keeps navi.db, the keys, the accounts and
# every setting you don't name. On a server made from the AWS or Google Cloud templates it brings the
# `ensemble` command up to date and moves an old 2:00 timer into the console's own schedule.
set -Eeuo pipefail

main() {
STEP='checking this server'
trap 'echo; echo "The install stopped while $STEP. Fix what the lines above say and run it again." >&2' ERR
die() { trap - ERR; echo "Not installed: $*" >&2; exit 1; }
NAMES='' PORT='' CERT='' KEY='' PROXY='' FAST='' REF='' REPO=''
usage='options: --name HOST, --port N, --cert FILE --key FILE, --proxy URL, --fast-dir DIR, --version REF, --repo URL'
while [ $# -gt 0 ]; do
  [ $# -ge 2 ] || die "$1 needs a value, or isn't an option. $usage"
  [[ $2 =~ ^[][A-Za-z0-9._:/@%,+=~-]+$ ]] || die "the value of $1 has a character that isn't supported"
  case "$1" in
    --name) NAMES="$NAMES${NAMES:+,}$2" ;;
    --port) PORT=$2 ;;
    --cert) CERT=$2 ;;
    --key) KEY=$2 ;;
    --proxy) PROXY=$2 ;;
    --fast-dir) FAST=$2 ;;
    --version) REF=$2 ;;
    --repo) REPO=$2 ;;
    *) die "$1 isn't an option. $usage" ;;
  esac
  shift 2
done
[ "$(id -u)" = 0 ] || die 'run it with sudo'
[ -d /run/systemd/system ] || die 'this needs a Linux server that runs systemd'
[ -z "$PORT" ] || { [[ $PORT =~ ^[0-9]{1,5}$ ]] && [ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ]; } || die '--port must be from 1 to 65535'
[ -z "$CERT$KEY" ] || { [ -f "$CERT" ] && [ -f "$KEY" ]; } || die '--cert and --key go together, and both files must exist'
if [ -n "$FAST" ]; then
  [ -d "$FAST" ] || die "--fast-dir: $FAST isn't a folder. Mount the fast disk first"
  FAST=$(realpath "$FAST")
fi
[ -z "$CERT" ] || { CERT=$(realpath "$CERT"); KEY=$(realpath "$KEY"); }
cd /
[ -z "$PROXY" ] || export HTTPS_PROXY="$PROXY" https_proxy="$PROXY" http_proxy="$PROXY" NO_PROXY=localhost,127.0.0.1 no_proxy=localhost,127.0.0.1

ENV=/etc/ensemble.env DATA=/var/lib/ensemble
setting() { [ ! -f $ENV ] || sed -n "s/^$1=//p" $ENV | tail -1; }
put() { touch $ENV; chmod 0640 $ENV; sed -i "/^$1=/d" $ENV; echo "$1=$2" >> $ENV; }
default() { grep -q "^$1=" $ENV 2>/dev/null || put "$1" "$2"; }
find_python() {
  local p
  for p in python3 python3.14 python3.13 python3.12 python3.11 python3.10; do
    p=$(PATH=/usr/bin:/usr/local/bin command -v $p) || continue
    "$p" -c 'import sys, venv, ensurepip, sqlite3, ssl; sys.exit(sys.version_info < (3, 10))' 2>/dev/null && { echo "$p"; return 0; }
  done
  return 1
}

p=${PORT:-$(setting PORT)}; p=${p:-443}
if ! systemctl is-active -q ensemble && (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null; then
  die "another program already uses port $p. Choose one with --port, for example --port 8443"
fi

STEP='installing system packages'
echo '== system packages'
if command -v apt-get >/dev/null; then
  export DEBIAN_FRONTEND=noninteractive
  APT='apt-get -o DPkg::Lock::Timeout=600 -y -qq'
  $APT update >/dev/null
  $APT install git openssl curl ca-certificates python3 python3-venv >/dev/null
elif command -v dnf >/dev/null; then
  for c in git openssl curl; do command -v $c >/dev/null || dnf -y -q install $c; done
  find_python >/dev/null || dnf -y -q install python3.12
else
  for c in git openssl curl; do command -v $c >/dev/null || die "install $c first"; done
fi
PY=$(find_python) || die 'Python 3.10 or newer is needed, with its venv module. Ubuntu 22.04, Debian 12 and Red Hat 9 or newer have one'

STEP='creating the ensemble user'
id ensemble >/dev/null 2>&1 || useradd --system --user-group --home-dir $DATA --shell /usr/sbin/nologin ensemble
install -d -o ensemble -g ensemble -m 0700 $DATA /opt/ensemble
app() { runuser -u ensemble -- env HOME=$DATA "$@"; }

STEP='downloading navi Ensemble'
echo '== navi Ensemble'
SRC=/opt/ensemble/src
if [ ! -d $SRC/.git ]; then
  app git clone -q "${REPO:-https://github.com/packetchaos/ensemble}" $SRC
else
  [ -z "$REPO" ] || app git -C $SRC remote set-url origin "$REPO"
  app git -C $SRC fetch -q --tags origin
fi
[ -z "$REF" ] || app git -C $SRC checkout -q "$REF"
if app git -C $SRC symbolic-ref -q HEAD >/dev/null; then app git -C $SRC pull -q --ff-only; fi
STEP='checking the version of navi Ensemble (3.47.584 or newer is needed)'
[ -f $SRC/deploy/server/install.sh ] || die 'that version of navi Ensemble is too old. 3.47.584 or newer is needed'

STEP='installing navi'
echo '== navi'
[ -x /opt/ensemble/venv/bin/pip ] || app "$PY" -m venv /opt/ensemble/venv
app /opt/ensemble/venv/bin/pip install -q -U navi-pro cryptography
if command -v restorecon >/dev/null; then restorecon -R /opt/ensemble $DATA; fi

STEP='writing the settings'
default HOUNDS_MODE service
default HOUNDS_BIND 0.0.0.0
default PORT 443
[ -z "$PORT" ] || put PORT "$PORT"
if [ -z "$NAMES" ] && [ -z "$(setting HOUNDS_ALLOWED_HOSTS)" ]; then
  NAMES=$(hostname -f 2>/dev/null || hostname)
  ip=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' || true)
  NAMES="$NAMES${ip:+,$ip}"
fi
[ -z "$NAMES" ] || put HOUNDS_ALLOWED_HOSTS "$NAMES"
default HOUNDS_CONFIG $DATA/hounds.config.json
default NAVI_DB_PATH $DATA/navi.db
default NAVI_CWD $DATA
default NAVI_CACHE_DIR $DATA/cache
default NAVI_BIN /opt/ensemble/venv/bin/navi
if [ -n "$PROXY" ]; then put HTTPS_PROXY "$PROXY"; put NO_PROXY localhost,127.0.0.1; fi
if [ -n "$CERT" ]; then
  STEP='checking the certificate'
  [ "$(openssl x509 -in "$CERT" -noout -pubkey || true)" = "$(openssl pkey -in "$KEY" -pubout -passin pass: 2>/dev/null || true)" ] || die "the key doesn't belong to that certificate, or it has a password"
  install -d -o ensemble -g ensemble -m 0700 $DATA/tls
  install -o ensemble -g ensemble -m 0600 "$CERT" $DATA/tls/cert.pem
  install -o ensemble -g ensemble -m 0600 "$KEY" $DATA/tls/key.pem
  put HOUNDS_TLS_CERT $DATA/tls/cert.pem
  put HOUNDS_TLS_KEY $DATA/tls/key.pem
fi
if [ -n "$FAST" ]; then
  STEP='checking the fast disk'
  [ "$(stat -c %d "$FAST")" != "$(stat -c %d $DATA)" ] || die "--fast-dir: $FAST is on the same disk as $DATA, so a copy there gains nothing"
  install -d -o ensemble -g ensemble -m 0700 "$FAST/navi-ensemble"
  put NAVI_FAST_DIR "$FAST/navi-ensemble"
fi

STEP='setting up the service'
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

# the console may write the fast copy. Without the disk the console still starts, on the normal copy
if [ -n "$FAST" ]; then
  install -d /etc/systemd/system/ensemble.service.d
  printf '[Service]\nReadWritePaths=-%s\n' "$FAST/navi-ensemble" > /etc/systemd/system/ensemble.service.d/fast-disk.conf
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
OLD=''
if [ -e /etc/systemd/system/ensemble-sync.timer ]; then        # servers made before 3.47.583
  ! systemctl is-enabled -q ensemble-sync.timer || OLD=1
  systemctl disable -q --now ensemble-sync.timer
  rm /etc/systemd/system/ensemble-sync.timer
  systemctl daemon-reload
fi
[ -z "$OLD" ] || (umask 077; set -a; . $ENV; HOME=$DATA; cd $SRC/navi-agents; exec runuser -u ensemble -- /opt/ensemble/venv/bin/python -m core.release_pipeline nightly 02:00)

echo
if systemctl is-enabled -q ensemble; then
  STEP='restarting the console'
  ensemble restart
  ensemble url
else
  echo 'navi Ensemble is installed. Next, enter the Tenable keys and make the first account:'
  echo '  sudo ensemble setup'
fi
echo
echo "Free space for navi.db: $(df -h --output=avail $DATA | tail -1 | tr -d ' ') on $DATA"
p=$(setting PORT)
if systemctl is-active -q firewalld; then
  echo "This server's firewall is on. To let people in:  sudo firewall-cmd --permanent --add-port=$p/tcp && sudo firewall-cmd --reload"
elif command -v ufw >/dev/null && ufw status | grep -q '^Status: active'; then
  echo "This server's firewall is on. To let people in:  sudo ufw allow $p/tcp"
fi
}

# everything is in main(), so a download that breaks off halfway runs nothing
main "$@" </dev/null
