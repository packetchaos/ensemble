#!/bin/bash
# navi Ensemble on Google Cloud, from Cloud Shell. Start with:  bash gcp.sh
# To change a default, put it in front, for example:  ZONE=us-west1-b bash gcp.sh
set -euo pipefail
cd "$(dirname "$0")"

ZONE=${ZONE:-us-west1-a}                 # us-west1 is Oregon
SIZE=${SIZE:-small}                      # small, standard or large; see README.md
case "$SIZE" in
  small)    MACHINE=${MACHINE:-e2-standard-2};         DISK=${DISK:-150} ;;      # DISK is in GiB
  standard) MACHINE=${MACHINE:-e2-standard-8};         DISK=${DISK:-500} ;;
  large)    MACHINE=${MACHINE:-z3-highmem-8-highlssd}; DISK=${DISK:-1000} ;;     # has a fast local disk
  *) echo "SIZE is small, standard or large, not $SIZE." >&2; exit 2 ;;
esac
VERSION=${VERSION:-main}                 # branch, tag or commit of github.com/packetchaos/ensemble
BUDGET=${BUDGET:-100}                    # monthly alert, in your billing currency
WHERE=us-central1                        # where Infrastructure Manager keeps its records, not the server

say()  { printf '\n\033[1m%s\033[0m\n' "$*"; }
stop() { printf '\n%s\n' "$*" >&2; exit 1; }

project() {
  PROJECT=${PROJECT:-$(gcloud config get-value project 2>/dev/null || true)}
  if [ -z "$PROJECT" ] || [ "$PROJECT" = '(unset)' ]; then
    gcloud projects list --format='table(projectId,name)' || true
    stop 'Choose a project first:  gcloud config set project PROJECT_ID    Then run this again.'
  fi
  export CLOUDSDK_CORE_PROJECT=$PROJECT
}

# where the server is, whatever ZONE says now
server() { gcloud compute instances list --filter='name=ensemble' --format='value(zone.basename())'; }
need_server() {
  project
  ZONE=$(server)
  [ -n "$ZONE" ] || stop "There is no ensemble server in project $PROJECT. Create it with:  bash gcp.sh"
}
address() { gcloud compute addresses describe ensemble --region "${ZONE%-*}" --format='value(address)'; }
terminal() { gcloud compute ssh ensemble --zone "$ZONE" --tunnel-through-iap --quiet "$@"; }
allowed() { gcloud compute firewall-rules describe ensemble-https --format='value(sourceRanges.list())'; }

# "203.0.113.7" or "203.0.113.7/32" -> CIDR=203.0.113.7/32
cidr() {
  local ip=${1%/*} bits=32 o part
  [ "$1" = "$ip" ] || bits=${1#*/}
  [[ $ip =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ && $bits =~ ^(2[4-9]|3[0-2])$ ]] || return 1
  IFS=. read -ra o <<<"$ip"
  for part in "${o[@]}"; do [ "$((10#$part))" -le 255 ] || return 1; done
  case "$ip" in
    0.*|10.*|127.*|169.254.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*)
      echo "$ip is an address inside a home or office network. The public one is needed." >&2; return 1 ;;
  esac
  CIDR=$ip/$bits
}
ask_ip() {
  CIDR=
  echo 'On the computer you will use, open  https://checkip.amazonaws.com  and copy the address it shows.'
  echo '(Not from this terminal: Cloud Shell has an address of its own.)'
  while [ -z "$CIDR" ]; do
    read -rp 'Your IP address: ' reply || stop 'No address given.'
    cidr "${reply//[[:space:]]/}" || echo 'That is not an address like 203.0.113.7. Try again.'
  done
}

budget() {
  local account=$1
  [ -z "$(gcloud billing budgets list --billing-account="$account" --filter='displayName="navi Ensemble"' --format='value(name)' 2>/dev/null)" ] || return 0
  if gcloud billing budgets create --billing-account="$account" --display-name='navi Ensemble' --budget-amount="$BUDGET" \
    --filter-projects="projects/$PROJECT" --threshold-rule=percent=0.8 \
    --threshold-rule=percent=1.0,basis=forecasted-spend >/dev/null 2>&1
  then echo "Google will email you when this project nears $BUDGET a month. It is only an alert; nothing stops."
  else echo 'The cost alert could not be created. Add one by hand: Billing > Budgets & alerts.'
  fi
}

create() {
  project
  local account status name sa there new=
  say "Project: $PROJECT"
  account=$(gcloud billing projects describe "$PROJECT" --format='value(billingAccountName)') ||
    stop 'Google would not show the billing settings of this project. Is the project ID right, and are you its owner?'
  [ -n "$account" ] || stop 'This project has no billing account. In the console: Billing > Link a billing account. Then run this again.'
  account=${account#billingAccounts/}

  say '1 of 4  Who can open the console'
  ask_ip
  echo
  echo "One server ($MACHINE, $DISK GB disk) in $ZONE, reachable only from $CIDR."
  read -rp 'Create it? It starts to cost money, or to use your free credit. [y/N] ' reply || true
  [[ ${reply:-} =~ ^[Yy] ]] || stop 'Nothing was created.'

  say '2 of 4  Turning on the Google services it needs (a minute or two)'
  gcloud services enable compute.googleapis.com config.googleapis.com cloudbuild.googleapis.com storage.googleapis.com \
    iap.googleapis.com oslogin.googleapis.com cloudresourcemanager.googleapis.com iam.googleapis.com billingbudgets.googleapis.com
  there=$(server)
  [ -z "$there" ] || stop "The server already exists, in $there. Let another address in with:  bash gcp.sh allow ADDRESS"
  budget "$account"

  say '3 of 4  Creating the server (5 minutes or so)'
  # the identity Infrastructure Manager builds with: servers and networks in this project, nothing else
  sa=ensemble-deploy@$PROJECT.iam.gserviceaccount.com
  if ! gcloud iam service-accounts describe "$sa" >/dev/null 2>&1; then
    gcloud iam service-accounts create ensemble-deploy --display-name='Builds navi Ensemble'
    new=1
  fi
  for role in roles/config.agent roles/compute.admin; do
    for try in 1 2 3 4 5 6; do           # a new identity takes a moment to be known everywhere
      gcloud projects add-iam-policy-binding "$PROJECT" --member="serviceAccount:$sa" --role="$role" --condition=None >/dev/null 2>&1 && break
      [ "$try" != 6 ] || stop "Could not give $sa the role $role. Are you the owner of this project?"
      sleep 10
    done
  done
  [ -z "$new" ] || { echo 'Waiting a minute for the new permissions to take effect.'; sleep 60; }

  inputs=$(mktemp --suffix=.tfvars)
  trap 'rm -f "$inputs"' EXIT
  cat > "$inputs" <<EOF
project_id   = "$PROJECT"
zone         = "$ZONE"
allowed_ips  = ["$CIDR"]
machine_type = "$MACHINE"
disk_gib     = $DISK
app_version  = "$VERSION"
EOF
  name=projects/$PROJECT/locations/$WHERE/deployments/ensemble
  gcloud infra-manager deployments apply "$name" --service-account="projects/$PROJECT/serviceAccounts/$sa" \
    --local-source=. --inputs-file="$inputs" || true
  status=$(gcloud infra-manager deployments describe "$name" --format='value(state)' 2>/dev/null || true)
  if [ "$status" != ACTIVE ]; then
    gcloud infra-manager deployments describe "$name" --format='yaml(state,stateDetail,errorCode,errorLogs,tfErrors)' || true
    stop 'Google could not create it; the reason is above. README.md lists the common ones. After fixing it, run this again.'
  fi

  say '4 of 4  Installing navi and the Ensemble on it (about 5 minutes)'
  for _ in $(seq 120); do
    status=$(gcloud compute instances get-guest-attributes ensemble --zone "$ZONE" --query-path=ensemble/status --format=json 2>/dev/null |
      sed -n 's/.*"value": "\(.*\)".*/\1/p' || true)
    case "$status" in
      ready)   break ;;
      failed*) stop "Setup $status. Details:  bash gcp.sh terminal  then  sudo tail -50 /var/log/ensemble-setup.log" ;;
    esac
    printf '.'; sleep 15
  done
  [ "$status" = ready ] || stop 'It is taking longer than expected. See:  bash gcp.sh terminal  then  sudo tail -f /var/log/ensemble-setup.log'
  say 'The server is ready.'
  echo 'Have your Tenable access key and secret key at hand, then type:'
  echo; echo '    bash gcp.sh setup'
}

case "${1:-create}" in
  create) create ;;
  setup)  need_server; terminal -- -t sudo ensemble setup ;;
  terminal) need_server; terminal ;;
  run)    need_server; shift; [ $# -gt 0 ] || stop 'For example:  bash gcp.sh run status'
          terminal -- -t "sudo ensemble $(printf '%q ' "$@")" ;;
  url)    need_server; echo "https://$(address)/" ;;
  allow)
    need_server
    if [ -n "${2:-}" ]; then cidr "$2" || stop 'That is not an address like 203.0.113.7.'; else ask_ip; fi
    now=$(allowed)
    case ",$now," in *",$CIDR,"*) echo "$CIDR can already open the console."; exit 0 ;; esac
    gcloud compute firewall-rules update ensemble-https --source-ranges="$now,$CIDR"
    echo "Allowed now: $now,$CIDR" ;;
  block)
    need_server
    cidr "${2:-}" || stop 'Which address? For example:  bash gcp.sh block 203.0.113.7'
    now=$(allowed)
    left=$(tr , '\n' <<<"$now" | { grep -vxF "$CIDR" || true; } | paste -sd, -)
    [ "$left" != "$now" ] || stop "$CIDR was not on the list: $now"
    [ -n "$left" ] || stop 'That is the only address allowed. Allow another one first.'
    gcloud compute firewall-rules update ensemble-https --source-ranges="$left"
    echo "Allowed now: $left" ;;
  stop)   need_server; discard=()
          case "$(gcloud compute instances describe ensemble --zone "$ZONE" --format='value(machineType.basename())')" in
            *lssd*) discard=(--discard-local-ssd=true)
                    echo 'This empties the fast local disk. navi.db itself is safe; the fast copy is made again after a start.' ;;
          esac
          gcloud compute instances stop ensemble --zone "$ZONE" ${discard[@]+"${discard[@]}"}
          echo 'Stopped. You still pay for the disk and the address. Bring it back with:  bash gcp.sh start' ;;
  start)  need_server; gcloud compute instances start ensemble --zone "$ZONE"; echo "https://$(address)/" ;;
  delete)
    project
    say "This deletes the server in project $PROJECT and all data on it. It cannot be undone."
    read -rp 'Type  delete  to go on: ' reply || true
    [ "${reply:-}" = delete ] || stop 'Nothing was deleted.'
    gcloud infra-manager deployments delete "projects/$PROJECT/locations/$WHERE/deployments/ensemble" --quiet
    echo 'Deleted. If you made the Tenable API keys only for this, delete them in Tenable too.' ;;
  *) echo 'usage: bash gcp.sh [COMMAND]
  (nothing)           create the server
  setup               first run: Tenable keys, the admin account, start, first sync
  url                 the address of the console
  terminal            a terminal on the server
  run COMMAND         run  sudo ensemble COMMAND  on the server, for example: run status
  allow [ADDRESS]     let another IP address in (yours changed, or a colleague)
  block ADDRESS       take one off the list
  stop, start         pause it, bring it back
  delete              delete the server and its data'; exit 2 ;;
esac
