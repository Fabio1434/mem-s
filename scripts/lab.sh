#!/usr/bin/env bash
# Lance tout le laboratoire GNN-SDN-APT dans une session tmux, un onglet par terminal :
#   A-ryu  B-mininet  C-commandes  D-live  E-dashboard
#
#   scripts/lab.sh start [--model baseline|gcn|gat] [--no-live] [--mitigation]
#                        [--apt-gap SEC] [--benign-gap SEC] [--detach]
#   scripts/lab.sh status | attach | stop
#
# Ryu demarre toujours en premier et Mininet n'est lance que lorsque Ryu ecoute.
# La mitigation automatique reste desactivee sauf avec --mitigation (et config.yaml).
set -euo pipefail

SESSION="${LAB_SESSION:-lab}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RYU_VENV="${RYU_VENV:-$HOME/venvs/ryu39}"
PROJECT_VENV="${PROJECT_VENV:-$ROOT/.venv}"
OFP_PORT="${OFP_PORT:-6653}"
DASH_PORT="${DASH_PORT:-8080}"
SUDO="${LAB_SUDO-sudo}"   # LAB_SUDO= (vide) pour ne pas utiliser sudo

die() { echo "Erreur : $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "'$1' est introuvable. $2"; }
listening() { ss -ltn 2>/dev/null | awk '{print $4}' | grep -Eq "[:.]$1$"; }
has_session() { tmux has-session -t "$SESSION" 2>/dev/null; }
wrap() { printf 'bash --noprofile --norc -c %q' "$1; echo; echo '[processus termine : un shell reste ouvert]'; exec bash"; }

usage() {
  sed -n '2,11p' "${BASH_SOURCE[0]}" | cut -c3-
}

attach() {
  if [ -n "${TMUX:-}" ]; then tmux switch-client -t "$SESSION"; else exec tmux attach -t "$SESSION"; fi
}

cmd_start() {
  local model="baseline" live=1 mitigation=0 apt_gap=30 benign_gap=20 detach=0
  while [ $# -gt 0 ]; do
    case "$1" in
      --model) model="${2:?--model demande une valeur}"; shift 2 ;;
      --no-live) live=0; shift ;;
      --mitigation) mitigation=1; shift ;;
      --apt-gap) apt_gap="${2:?--apt-gap demande une valeur}"; shift 2 ;;
      --benign-gap) benign_gap="${2:?--benign-gap demande une valeur}"; shift 2 ;;
      --detach) detach=1; shift ;;
      *) die "option inconnue : $1 (voir : scripts/lab.sh help)" ;;
    esac
  done
  case "$model" in baseline|gcn|gat) ;; *) die "--model doit etre baseline, gcn ou gat" ;; esac
  [[ "$apt_gap" =~ ^[0-9]+$ && "$benign_gap" =~ ^[0-9]+$ ]] || die "--apt-gap et --benign-gap doivent etre des entiers"

  need tmux "Installe-le : sudo apt install -y tmux"
  need ss "Installe-le : sudo apt install -y iproute2"
  [ -f "$RYU_VENV/bin/activate" ] || die "environnement Ryu introuvable : $RYU_VENV (section 2.3 du guide)"
  [ -f "$PROJECT_VENV/bin/activate" ] || die "environnement du projet introuvable : $PROJECT_VENV (section 3.2 du guide)"
  [ -f "$ROOT/sdn/ryu_app.py" ] || die "sdn/ryu_app.py introuvable dans $ROOT"

  if has_session; then
    echo "La session '$SESSION' existe deja : je m'y reconnecte (scripts/lab.sh stop pour la fermer)."
    [ "$detach" = 1 ] || attach
    return 0
  fi
  if listening "$OFP_PORT"; then
    die "le port $OFP_PORT est deja utilise (un autre Ryu tourne ?). Arrete-le puis relance."
  fi

  local env_mit=""
  [ "$mitigation" = 1 ] && env_mit="GNN_SDN_MITIGATION=1 "

  # --- A : Ryu, toujours en premier -------------------------------------------------
  tmux new-session -d -s "$SESSION" -n A-ryu -c "$ROOT" "$(wrap "source '$RYU_VENV/bin/activate' && ${env_mit}ryu-manager --ofp-tcp-listen-port $OFP_PORT sdn/ryu_app.py")"
  tmux set-option -t "$SESSION" mouse on >/dev/null

  echo "Attente de Ryu sur le port $OFP_PORT ..."
  local i
  for i in $(seq 1 60); do listening "$OFP_PORT" && break; sleep 0.5; done
  if ! listening "$OFP_PORT"; then
    echo "Ryu n'ecoute pas sur le port $OFP_PORT. Sa sortie :" >&2
    tmux capture-pane -p -t "$SESSION:A-ryu" | grep -v '^$' | tail -20 >&2 || true
    tmux kill-session -t "$SESSION" 2>/dev/null || true
    die "arret : Ryu n'a pas demarre (voir le depannage, section 15.2 du guide)."
  fi

  # --- B : Mininet (sudo demande le mot de passe dans cet onglet) --------------------
  tmux new-window -t "$SESSION" -n B-mininet -c "$ROOT" "$(wrap "${SUDO:+$SUDO }env GNN_SDN_APT_GAP=$apt_gap GNN_SDN_BENIGN_GAP=$benign_gap python3 simulation/topology.py")"

  # --- C : commandes du projet ------------------------------------------------------
  tmux new-window -t "$SESSION" -n C-commandes -c "$ROOT" "$(wrap "source '$PROJECT_VENV/bin/activate'; echo 'Terminal C : tape ici tes commandes gnn-sdn-apt.'")"

  if [ "$live" = 1 ]; then
    local artifact="models/checkpoints/$model.pt"
    [ "$model" = baseline ] && artifact="models/checkpoints/baseline.joblib"
    if [ ! -f "$ROOT/$artifact" ]; then
      echo "Note : aucun modele entraine ($artifact). Le SIEM fonctionne, mais le service live"
      echo "       n'emettra pas d'alertes de modele tant que la partie 9 n'est pas faite."
    fi
    # --- D : detection en continu --------------------------------------------------
    tmux new-window -t "$SESSION" -n D-live -c "$ROOT" "$(wrap "source '$PROJECT_VENV/bin/activate' && ${env_mit}gnn-sdn-apt-live --model $model --interval 5")"
  fi

  # --- E : tableau de bord (local, lecture seule) -----------------------------------
  tmux new-window -t "$SESSION" -n E-dashboard -c "$ROOT" "$(wrap "source '$PROJECT_VENV/bin/activate' && gnn-sdn-apt-dashboard --host 127.0.0.1 --port $DASH_PORT")"

  tmux select-window -t "$SESSION:B-mininet"
  [ "$mitigation" = 1 ] && echo "ATTENTION : mitigation demandee. Elle exige aussi mitigation.enabled: true dans config/config.yaml."
  cat <<MSG

Laboratoire demarre (session tmux '$SESSION').
  Onglets : A-ryu  B-mininet  C-commandes  D-live  E-dashboard
  Changer d'onglet : Ctrl+B puis 0 a 4 (ou clic de souris sur l'onglet)
  Quitter sans rien arreter : Ctrl+B puis d     Revenir : scripts/lab.sh attach
  Tableau de bord : http://127.0.0.1:$DASH_PORT
  Tout arreter : scripts/lab.sh stop      (fige tes donnees AVANT de reinitialiser)
  Tape ton mot de passe dans l'onglet B-mininet si sudo le demande.
MSG
  [ "$detach" = 1 ] || attach
}

cmd_status() {
  if has_session; then
    echo "Session '$SESSION' : active"
    tmux list-windows -t "$SESSION" -F '  #{window_index} #{window_name}'
  else
    echo "Session '$SESSION' : absente"
  fi
  local flow="$ROOT/data/raw/flow_stats.csv"
  listening "$OFP_PORT" && echo "Ryu (port $OFP_PORT) : ecoute" || echo "Ryu (port $OFP_PORT) : n'ecoute pas"
  listening "$DASH_PORT" && echo "Tableau de bord (port $DASH_PORT) : ecoute" || echo "Tableau de bord (port $DASH_PORT) : arrete"
  if [ -f "$flow" ]; then
    echo "flow_stats.csv : $(($(wc -l < "$flow") - 1)) lignes, modifie il y a $(( $(date +%s) - $(stat -c %Y "$flow") )) s"
  else
    echo "flow_stats.csv : absent"
  fi
}

cmd_stop() {
  if has_session; then
    if tmux list-windows -t "$SESSION" -F '#{window_name}' | grep -qx B-mininet; then
      tmux send-keys -t "$SESSION:B-mininet" "exit" Enter 2>/dev/null || true
      sleep 2
    fi
    tmux kill-session -t "$SESSION" 2>/dev/null || true
    echo "Session '$SESSION' fermee."
  else
    echo "Aucune session '$SESSION' a fermer."
  fi
  { ${SUDO:+$SUDO }mn -c; } >/dev/null 2>&1 || true
  echo "Etat de Mininet nettoye. Rappel : fige tes donnees (partie 8 du guide) avant de reinitialiser."
}

case "${1:-help}" in
  start) shift; cmd_start "$@" ;;
  status) cmd_status ;;
  stop) cmd_stop ;;
  attach) has_session || die "aucune session '$SESSION' (lance : scripts/lab.sh start)"; attach ;;
  help|-h|--help) usage ;;
  *) usage; exit 2 ;;
esac
