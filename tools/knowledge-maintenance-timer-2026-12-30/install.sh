#!/usr/bin/env bash
# knowledge-maintenance — (re)install + bootstrap one-liner.
#
# Why this exists: on this VM image, dbus.service and systemd-logind.service
# were observed INACTIVE at first use (2026-12-30), which prevents the root
# user manager (user@0.service) from starting, which in turn makes
# `systemctl --user` unusable until they are started. Home (~) persists
# across VM replacement; running-service state does not. This script
# re-establishes everything idempotently:
#
#   bash ~/workspace/metis/knowledge-maintenance/install.sh
#
set -euo pipefail

KM="$HOME/workspace/metis/knowledge-maintenance"
export XDG_RUNTIME_DIR="/run/user/$(id -u)"

# 1. System bus + logind (no-ops if already active).
systemctl start dbus.service systemd-logind.service || true
# 2. User manager for this UID + linger (start at boot, survive logout).
systemctl start "user@$(id -u).service" || true
loginctl enable-linger "$(id -un)" || true
# 3. Units: canonical copies in the persisted home, synced into the
#    passwd-home config dir the user manager actually reads. On this VM
#    the shell's $HOME is /home/hatch (persisted) but the root account's
#    passwd home is /root (not persisted), and the user manager scans the
#    passwd home only — a symlinked dir there was tried and is NOT
#    followed. So: real copies in both places; this script refreshes the
#    passwd-home copies from the canonical home copies.
PASSWD_HOME="$(getent passwd "$(id -u)" | cut -d: -f6)"
mkdir -p "$HOME/.config/systemd/user" "$PASSWD_HOME/.config/systemd/user"
install -m 0644 "$KM/units/knowledge-maintenance.service" "$HOME/.config/systemd/user/"
install -m 0644 "$KM/units/knowledge-maintenance.timer"   "$HOME/.config/systemd/user/"
install -m 0644 "$KM/units/knowledge-maintenance.service" "$PASSWD_HOME/.config/systemd/user/"
install -m 0644 "$KM/units/knowledge-maintenance.timer"   "$PASSWD_HOME/.config/systemd/user/"
# 4. Enable + start the timer.
systemctl --user daemon-reload
systemctl --user enable --now knowledge-maintenance.timer
systemctl --user list-timers knowledge-maintenance.timer
