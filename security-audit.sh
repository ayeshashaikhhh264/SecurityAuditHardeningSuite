#!/usr/bin/env bash
set -Eeuo pipefail
DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
CONFIG="$DIR/config/security-audit.conf"; PROFILE=basic; REMEDIATE=0; REPORT_DIR="$DIR/reports"
usage(){ echo "Usage: sudo ./security-audit.sh [--profile basic|strict|all] [--remediate] [--config FILE] [--report-dir DIR]"; }
while (($#)); do case "$1" in
 --profile) PROFILE="${2:?}"; shift 2;; --remediate) REMEDIATE=1; shift;;
 --config) CONFIG="${2:?}"; shift 2;; --report-dir) REPORT_DIR="${2:?}"; shift 2;;
 -h|--help) usage; exit 0;; *) echo "Unknown option: $1" >&2; usage; exit 2;; esac; done
[[ "$PROFILE" =~ ^(basic|strict|all)$ ]] || { usage; exit 2; }
[[ -r "$CONFIG" ]] || { echo "Cannot read $CONFIG" >&2; exit 2; }
# shellcheck disable=SC1090
source "$CONFIG"
mkdir -p "$REPORT_DIR"; LOG="$REPORT_DIR/audit-$(hostname)-$(date +%Y%m%d-%H%M%S).log"
ISSUES=0; FIXED=0
log(){ printf '%s | %-7s | %s | remediation: %s\n' "$(date -Is)" "$1" "$2" "$3" | tee -a "$LOG"; }
issue(){ ISSUES=$((ISSUES+1)); log "$1" "$2" "$3"; }
pass(){ log PASS "$1" "None"; }
backup(){ cp -a "$1" "$1.security-audit.bak.$(date +%Y%m%d%H%M%S)"; }
ssh_set(){
 local key="$1" val="$2" f="$SSHD_CONFIG"
 [[ -f "$f" ]] || { issue WARN "SSH config missing: $f" "Configure SSH manually"; return 1; }
 backup "$f"
 if grep -Eqi "^[#[:space:]]*$key[[:space:]]+" "$f"; then
  sed -i -E "s|^[#[:space:]]*$key[[:space:]]+.*|$key $val|I" "$f"
 else printf '\n%s %s\n' "$key" "$val" >> "$f"; fi
 if command -v sshd >/dev/null && ! sshd -t; then issue ERROR "sshd validation failed" "Restore backup file"; return 1; fi
 if command -v systemctl >/dev/null; then systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true; fi
}
log INFO "Starting host=$(hostname) profile=$PROFILE remediation=$REMEDIATE" "Review report"
# 1. Password age policy
max="$(awk '$1=="PASS_MAX_DAYS"{print $2;exit}' "$LOGIN_DEFS" 2>/dev/null || true)"
if [[ ! "$max" =~ ^[0-9]+$ ]] || (( max > PASS_MAX_DAYS_MAX )); then
 issue WARN "PASS_MAX_DAYS is unset or exceeds $PASS_MAX_DAYS_MAX (found ${max:-unset})" "Set PASS_MAX_DAYS $PASS_MAX_DAYS_MAX"
 if (( REMEDIATE )) && [[ -f "$LOGIN_DEFS" ]]; then
  backup "$LOGIN_DEFS"
  if grep -qE '^[[:space:]]*PASS_MAX_DAYS' "$LOGIN_DEFS"; then sed -i -E "s/^[[:space:]]*PASS_MAX_DAYS.*/PASS_MAX_DAYS $PASS_MAX_DAYS_MAX/" "$LOGIN_DEFS"
  else echo "PASS_MAX_DAYS $PASS_MAX_DAYS_MAX" >> "$LOGIN_DEFS"; fi
  FIXED=$((FIXED+1)); log FIXED "Updated password maximum age" "Backup created"
 fi
else pass "Password maximum age is $max days"; fi
# 2. SSH root login
if [[ -f "$SSHD_CONFIG" ]]; then
 rootlogin="$(sshd -T 2>/dev/null | awk '$1=="permitrootlogin"{print $2;exit}' || true)"
 if [[ "$rootlogin" != no ]]; then
  issue HIGH "SSH root login not explicitly disabled (effective=${rootlogin:-unknown})" "Set PermitRootLogin no"
  if (( REMEDIATE )) && ssh_set PermitRootLogin no; then FIXED=$((FIXED+1)); log FIXED "Disabled SSH root login" "Backup created and config validated"; fi
 else pass "SSH root login disabled"; fi
else log INFO "SSH server configuration absent" "No SSH check possible"; fi
# 3. Listening network sockets
if command -v ss >/dev/null; then sockets="$(ss -tuln 2>/dev/null || true)"
elif command -v netstat >/dev/null; then sockets="$(netstat -tuln 2>/dev/null || true)"
else sockets=""; fi
if [[ -n "$sockets" ]]; then
 n="$(printf '%s\n' "$sockets" | awk 'NR>1 && NF{n++}END{print n+0}')"
 log INFO "Listening socket rows detected: $n" "Review each listener and disable unnecessary services"
 printf '%s\n' "$sockets" | awk 'NR>1{print "  "$0}' >> "$LOG"
else issue INFO "ss/netstat unavailable; port inventory skipped" "Install iproute2"; fi
# 4. World-writable files in configured paths
found=0
IFS=: read -r -a scan_dirs <<< "$SCAN_PATHS"
for d in "${scan_dirs[@]}"; do
 [[ -d "$d" ]] || continue
 while IFS= read -r -d '' f; do
  found=$((found+1)); issue HIGH "World-writable file: $f" "Review necessity; remove other-write permission if not required"
  if (( REMEDIATE )) && [[ "$f" != */tmp/* && "$f" != /tmp/* ]]; then chmod o-w -- "$f"; FIXED=$((FIXED+1)); log FIXED "Removed world-write bit from $f" "Permission hardened"; fi
 done < <(find "$d" -xdev -type f -perm -0002 -print0 2>/dev/null)
done
(( found > 0 )) || pass "No world-writable files found in configured paths"
# 5. Duplicate UIDs and empty shadow password fields
uids="$(awk -F: '{print $3}' /etc/passwd | sort | uniq -d | tr '\n' ' ')"
if [[ -n "$uids" ]]; then issue HIGH "Duplicate UIDs: $uids" "Investigate accounts and resolve UID collisions manually"; else pass "No duplicate UIDs detected"; fi
if [[ -r /etc/shadow ]] && awk -F: '$2==""{print $1}' /etc/shadow | grep -q .; then
 issue HIGH "Accounts with empty password fields detected" "Lock or set passwords after confirming account ownership"
else pass "No empty password fields detected or shadow file unavailable"; fi
# 6. Firewall presence heuristic
firewall=0
if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q 'Status: active'; then firewall=1
elif command -v firewall-cmd >/dev/null && firewall-cmd --state 2>/dev/null | grep -q running; then firewall=1
elif command -v iptables >/dev/null && iptables -S 2>/dev/null | grep -q '^-P INPUT DROP'; then firewall=1; fi
if (( firewall )); then pass "Host firewall appears active"; else issue MEDIUM "No active host firewall detected by supported checks" "Configure ufw/firewalld for this server role; avoid blind remote changes"; fi
# 7. Strict profile SSH password authentication
if [[ "$PROFILE" == strict || "$PROFILE" == all ]] && [[ -f "$SSHD_CONFIG" ]]; then
 passauth="$(sshd -T 2>/dev/null | awk '$1=="passwordauthentication"{print $2;exit}' || true)"
 if [[ "$passauth" != no ]]; then
  issue MEDIUM "SSH password authentication enabled or unknown" "Prefer tested SSH keys, then set PasswordAuthentication no"
  if (( REMEDIATE )) && [[ "$DISABLE_SSH_PASSWORD_AUTH" == true ]] && ssh_set PasswordAuthentication no; then FIXED=$((FIXED+1)); log FIXED "Disabled SSH password authentication" "Backup created and config validated"; fi
 else pass "SSH password authentication disabled"; fi
fi
log INFO "Completed issues=$ISSUES remediations=$FIXED" "Report: $LOG"
echo "Report saved: $LOG"
