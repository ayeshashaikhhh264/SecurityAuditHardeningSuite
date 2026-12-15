# Security Audit and Hardening Automation Suite

Defensive Bash baseline auditing for Ubuntu, Debian, CentOS and RHEL-like Linux hosts.

## Contents
- `security-audit.sh`: main orchestrator and checks
- `config/security-audit.conf`: configurable thresholds and paths
- `reports/`: generated logs (created at runtime)
- `.gitignore`, `LICENSE`

## Requirements
Bash 4+, `find`, `awk`, `grep`, `sed`, `chmod`, `date`; `ss` (iproute2) recommended. Run with sudo for complete checks. No external packages are installed automatically.

## Run
```bash
chmod +x security-audit.sh
./security-audit.sh --help
sudo ./security-audit.sh --profile basic
sudo ./security-audit.sh --profile strict
sudo ./security-audit.sh --profile all --report-dir /var/log/security-audit
```
Profiles: `basic` runs core checks; `strict` and `all` also check SSH password authentication.

## Remediation
Remediation is opt-in:
```bash
sudo ./security-audit.sh --profile basic --remediate
```
Supported fixes: set `PASS_MAX_DAYS` in login.defs; set `PermitRootLogin no`; remove world-write permission from discovered files (excluding `/tmp` paths). Strict-profile password-auth remediation additionally requires `DISABLE_SSH_PASSWORD_AUTH=true` in config. Backups are created adjacent to modified files. SSH config is validated with `sshd -t` before reload. Test in a VM and ensure alternate access before changing SSH settings.

## Checks
1. Password maximum age.
2. SSH root login.
3. Listening TCP/UDP socket inventory.
4. World-writable regular files under configured paths.
5. Duplicate UIDs and empty password fields.
6. Firewall status heuristic.
7. SSH password authentication in strict/all profiles.

Every finding is logged with ISO timestamp, severity, description and remediation guidance.

## Custom configuration
Edit `config/security-audit.conf` or pass `--config /path/to/file`. `SCAN_PATHS` is colon-separated. Keep scans focused; writable files can be legitimate. Change thresholds according to organizational policy.

## Limitations
This is a baseline helper, not a full vulnerability scanner or compliance certification. Port and firewall checks are inventory/heuristics, not approval of network exposure. Review findings before remediation. Production use should add change approval, central log shipping, policy management, tested rollback and OS-version-specific validation.
