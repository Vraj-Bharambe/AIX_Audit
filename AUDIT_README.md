# aix_audit.ksh: AIX security audit for a normal user

A single ksh script that audits an IBM AIX server against the CIS IBM AIX Benchmark
and looks for common local misconfigurations. It runs as a **normal user** with no root
and no sudo. It is **read-only**: it never changes a setting, never prompts for a password,
and only reads files and runs listing commands (`lssrc`, `no -a`, `lsattr`, `lsuser`,
`lppchk -v`, `instfix -i`, `netstat -an`, `find`).

Only run it on systems you are authorised to assess.

## What it checks

| Section | Checks |
|---|---|
| 0 System | `oslevel -s`, uptime, installed filesets (saved to `details/`) |
| 1 Patches, SSH | `lppchk -v`, TL/SP completeness, interim fixes, end-of-support release, `sshd_config` (root login, empty passwords, rhosts, host-based auth, MaxAuthTries, banner, idle timeout, weak ciphers/MACs) |
| 2 inetd | telnet, ftp, r-commands, tftp, rexd, small services, CDE/RPC services |
| 3 Daemons | sendmail, NIS, NFS, SNMP, portmap, DHCP, printing, i4ls, writesrv, NTP, inittab entries, listening ports (flags telnet/ftp/tftp/rsh/rpc/X11) |
| 4 Kernel | `fullcore`, core limit, `no` tunables (source routing, redirects, broadcast, `tcp_tcpsecure` ...), `nfso` reserved ports |
| 5 Logging | syslog auth capture, remote loghost, syslogd running, AIX audit (`auditbin`), log file permissions, `errpt` |
| 6 Permissions | key file modes, world-writable dirs without sticky bit, world-writable files, SUID/SGID inventory (non-standard paths flagged), unowned files |
| 7 Access | `hosts.equiv`, `ftpusers`, `cron.allow`/`at.allow`, root `rlogin`, `sugroups`, root cron/inittab/rc scripts that are writable by others, `sudo -n -l`, RBAC roles |
| 8 Accounts | extra UID 0, empty passwords, `+` entries, duplicate UIDs, system accounts that can log in, password policy (`maxage`, `minlen`, `histsize`, `loginretries`, `umask` ...), PATH safety, home dir and dot-file permissions, `.rhosts`/`.netrc`, private SSH keys or shell history readable by your user |
| 9 Banners | login herald, `/etc/motd`, `TMOUT` |
| 10 CyberArk | local CyberArk agents (AIM credential provider, PSMP, OPM) and their file permissions, session source address, SSH `AllowUsers/AllowGroups/Match` (can people bypass CyberArk with a direct SSH login?), authentication registry (files/LDAP) |

Each line is **PASS**, **FAIL**, **WARN**, **INFO**, or **SKIP**. SKIP means a normal user
cannot read that setting on a hardened AIX box (for example `/etc/security/user` is
`640 root:security`). The tool reports it instead of guessing. To close those gaps, ask
an admin to run the same script as root; it stays read-only.

IDs like `6.2` or `8.10` are the CIS AIX Benchmark item numbers.

## Running it

```
ksh aix_audit.ksh          # full run, report in $HOME/aix_audit_<host>_<date>/
ksh aix_audit.ksh -q       # quick run: skips the filesystem-wide find scans
ksh aix_audit.ksh -o /home/me/audit   # choose the output folder
ksh aix_audit.ksh -c       # colour output (off by default)
```

Output folder:

- `report.txt`: what you saw on screen
- `findings.csv`: one row per check, opens in Excel
- `details/`: raw listings (SUID files, world-writable files, listening ports, `no -a`, `lssrc -a`, sudo rules ...)
- `<folder>.tar`: everything in one file to copy off the server

A full run takes a few minutes on a busy server; it runs the `find` scans under `nice`
and skips NFS, CD-ROM and `/proc`. Use `-q` if your session has a short idle limit.

## Getting it onto the server with PuTTY

**If file transfer is allowed** (pscp/WinSCP, or PSMP with SCP permitted):

```
pscp aix_audit.ksh youruser@aixhost:/home/youruser/
```

**If CyberArk PSM blocks file transfer** (common: PSM often disables clipboard file
copy and SCP), paste the script through the terminal:

1. In PuTTY, run: `cat > ~/aix_audit.ksh <<'END_OF_SCRIPT'`
2. Open `aix_audit.ksh` in Notepad, select all, copy, and right-click in PuTTY to paste.
3. Type `END_OF_SCRIPT` on its own line and press Enter.
4. Check it arrived whole: `wc -l ~/aix_audit.ksh` (should be about 500 lines) and
   `ksh -n ~/aix_audit.ksh` (no output means the syntax is fine).

If the PSM connection pastes slowly or drops characters, paste in chunks, or ask for
the file to be placed on the server by the CyberArk/Unix team.

## Notes for CyberArk-brokered sessions

- Sessions through PSM/PSMP are usually recorded. Output is plain text by default so the
  recording stays readable; that is why colour is off unless you pass `-c`.
- The script never runs `su`, never asks for a password, and calls `sudo` only with `-n`
  (non-interactive), so it will not trip a password prompt or a failed-login alert.
- The **session source address** check shows the PSM/PSMP host IP when the session is
  brokered. If you can also reach the server directly from your desktop, check finding
  10.5: SSH should be limited to the CyberArk hosts and admin groups.
- Retrieving the report: if transfers are blocked, view it on screen with
  `more ~/aix_audit_*/report.txt`, or open `findings.csv` with `cat` and copy it out
  through PuTTY's "Copy All to Clipboard" (window menu).
- Remove the output folder when done: `rm -rf ~/aix_audit_*`. It contains a list of the
  server's weak points.

## Limits

- Written for ksh88 (AIX default) and ksh93; tested for syntax with ksh93 and run on
  Linux as a smoke test. It has not been run on a real AIX host yet, so expect a few
  checks to need tuning on the first run.
- It finds misconfigurations; it does not exploit them or test passwords.
- "Pass" on a check a normal user can see is not full CIS compliance: the SKIP items
  need a root run.
