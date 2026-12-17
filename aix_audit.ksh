#!/usr/bin/ksh
#
# aix_audit.ksh - read-only security audit for IBM AIX, run as a normal user.
#
# Checks system configuration against CIS IBM AIX Benchmark items (item numbers
# from CIS AIX Benchmark v1.0.1, mapped where they still apply on AIX 7.x) and
# common local-exposure weaknesses. It changes nothing on the host: it only
# reads files and runs listing commands. Checks that need root are reported as
# SKIP instead of guessed.
#
# Usage:  ksh aix_audit.ksh [-q] [-c] [-o DIR] [-h]
#   -q      quick: skip the filesystem-wide scans (SUID, world-writable, unowned)
#   -c      colour output (off by default: plain text is safest through
#           PuTTY and CyberArk PSM session recording)
#   -o DIR  write the report to DIR (default: $HOME/aix_audit_<host>_<date>)
#   -h      help
#
# Only run this on systems you are authorised to assess.

VERSION="1.1"
USERPATH=$PATH   # the user's own PATH, checked in 8.6 before we prepend system dirs
PATH=/usr/bin:/usr/sbin:/bin:/sbin:/etc:/usr/ucb:$PATH
export PATH LANG=C LC_ALL=C
umask 077

QUICK=0; COLOUR=0; OUTDIR=""
while getopts "qco:h" opt; do
    case $opt in
        q) QUICK=1 ;;
        c) COLOUR=1 ;;
        o) OUTDIR=$OPTARG ;;
        *) sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    esac
done

HOST=$(hostname 2>/dev/null || uname -n)
STAMP=$(date +%Y%m%d_%H%M%S)
[ -z "$OUTDIR" ] && OUTDIR="${HOME:-/tmp}/aix_audit_${HOST}_${STAMP}"
mkdir -p "$OUTDIR" 2>/dev/null || { printf "Cannot create %s\n" "$OUTDIR" >&2; exit 1; }
REPORT="$OUTDIR/report.txt"
CSV="$OUTDIR/findings.csv"
DETAIL="$OUTDIR/details"
mkdir -p "$DETAIL"
printf "id,status,severity,section,title,evidence\n" > "$CSV"

NPASS=0; NFAIL=0; NWARN=0; NSKIP=0; NINFO=0
if [ $COLOUR -eq 1 ]; then
    R=$(printf '\033[31m'); G=$(printf '\033[32m'); Y=$(printf '\033[33m'); B=$(printf '\033[36m'); N=$(printf '\033[0m')
else
    R=""; G=""; Y=""; B=""; N=""
fi

out()     { printf "%s\n" "$*" | tee -a "$REPORT"; }
section() { SECTION="$1"; out ""; out "${B}=== $1 ===${N}"; }
have()    { command -v "$1" >/dev/null 2>&1; }
csvq()    { # stop Excel reading "-rw-r--r--" or "+entry" as a formula
    typeset s; s=$(printf "%s" "$1" | tr '\n"' ' '"'")
    case $s in [=+@-]*) s="'$s" ;; esac
    printf "%s" "$s"; }

# result ID STATUS SEVERITY TITLE [EVIDENCE]
result() {
    typeset id=$1 st=$2 sev=$3 title=$4 ev=$5 c=""
    case $st in
        PASS) NPASS=$((NPASS+1)); c=$G ;;
        FAIL) NFAIL=$((NFAIL+1)); c=$R ;;
        WARN) NWARN=$((NWARN+1)); c=$Y ;;
        SKIP) NSKIP=$((NSKIP+1)) ;;
        INFO) NINFO=$((NINFO+1)) ;;
    esac
    out "$(printf "[%s%-4s%s] %-8s %-6s %s" "$c" "$st" "$N" "$id" "$sev" "$title")"
    [ -n "$ev" ] && printf "%s\n" "$ev" | head -15 | sed 's/^/                       > /' | tee -a "$REPORT"
    printf '%s,%s,%s,"%s","%s","%s"\n' "$id" "$st" "$sev" "$(csvq "$SECTION")" "$(csvq "$title")" "$(csvq "$(printf "%s" "$ev" | head -15)")" >> "$CSV"
}

readable() { [ -r "$1" ]; }

# Octal mode of a file, from ls (no stat(1) on AIX by default).
perm_octal() {
    ls -ld "$1" 2>/dev/null | awk '{
        p=substr($1,2,9); o=0
        for(i=0;i<3;i++){ v=0; s=substr(p,i*3+1,3)
            if(substr(s,1,1)=="r")v+=4; if(substr(s,2,1)=="w")v+=2
            x=substr(s,3,1); if(x=="x"||x=="s"||x=="t")v+=1
            o=o*10+v }
        printf "%03d\n", o }'
}
owner_of() { ls -ld "$1" 2>/dev/null | awk '{print $3":"$4}'; }

# Is file group- or world-writable?
gw_writable() { ls -ld "$1" 2>/dev/null | awk '{ exit !(substr($1,6,1)=="w" || substr($1,9,1)=="w") }'; }

# Value of an attribute in an AIX stanza file (default stanza unless given).
stanza_val() { # file stanza attr
    awk -v s="$2:" -v a="$3" '
        /^[^ \t*]/ { ins = ($1 == s) }
        ins && $1 == a { sub(/^[^=]*=[ \t]*/, ""); print; exit }' "$1" 2>/dev/null
}

sec_user_val() { # attr -> value from /etc/security/user default stanza or lssec
    typeset v=""
    if readable /etc/security/user; then
        v=$(stanza_val /etc/security/user default "$1")
    elif have lssec; then
        v=$(lssec -f /etc/security/user -s default -a "$1" 2>/dev/null | sed -n 's/.*=//p')
    fi
    printf "%s" "$v"
}

# --------------------------------------------------------------------------
: > "$REPORT"
out "AIX non-root security audit v$VERSION"
out "Host: $HOST   Date: $(date)   User: $(id 2>/dev/null)"
out "Output: $OUTDIR"
[ "$(id -u)" = "0" ] && out "Note: running as root. All checks will run; the tool is still read-only."

# --------------------------------------------------------------------------
section "0 System information"
OSLEVEL=$(oslevel -s 2>/dev/null)
result SYS.1 INFO - "OS level" "$(uname -a); oslevel -s: ${OSLEVEL:-unknown}"
[ "$(uname -s)" != "AIX" ] && result SYS.2 WARN - "This is not AIX: many checks will be SKIP" "$(uname -s)"
have prtconf && prtconf 2>/dev/null > "$DETAIL/prtconf.txt"
have lslpp && lslpp -Lc 2>/dev/null > "$DETAIL/installed_filesets.txt"
result SYS.3 INFO - "Uptime" "$(uptime 2>/dev/null)"

# --------------------------------------------------------------------------
section "1 Patches and software (CIS 1.x)"
if have lppchk; then
    ev=$(lppchk -v 2>&1 | head -20)
    if [ -z "$ev" ]; then result 1.1a PASS High "lppchk -v: filesets consistent"
    else result 1.1a FAIL High "lppchk -v reports inconsistent filesets" "$ev"; fi
else result 1.1a SKIP High "lppchk not available"; fi

if have instfix; then
    instfix -i 2>/dev/null | grep -E "_SP|ML" > "$DETAIL/instfix_sp_ml.txt"
    miss=$(grep -i "not all filesets" "$DETAIL/instfix_sp_ml.txt" | head -10)
    if [ -n "$miss" ]; then result 1.1b WARN High "Service packs/TLs not fully installed" "$miss"
    else result 1.1b INFO High "TL/SP level (compare with IBM Fix Central)" "$OSLEVEL"; fi
fi
if have emgr; then
    ev=$(emgr -l 2>&1 | head -15)
    result 1.1c INFO Med "Interim fixes (emgr -l)" "$ev"
fi
# AIX 5.x, 6.1 and 7.1 are past IBM standard support (7.1 ended April 2023)
printf "%s" "$OSLEVEL" | grep -qE '^(5|6|71)' && \
    result 1.1d FAIL High "AIX release is out of IBM standard support" "$OSLEVEL"

# OpenSSH
SSHD=/etc/ssh/sshd_config
if readable $SSHD; then
    cp $SSHD "$DETAIL/sshd_config" 2>/dev/null
    sshv() { awk -v k="$1" 'tolower($1)==tolower(k){print $2; exit}' $SSHD; }
    v=$(sshv Protocol);              case $v in *1*) result 1.3a FAIL High "SSH protocol 1 enabled" "Protocol $v" ;; *) result 1.3a PASS High "SSH protocol 1 not enabled" "${v:-default (2)}" ;; esac
    v=$(sshv PermitRootLogin);       case $v in no) result 1.3b PASS High "SSH PermitRootLogin no" ;; *) result 1.3b FAIL High "SSH root login allowed" "PermitRootLogin ${v:-default}" ;; esac
    v=$(sshv PermitEmptyPasswords);  case $v in yes) result 1.3c FAIL High "SSH PermitEmptyPasswords yes" ;; *) result 1.3c PASS High "SSH empty passwords not permitted" ;; esac
    v=$(sshv IgnoreRhosts);          case $v in no) result 1.3d FAIL Med "SSH IgnoreRhosts no" ;; *) result 1.3d PASS Med "SSH IgnoreRhosts yes/default" ;; esac
    v=$(sshv HostbasedAuthentication); case $v in yes) result 1.3e FAIL Med "SSH HostbasedAuthentication yes" ;; *) result 1.3e PASS Med "SSH host-based auth off" ;; esac
    v=$(sshv X11Forwarding);         case $v in yes) result 1.3f WARN Low "SSH X11Forwarding yes" ;; *) result 1.3f PASS Low "SSH X11Forwarding off" ;; esac
    v=$(sshv MaxAuthTries);          if [ -n "$v" ] && [ "$v" -le 4 ] 2>/dev/null; then result 1.3g PASS Med "SSH MaxAuthTries $v"; else result 1.3g WARN Med "SSH MaxAuthTries not set to 4 or less" "${v:-default 6}"; fi
    v=$(sshv Banner);                [ -n "$v" ] && [ "$v" != none ] && result 1.3h PASS Low "SSH banner set" "$v" || result 1.3h WARN Low "No SSH login banner"
    v=$(sshv ClientAliveInterval);   [ -n "$v" ] && [ "$v" -gt 0 ] 2>/dev/null && result 1.3i PASS Low "SSH idle timeout set" "ClientAliveInterval $v" || result 1.3i WARN Low "No SSH idle timeout (ClientAliveInterval)"
    v=$(awk 'tolower($1)=="ciphers"||tolower($1)=="macs"||tolower($1)=="kexalgorithms"{print}' $SSHD)
    if printf "%s" "$v" | grep -qiE "cbc|arcfour|3des|md5|sha1"; then result 1.3j WARN Med "Weak SSH ciphers/MACs/KEX configured" "$v"
    else result 1.3j INFO Med "SSH ciphers/MACs/KEX" "${v:-built-in defaults}"; fi
else
    result 1.3 SKIP High "sshd_config not readable by this user"
fi
have ssh && result 1.3k INFO - "OpenSSH version" "$(ssh -V 2>&1)"

# --------------------------------------------------------------------------
section "2 inetd network services (CIS 2.x)"
if readable /etc/inetd.conf; then
    active=$(grep -v '^[[:space:]]*#' /etc/inetd.conf | awk 'NF{print $1}' | sort -u)
    printf "%s\n" "$active" > "$DETAIL/inetd_active.txt"
    for svc in telnet ftp shell login exec tftp rquotad rexd rstatd rusersd rwalld sprayd \
               echo discard chargen daytime time comsat talk ntalk finger uucp bootps \
               cmsd ttdbserver dtspc instsrv netstat systat pcnfsd; do
        if printf "%s\n" "$active" | grep -qx "$svc"; then
            case $svc in telnet|ftp|shell|login|exec|tftp|rexd) sev=High ;; *) sev=Med ;; esac
            result 2.x FAIL $sev "inetd service enabled: $svc"
        fi
    done
    result 2.0 INFO - "Active inetd services" "$(printf "%s" "$active" | tr '\n' ' ')"
else result 2.0 SKIP Med "/etc/inetd.conf not readable"; fi
have lssrc && { lssrc -a 2>/dev/null > "$DETAIL/lssrc_all.txt"
    lssrc -s inetd 2>/dev/null | grep -q active && result 3.2 INFO Med "inetd is running (disable if no inetd services are needed)"; }

# --------------------------------------------------------------------------
section "3 Daemon services (CIS 3.x)"
if have lssrc; then
    for s in sendmail ypserv ypbind yppasswdd nfsd rpc.mountd biod rpc.statd rpc.lockd \
             lpd qdaemon snmpd hostmibd snmpmibd aixmibd dpid2 portmap dhcpcd dhcprd dhcpsd \
             ndpd-host ndpd-router autoconf6 i4lmd i4llmd llbd nrglbd writesrv pmd httpdlite \
             timed rwhod routed gated mrouted xntpd tftpd; do
        lssrc -s $s 2>/dev/null | awk 'NR>1' | grep -q " active" && result 3.x WARN Med "Daemon running: $s (confirm it is required)"
    done
    lssrc -a 2>/dev/null | grep -E '^ *(xntpd|chronyd|ntpd) ' | grep -q " active" || result 3.ntp WARN Low "NTP (xntpd/chronyd) not running"
else result 3.0 SKIP Med "lssrc not available"; fi
if readable /etc/inittab; then
    grep -v '^:' /etc/inittab > "$DETAIL/inittab.txt"
    ev=$(grep -E '^(dt|dtlogin|xdm|httpdlite|writesrv|pmd|piobe|qdaemon|lpd|uprintfd|nfs|rcnfs)' /etc/inittab)
    [ -n "$ev" ] && result 3.8 WARN Low "Optional services started from inittab" "$ev"
    ev=$(lsitab -a 2>/dev/null | grep -E 'getty' | grep -v 'off')
    [ -n "$ev" ] && result 3.1 INFO Low "Login prompts on serial ports (getty)" "$ev"
fi
NETSTAT=$(netstat -an 2>/dev/null | grep -iE 'LISTEN|^udp')
printf "%s\n" "$NETSTAT" > "$DETAIL/listening_ports.txt"
result 3.L INFO - "Listening sockets saved to details/listening_ports.txt" "$(printf "%s\n" "$NETSTAT" | grep -i listen | awk '{print $4}' | sort -u | tr '\n' ' ')"
printf "%s\n" "$NETSTAT" | grep -i listen | grep -qE '\.(23|21|69|512|513|514|111|6000|177)[[:space:]]' && \
    result 3.L2 FAIL High "Legacy/clear-text service port listening (telnet/ftp/tftp/r-cmds/rpc/X11/XDMCP)" \
    "$(printf "%s\n" "$NETSTAT" | grep -i listen | grep -E '\.(23|21|69|512|513|514|111|6000|177)[[:space:]]')"

# NFS exports: shares reachable by any host, or root not squashed (CIS NFS)
EXPORTS=""
for e in /etc/exports /etc/xtab; do [ -r "$e" ] && { EXPORTS=$e; break; }; done
if [ -n "$EXPORTS" ]; then
    ev=$(grep -v '^[[:space:]]*#' "$EXPORTS" 2>/dev/null | grep -v '^[[:space:]]*$')
    [ -n "$ev" ] && printf "%s\n" "$ev" > "$DETAIL/nfs_exports.txt"
    # no access=/rw=/ro= host list means the share is offered to every host
    wide=$(printf "%s\n" "$ev" | grep -v '^$' | grep -vE 'access=|rw=|ro=')
    [ -n "$wide" ] && result 3.N1 FAIL High "NFS export offered to any host (no access=/rw=/ro= restriction)" "$wide"
    rootg=$(printf "%s\n" "$ev" | grep -iE '(^|[ ,-])root=')
    [ -n "$rootg" ] && result 3.N2 WARN High "NFS export grants remote root (root= / no_root_squash)" "$rootg"
    [ -n "$ev" ] && [ -z "$wide" ] && [ -z "$rootg" ] && result 3.N1 INFO Med "NFS exports restricted to listed hosts (review)" "$ev"
elif have showmount; then
    ev=$(showmount -e 2>/dev/null | sed 1d)
    [ -n "$ev" ] && { printf "%s\n" "$ev" > "$DETAIL/nfs_exports.txt"; result 3.N1 WARN Med "Host exports NFS shares (export flags not readable as this user; review)" "$ev"; }
fi

# --------------------------------------------------------------------------
section "4 Kernel and network tuning (CIS 4.x)"
if have lsattr; then
    v=$(lsattr -El sys0 -a fullcore 2>/dev/null | awk '{print $2}')
    [ "$v" = "false" ] && result 4.1a PASS Low "Full core dumps disabled (sys0 fullcore=false)" || result 4.1a WARN Low "sys0 fullcore is ${v:-unknown}"
fi
v=$(ulimit -c 2>/dev/null)
[ "$v" = "0" ] && result 4.1b PASS Low "Core file limit is 0 for this user" || result 4.1b WARN Low "Core file limit not 0 for this user" "ulimit -c = $v"
if have no; then
    no -a 2>/dev/null > "$DETAIL/no_a.txt"
    for kv in clean_partial_conns=1 directed_broadcast=0 icmpaddressmask=0 ipforwarding=0 \
              ipignoreredirects=1 ipsendredirects=0 ipsrcrouteforward=0 ipsrcrouterecv=0 \
              ipsrcroutesend=0 nonlocsrcroute=0 tcp_pmtu_discover=0 udp_pmtu_discover=0 \
              tcp_tcpsecure=7 sockthresh=60 bcastping=0 ip6srcrouteforward=0; do
        k=${kv%=*}; want=${kv#*=}
        got=$(awk -v k="$k" '$1==k{print $3}' "$DETAIL/no_a.txt")
        if [ -z "$got" ]; then continue
        elif [ "$got" = "$want" ]; then result 4.2 PASS Med "no $k=$got"
        else result 4.2 FAIL Med "no $k=$got (recommended $want)"; fi
    done
else result 4.2 SKIP Med "no command not available"; fi
if have nfso; then
    for kv in portcheck=1 nfs_use_reserved_ports=1; do
        k=${kv%=*}; want=${kv#*=}
        got=$(nfso -o $k 2>/dev/null | awk '{print $3}')
        [ -z "$got" ] && continue
        [ "$got" = "$want" ] && result 4.3 PASS Med "nfso $k=$got" || result 4.3 FAIL Med "nfso $k=$got (recommended $want)"
    done
fi

# --------------------------------------------------------------------------
section "5 Logging and auditing (CIS 5.x)"
if readable /etc/syslog.conf; then
    cfg=$(grep -v '^[[:space:]]*#' /etc/syslog.conf | grep -v '^[[:space:]]*$')
    printf "%s\n" "$cfg" > "$DETAIL/syslog.conf"
    printf "%s" "$cfg" | grep -qE 'auth\.|\*\.(info|debug|notice)' && result 5.1 PASS Med "syslog captures auth messages" || result 5.1 FAIL Med "syslog does not capture auth facility" "$cfg"
    printf "%s" "$cfg" | grep -q '@' && result 5.2 PASS Med "syslog forwards to a remote loghost" "$(printf "%s" "$cfg" | grep '@')" || result 5.2 WARN Med "No remote syslog loghost configured"
else result 5.1 SKIP Med "/etc/syslog.conf not readable"; fi
if have lssrc; then
    ev=$(lssrc -s syslogd 2>/dev/null | awk 'NR>1')
    printf "%s" "$ev" | grep -q active && result 5.0 PASS High "syslogd running" || result 5.0 FAIL High "syslogd not running" "$ev"
fi
ps -ef 2>/dev/null | grep '[s]yslogd' | grep -q -- '-r' && result 5.3 PASS Low "syslogd started with -r (no remote messages accepted)" || result 5.3 INFO Low "syslogd not started with -r; check it does not accept network messages"
if readable /etc/security/audit/config; then
    ps -ef 2>/dev/null | grep -qE '[a]udit(bin|stream)' && result 5.5 PASS High "AIX audit subsystem (auditbin/auditstream) running" || result 5.5 FAIL High "AIX audit subsystem not running"
else
    ps -ef 2>/dev/null | grep -qE '[a]udit(bin|stream)' && result 5.5 PASS High "AIX audit subsystem (auditbin/auditstream) running" || result 5.5 WARN High "auditbin/auditstream not seen running (audit config not readable as this user)"
fi
for f in /var/adm/wtmp /var/adm/sulog /var/adm/cron/log /var/adm/ras/errlog /etc/security/failedlogin /etc/security/lastlog /var/adm/messages /var/log/syslog; do
    [ -e "$f" ] || continue
    ls -ld "$f" | awk '{ if (substr($1,9,1)=="w") exit 1 }' || result 5.6 FAIL Med "Log file is world-writable: $f" "$(ls -ld $f)"
    [ "$f" = /var/adm/sulog ] || [ "$f" = /etc/security/failedlogin ] && readable "$f" && [ "$(id -u)" != 0 ] && \
        result 5.6 WARN Med "Sensitive log readable by normal user: $f" "$(ls -ld $f)"
done
if have errpt; then
    errpt 2>/dev/null | head -50 > "$DETAIL/errpt_recent.txt"
    result 5.E INFO - "Recent error log entries saved (errpt)" "$(errpt 2>/dev/null | head -5)"
fi

# --------------------------------------------------------------------------
section "6 File and directory permissions (CIS 6.x)"
for f in /etc/passwd:644 /etc/group:644 /etc/security:750 /etc/inetd.conf:644 /etc/hosts:664 \
         /etc/inittab:644 /etc/syslog.conf:644 /etc/ssh/sshd_config:644 /etc/sudoers:440 \
         /var/spool/cron/crontabs:770 /etc/security/passwd:600 /etc/security/user:640; do
    p=${f%:*}; max=${f#*:}
    [ -e "$p" ] || continue
    cur=$(perm_octal "$p"); own=$(owner_of "$p")
    # compare digit by digit: every bit set in cur must be allowed in max
    bad=$(awk -v c="$cur" -v m="$max" 'BEGIN{for(i=1;i<=3;i++){a=substr(c,i,1);b=substr(m,i,1);
        for(bit=4;bit>=1;bit=int(bit/2)){ if((int(a/bit)%2)==1 && (int(b/bit)%2)==0){print 1;exit} } } }')
    if [ -n "$bad" ]; then result 6.1 FAIL High "$p mode $cur is looser than $max" "$(ls -ld $p)"
    else result 6.1 PASS High "$p mode $cur ($own)"; fi
done
[ -r /etc/security/passwd ] && [ "$(id -u)" != 0 ] && result 6.1b FAIL Crit "/etc/security/passwd (password hashes) readable by a normal user"
[ -r /etc/security/user ] && [ "$(id -u)" != 0 ] && result 6.1c WARN Med "/etc/security/user readable by this non-root user"

LOCALDIRS="/ /etc /usr /bin /sbin /lib /var /opt /home /tmp /admin /export"
EXISTDIRS=""; for d in $LOCALDIRS; do [ -d "$d" ] && EXISTDIRS="$EXISTDIRS $d"; done
PRUNE='( -fstype nfs -o -fstype nfs3 -o -fstype nfs4 -o -fstype cdrfs -o -fstype procfs -o -fstype proc -o -fstype autofs -o -name proc ) -prune'

if [ $QUICK -eq 0 ]; then
    out "  (filesystem scans running; this can take several minutes - use -q to skip)"
    # 6.2 world-writable dirs without sticky bit
    nice find $EXISTDIRS -xdev $PRUNE -o -type d -perm -0002 ! -perm -1000 -print 2>/dev/null | sort -u > "$DETAIL/ww_dirs_nosticky.txt"
    n=$(wc -l < "$DETAIL/ww_dirs_nosticky.txt" | tr -d ' ')
    [ "$n" -eq 0 ] && result 6.2 PASS Med "No world-writable directories without sticky bit" || \
        result 6.2 FAIL Med "$n world-writable directories without sticky bit" "$(head -10 "$DETAIL/ww_dirs_nosticky.txt")"
    # 6.3 world-writable files
    nice find $EXISTDIRS -xdev $PRUNE -o -type f -perm -0002 -print 2>/dev/null | sort -u > "$DETAIL/ww_files.txt"
    n=$(wc -l < "$DETAIL/ww_files.txt" | tr -d ' ')
    [ "$n" -eq 0 ] && result 6.3 PASS Med "No world-writable files found" || \
        result 6.3 FAIL Med "$n world-writable files" "$(head -10 "$DETAIL/ww_files.txt")"
    # 6.4 SUID/SGID inventory
    nice find $EXISTDIRS -xdev $PRUNE -o -type f \( -perm -4000 -o -perm -2000 \) -print 2>/dev/null | sort -u > "$DETAIL/suid_sgid.txt"
    n=$(wc -l < "$DETAIL/suid_sgid.txt" | tr -d ' ')
    nonstd=$(grep -vE '^/(usr/(bin|sbin|lib|lpp|ccs|dt|IBM|ios|java)|bin|sbin|etc)/' "$DETAIL/suid_sgid.txt")
    result 6.4 INFO Med "$n SUID/SGID files (full list in details/suid_sgid.txt)"
    [ -n "$nonstd" ] && result 6.4b WARN High "SUID/SGID files outside standard system paths" "$nonstd"
    # 6.5 unowned
    nice find $EXISTDIRS -xdev $PRUNE -o \( -nouser -o -nogroup \) -print 2>/dev/null | sort -u > "$DETAIL/unowned.txt"
    n=$(wc -l < "$DETAIL/unowned.txt" | tr -d ' ')
    [ "$n" -eq 0 ] && result 6.5 PASS Low "No unowned files" || result 6.5 FAIL Low "$n unowned files/directories" "$(head -10 "$DETAIL/unowned.txt")"
else
    result 6.2 SKIP Med "Filesystem scans skipped (-q)"
fi

# --------------------------------------------------------------------------
section "7 System access and authorisation (CIS 7.x)"
# AIX ships hosts.equiv with comments only: count active lines, not file size
ev=$(grep -v '^[[:space:]]*#' /etc/hosts.equiv 2>/dev/null | grep -v '^[[:space:]]*$' | head)
[ -n "$ev" ] && result 7.1 FAIL High "/etc/hosts.equiv has active entries" "$ev" || result 7.1 PASS High "No active /etc/hosts.equiv"
if [ -e /etc/ftpusers ]; then
    readable /etc/ftpusers && { grep -qx root /etc/ftpusers && result 7.2 PASS Med "/etc/ftpusers blocks root" || result 7.2 FAIL Med "/etc/ftpusers does not list root"; } || result 7.2 SKIP Med "/etc/ftpusers not readable"
else result 7.2 WARN Med "/etc/ftpusers missing"; fi
CRONDIR=/var/adm/cron
for a in cron at; do
    if [ -e $CRONDIR/$a.allow ]; then result 7.7 PASS Med "$a.allow exists" "$(ls -l $CRONDIR/$a.allow)"
    elif [ -e $CRONDIR/$a.deny ]; then result 7.7 WARN Med "$a uses $a.deny only (no $a.allow)"
    else result 7.7 FAIL Med "Neither $a.allow nor $a.deny exists"; fi
done
vroot=""
if readable /etc/security/user; then # root stanza, else default stanza, else AIX built-in default true
    vroot=$(stanza_val /etc/security/user root rlogin)
    [ -z "$vroot" ] && vroot=$(stanza_val /etc/security/user default rlogin)
    [ -z "$vroot" ] && vroot=true
fi
have lsuser && [ -z "$vroot" ] && vroot=$(lsuser -a rlogin root 2>/dev/null | sed -n 's/.*rlogin=//p')
case $vroot in false) result 7.8 PASS High "root remote login disabled (rlogin=false)" ;;
               "")    result 7.8 SKIP High "Cannot read root rlogin attribute as this user" ;;
               *)     result 7.8 FAIL High "root remote login allowed (rlogin=$vroot)" ;; esac
vsu=$(lsuser -a sugroups root 2>/dev/null | sed -n 's/.*sugroups=//p')
[ -n "$vsu" ] && result 7.8b INFO Med "Groups allowed to su to root" "$vsu"

# Crontab and cron-script exposure: root-run entries pointing at writable files
if [ -r /var/spool/cron/crontabs/root ]; then
    [ "$(id -u)" != 0 ] && result 7.6 WARN Med "root crontab readable by non-root"
    awk '!/^#/ && NF>5 {print $6}' /var/spool/cron/crontabs/root | sort -u | while read -r cmd; do
        [ -f "$cmd" ] && { [ -w "$cmd" ] || gw_writable "$cmd"; } && result 7.6b FAIL Crit "Root cron job runs a file this user/group/world can modify" "$(ls -l "$cmd")"
    done
fi
if readable /etc/inittab; then
    awk -F: '!/^:/ {print $4}' /etc/inittab | awk '{print $1}' | grep '^/' | sort -u | while read -r cmd; do
        [ -f "$cmd" ] && { [ -w "$cmd" ] || gw_writable "$cmd"; } && result 7.9 FAIL Crit "inittab entry runs a group/world-writable file" "$(ls -l "$cmd")"
    done
fi
for d in /etc/rc.d/rc2.d /etc/rc.d/init.d /etc/rc.tcpip /etc/rc.nfs /etc/rc.local /etc/rc; do
    [ -e "$d" ] || continue
    find "$d" -perm -0002 ! -type l 2>/dev/null | while read -r f; do result 7.9b FAIL Crit "World-writable startup script" "$(ls -ld "$f")"; done
done

# Sudo (non-interactive; never prompts for a password)
if have sudo; then
    ev=$(sudo -n -l 2>&1 | head -30)
    printf "%s\n" "$ev" > "$DETAIL/sudo_l.txt"
    if printf "%s" "$ev" | grep -qE '\(ALL( : ALL)?\) *(NOPASSWD: *)?ALL'; then result 7.S FAIL High "This user has unrestricted sudo" "$ev"
    elif printf "%s" "$ev" | grep -q NOPASSWD; then result 7.S WARN Med "This user has NOPASSWD sudo rules (review)" "$ev"
    else result 7.S INFO - "sudo -n -l" "$ev"; fi
fi
# AIX RBAC
if have lsuser; then
    ev=$(lsuser -a roles default_roles "$(id -un)" 2>/dev/null)
    result 7.R INFO - "RBAC roles of current user" "$ev"
fi

# --------------------------------------------------------------------------
section "8 User accounts and environment (CIS 8.x)"
if readable /etc/passwd; then
    ev=$(awk -F: '$3==0 && $1!="root"{print $1}' /etc/passwd)
    [ -z "$ev" ] && result 8.5 PASS Crit "Only root has UID 0" || result 8.5 FAIL Crit "Accounts other than root with UID 0" "$ev"
    ev=$(grep -E '^[+-]' /etc/passwd /etc/group 2>/dev/null)
    [ -z "$ev" ] && result 8.4 PASS Med "No legacy '+' NIS entries" || result 8.4 FAIL Med "Legacy '+' entries in passwd/group" "$ev"
    ev=$(awk -F: '$2==""{print $1}' /etc/passwd)
    [ -z "$ev" ] && result 8.3a PASS Crit "No empty password field in /etc/passwd" || result 8.3a FAIL Crit "Empty password field in /etc/passwd" "$ev"
    ev=$(awk -F: '$2!="!" && $2!="*" && $2!="x" && $2!="" {print $1}' /etc/passwd)
    [ -n "$ev" ] && result 8.3b FAIL High "Password hash stored in /etc/passwd (world-readable)" "$ev"
    ev=$(awk -F: '{print $3}' /etc/passwd | sort | uniq -d)
    [ -z "$ev" ] && result 8.D PASS Med "No duplicate UIDs" || result 8.D FAIL Med "Duplicate UIDs" "$ev"
    ev=$(awk -F: '{print $1}' /etc/passwd | sort | uniq -d)
    [ -n "$ev" ] && result 8.D2 FAIL Med "Duplicate user names" "$ev"
fi
# System accounts that should not log in
if have lsuser; then
    for u in daemon bin sys adm uucp guest nobody lpd lp invscout snapp ipsec nuucp pconsole esaadmin sshd; do
        lsuser $u >/dev/null 2>&1 || continue
        a=$(lsuser -a login rlogin account_locked $u 2>/dev/null)
        printf "%s" "$a" | grep -qE 'account_locked=true|login=false.*rlogin=false' || \
            { printf "%s" "$a" | grep -q 'login=' && result 8.1 FAIL Med "System account can log in: $u" "$a"; }
    done
    for u in guest uucp nuucp lpd; do lsuser $u >/dev/null 2>&1 && result 8.13 WARN Low "Default account present: $u (remove if unused)"; done
fi
# Password policy (default stanza of /etc/security/user)
polcheck() { # id attr op value sev title
    v=$(sec_user_val "$2")
    if [ -z "$v" ] && readable /etc/security/user; then result "$1" WARN "$5" "$6: $2 not set in default stanza (AIX built-in default applies)"; return; fi
    if [ -z "$v" ]; then result "$1" SKIP "$5" "$6: $2 not readable as this user"; return; fi
    case $3 in
        ge) [ "$v" -ge "$4" ] 2>/dev/null && st=PASS || st=FAIL ;;
        le) [ "$v" -le "$4" ] 2>/dev/null && [ "$v" -gt 0 ] 2>/dev/null && st=PASS || st=FAIL ;;  # 0 = never/unlimited
        le0) [ "$v" -le "$4" ] 2>/dev/null && [ "$v" -ge 0 ] 2>/dev/null && st=PASS || st=FAIL ;; # 0 is strictest, -1 = never
        eq) [ "$v" = "$4" ] && st=PASS || st=FAIL ;;
    esac
    result "$1" $st "$5" "$6: $2=$v (want ${3%0} $4)"
}
polcheck 8.2a maxage    le 13  High "Max password age (weeks)"
polcheck 8.2b minage    ge 1   Low  "Min password age (weeks)"
polcheck 8.2c minlen    ge 8   High "Min password length"
polcheck 8.2d pwdwarntime ge 7 Low  "Password expiry warning (days)"
polcheck 8.2e histsize  ge 5   Med  "Password history size"
polcheck 8.2f minalpha  ge 2   Low  "Min alphabetic chars"
polcheck 8.2g minother  ge 2   Low  "Min non-alphabetic chars"
polcheck 8.2h maxexpired le0 2 Low  "Weeks after expiry before lock"
polcheck SN.4 loginretries le 5 High "Failed logins before lock"
polcheck 8.10 umask     eq 077 Med  "Default umask"
v=$(umask); case $v in *77|*27) result 8.10b PASS Med "Current shell umask $v" ;; *) result 8.10b WARN Med "Current shell umask $v (recommended 027 or 077)" ;; esac
v=$(lsuser -a maxage minlen "$(id -un)" 2>/dev/null); [ -n "$v" ] && result 8.2u INFO - "Effective password policy for current user" "$v"
have pwdck && [ "$(id -u)" = 0 ] && { ev=$(pwdck -n ALL 2>&1 | head -15); [ -n "$ev" ] && result 8.3c WARN Med "pwdck reports problems" "$ev"; }

if readable /etc/security/login.cfg; then
    h=$(stanza_val /etc/security/login.cfg default herald)
    [ -n "$h" ] && result 9.1 PASS Low "Login herald (banner) set" || result 9.1 WARN Low "No login herald set in login.cfg"
    t=$(stanza_val /etc/security/login.cfg usw logintimeout); result 9.T INFO Low "logintimeout" "${t:-default}"
else result 9.1 SKIP Low "/etc/security/login.cfg not readable"; fi
[ -s /etc/motd ] && result 9.1b PASS Low "/etc/motd present" || result 9.1b WARN Low "/etc/motd empty or missing"
[ "${TMOUT:-0}" -gt 0 ] 2>/dev/null && result 8.T PASS Low "Shell idle timeout TMOUT=$TMOUT" || result 8.T WARN Low "No shell idle timeout (TMOUT) set"

# 8.6 PATH of the current user (root's PATH cannot be read without root)
bad=""; oldifs=$IFS; IFS=:
case $USERPATH in :*|*:|*::*) bad="\nempty entry in PATH (means current dir)" ;; esac
for d in $USERPATH; do
    IFS=$oldifs
    if [ "$d" = "." ]; then bad="$bad\n'.' in PATH"
    # sticky bit does not help: anyone can still drop a new binary in the dir
    elif [ -d "$d" ] && ls -ldL "$d" | awk '{exit !(substr($1,9,1)=="w")}'; then bad="$bad\nworld-writable PATH dir: $d"
    fi
    IFS=:
done; IFS=$oldifs
[ -z "$bad" ] && result 8.6 PASS High "PATH has no '.' or world-writable directories" || result 8.6 FAIL High "Unsafe PATH entries" "$(printf "$bad" | sed '/^$/d')"

# 8.7 - 8.9 home directories and dot-files (only what this user can see)
if readable /etc/passwd; then
    awk -F: '$3>=100 || $1=="root" {print $1":"$6}' /etc/passwd | while IFS=: read -r u h; do
        [ -d "$h" ] || continue
        [ "$h" = "/" ] && continue
        ls -ld "$h" | awk '{exit !(substr($1,9,1)=="w" || substr($1,6,1)=="w")}' && result 8.7 FAIL High "Home dir group/world-writable: $u" "$(ls -ld "$h")"
        ls -ld "$h" | awk '{exit !(substr($1,8,1)=="r" || substr($1,10,1)=="x")}' && result 8.7b WARN Low "Home dir world-accessible: $u" "$(ls -ld "$h")"
        for f in "$h"/.profile "$h"/.kshrc "$h"/.bashrc "$h"/.cshrc "$h"/.login "$h"/.env "$h"/.ssh "$h"/.ssh/authorized_keys; do
            [ -e "$f" ] && gw_writable "$f" && result 8.8 FAIL High "Group/world-writable dot-file: $f" "$(ls -ld "$f")"
        done
        for f in .rhosts .netrc .shosts; do
            [ -e "$h/$f" ] && result 8.9 FAIL High "$f present for $u" "$(ls -l "$h/$f")"
        done
        for k in id_rsa id_dsa id_ecdsa id_ed25519; do
            [ -r "$h/.ssh/$k" ] && [ "$(id -un)" != "$u" ] && result 8.K FAIL Crit "Private SSH key of $u readable by $(id -un)" "$(ls -l "$h/.ssh/$k")"
        done
        [ -r "$h/.sh_history" ] && [ "$(id -un)" != "$u" ] && result 8.H WARN Med "Shell history of $u readable by $(id -un)" "$(ls -l "$h/.sh_history")"
    done
fi

# --------------------------------------------------------------------------
section "10 Remote access: CyberArk and PuTTY context"
CARK=""
for d in /opt/CARKaim /etc/opt/CARKaim /var/opt/CARKaim /opt/CARKpsmp /etc/opt/CARKpsmp /opt/CARKopm /opt/CyberArk /opt/cyberark /usr/local/cyberark; do
    [ -e "$d" ] && CARK="$CARK $d"
done
CPROC=$(ps -ef 2>/dev/null | grep -iE 'CARK|appprv|aimprv|psmp|cyberark' | grep -v grep)
if [ -n "$CARK$CPROC" ]; then
    result 10.1 INFO - "CyberArk components found on host" "dirs:${CARK:- none}
$CPROC"
    for d in $CARK; do
        find "$d" -perm -0002 ! -type l 2>/dev/null | head -10 | while read -r f; do
            result 10.2 FAIL Crit "World-writable file in CyberArk install" "$(ls -ld "$f")"
        done
        find "$d" -type f \( -name '*.cred' -o -name '*.ini' -o -name '*.conf' -o -name 'appprovider*' \) -perm -0004 2>/dev/null | head -10 | while read -r f; do
            result 10.3 WARN High "CyberArk config/credential file is world-readable" "$(ls -l "$f")"
        done
    done
else
    result 10.1 INFO - "No local CyberArk agent found (PSM/PSMP proxies sessions from outside the host)"
fi
SRC=$(printf "%s" "${SSH_CLIENT:-$SSH_CONNECTION}" | awk '{print $1}')
result 10.4 INFO - "Session source address" "${SRC:-not an SSH session} (a CyberArk PSM/PSMP host appears here when sessions are brokered)"
if readable $SSHD; then
    ev=$(grep -iE '^[[:space:]]*(AllowUsers|AllowGroups|DenyUsers|DenyGroups|Match|TrustedUserCAKeys|AuthorizedPrincipalsFile|AuthorizedKeysCommand|ListenAddress)' $SSHD)
    [ -n "$ev" ] && result 10.5 INFO Med "SSH access restrictions (check that only the PSM/PSMP hosts and admins can connect)" "$ev" || \
        result 10.5 WARN Med "No SSH AllowUsers/AllowGroups/Match restriction: direct logins that bypass CyberArk are possible"
    v=$(awk 'tolower($1)=="passwordauthentication"{print $2; exit}' $SSHD)
    result 10.6 INFO Med "SSH PasswordAuthentication=${v:-default yes} (with CyberArk, vaulted passwords or keys should be the only route in)"
fi
v=$(lsuser -a SYSTEM registry "$(id -un)" 2>/dev/null); [ -n "$v" ] && result 10.7 INFO - "Authentication method for current user (LDAP/Kerberos/files)" "$v"

# --------------------------------------------------------------------------
section "Summary"
out "PASS: $NPASS   FAIL: $NFAIL   WARN: $NWARN   SKIP (needs root): $NSKIP   INFO: $NINFO"
out ""
out "Report:   $REPORT"
out "CSV:      $CSV"
out "Details:  $DETAIL/"
cd "$(dirname "$OUTDIR")" 2>/dev/null && tar -cf "$(basename "$OUTDIR").tar" "$(basename "$OUTDIR")" 2>/dev/null && \
    out "Archive:  $(dirname "$OUTDIR")/$(basename "$OUTDIR").tar  (copy off with pscp/WinSCP if your CyberArk policy allows it)"
exit 0
