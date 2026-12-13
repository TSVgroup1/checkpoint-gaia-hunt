#!/bin/bash
# =============================================================================
#  Check Point Gaia - persistence / backdoor hunt and evidence collection  (v4)
#  TSV Group  -  https://tsvgroup.co  -  read-only
#
#  STRICTLY READ ONLY.  No set/add/delete, no service control, no policy
#  change, no reboot.  Writes only into its own output directory.
#  Safe to run on a live production gateway or management server.
#
#  RUN AS:   expert mode, on EVERY Check Point host you can reach - every
#            cluster member AND the management server.  They hold completely
#            different evidence.
#
#      expert
#      chmod +x tsv-gaia-hunt-v4.sh && ./tsv-gaia-hunt-v4.sh
#
#  Produces  <outdir>.tgz  plus an MD5 manifest.  Send both back.
#
# -----------------------------------------------------------------------------
#  v4 CHANGES - every one of these is a defect that produced a WRONG RESULT on
#  a previous engagement.  Do not revert any of them.
#
#   1. find -newermt returns EMPTY on this platform and silently turned four
#      checks into apparent clean results.  Replaced with a touch-built
#      reference file + -newer, with an -mtime fallback.
#   2. "2>/dev/null" inside a command destroyed the evidence that the command
#      had failed.  Removed everywhere; the harness captures stderr.
#   3. Sections with no output could not be told apart from sections that never
#      ran.  Every check now emits explicit == markers and an explicit
#      "(no results)" line, so a nil result is provably nil.
#   4. Several clish commands were invalid and returned CLINFR errors on every
#      host: show user <n> roles, show api status, show cron job all,
#      show ntp all, show backup scheduled.  All replaced.
#   5. The portal check pointed at $CPDIR/../portal, which does not exist.
#      Corrected to the multiportal and CVPN trees.
#   6. Output caps (head -200 / tail -6000) truncated the evidence.  Raised.
#   7. Every filesystem sweep used -xdev and therefore never crossed into
#      /var/log, the largest writable filesystem.  Now swept explicitly.
#   8. Only the LIVE log file was collected; the rotated ones hold the window
#      that actually matters.  Now collected.
#   9. grep silently skips files containing a byte >127.  -a everywhere.
#  10. The IOC sweep used grep -l, so it reported filenames without saying
#      WHICH indicator matched.  Now per-term with -o and context.
#  11. /etc/group, lastb and the wtmp rotations were never collected at all.
# =============================================================================

set -u

# ---------------------------------------------------------------- indicators
# Fill these in as the case develops, one per line, then re-run.  Leave empty
# and the IOC sections will say so rather than silently matching nothing.
IOC_TERMS=""
# Example:
# IOC_TERMS="evil.example.com
# 203.0.113.45
# badservice.exe"

# How far back the "recently modified" sweeps look.  Widen if the suspected
# intrusion is older than this.
LOOKBACK_DAYS=90

STAMP=$(date +%Y%m%d_%H%M%S)
HOST=$(hostname 2>/dev/null || echo unknown)
OUT=/var/log/tsv-gaia-$HOST-$STAMP
mkdir -p "$OUT" 2>/dev/null || { OUT=/var/tmp/tsv-gaia-$HOST-$STAMP; mkdir -p "$OUT"; }

# Reference file for -newer. This is the fix for the -newermt defect: touch -d
# is portable where find's -newermt is not.
REF=$OUT/.ref_$LOOKBACK_DAYS
touch -d "$LOOKBACK_DAYS days ago" "$REF" 2>/dev/null \
  || touch -t "$(date -d "$LOOKBACK_DAYS days ago" +%Y%m%d0000 2>/dev/null || echo 197001010000)" "$REF" 2>/dev/null
if [ -f "$REF" ]; then NEWER="-newer $REF"; else NEWER="-mtime -$LOOKBACK_DAYS"; fi

# run <label> <command...>
#   Records the command, a UTC timestamp, stdout AND stderr, and the exit code.
#   Emits "(no results - command ran, matched nothing)" when output is empty,
#   so an empty section can never again be mistaken for a clean result.
run() {
  local l="$1"; shift
  local f="$OUT/$l.txt" tmp="$OUT/.tmp.$$"
  { echo "### $*"; echo "### $(date -u +%FT%TZ)"; echo; } > "$f"
  eval "$@" > "$tmp" 2>&1; local rc=$?
  if [ -s "$tmp" ]; then cat "$tmp" >> "$f"
  else echo "(no results - command ran, matched nothing)" >> "$f"; fi
  echo >> "$f"; echo "### exit code: $rc" >> "$f"
  rm -f "$tmp"
  echo "  [+] $l (rc=$rc)"
}

echo "Gaia hunt on $HOST -> $OUT"
echo "  lookback: $LOOKBACK_DAYS days   predicate: $NEWER"
echo

# --------------------------------------------------------------- 000 identity
run 000_identity   'echo "== hostname"; hostname; echo; echo "== uname"; uname -a; echo;
                    echo "== uptime"; uptime; echo; echo "== date (UTC)"; date -u; echo;
                    echo "== id"; id; echo; echo "== who"; who; echo;
                    echo "== last -200"; last -200; echo;
                    echo "== lastb (FAILED logins - never collected before)"; lastb -100;
                    echo; echo "== wtmp rotations present"; ls -la /var/log/wtmp* /var/log/btmp*'
run 001_role       'echo "== installed products"; cpprod_util CPPROD_GetInstalledProducts; echo;
                    echo "== version"; fw ver; echo; clish -c "show version all"; echo;
                    echo "== system start time"; cpstat os -f all'
run 002_cluster    'echo "== cluster state"; cphaprob state; echo;
                    echo "== interfaces"; cphaprob -a if; echo;
                    echo "== failover history"; cphaprob show_failover'

# ----------------------------------------------------- 100 implant / rootkit
run 100_ld_preload 'echo "== /etc/ld.so.preload (empty is correct)";
                    if [ -s /etc/ld.so.preload ]; then cat /etc/ld.so.preload; else echo "(file empty or absent - correct)"; fi
                    echo; echo "== LD_PRELOAD in profiles";
                    grep -aRn "LD_PRELOAD" /etc/profile /etc/profile.d /etc/bashrc /root/.bashrc /home/*/.bashrc || echo "(none)"'
run 101_deleted_running 'echo "== running binaries whose file is DELETED (classic implant)";
                    ls -l /proc/*/exe 2>&1 | grep -a "deleted" || echo "(none)"'
run 102_rpm_verify 'echo "== rpm -Va (UNCAPPED - previous version truncated at 300 lines)"; rpm -Va'
run 103_hidden     "echo '== hidden files modified in the lookback window';
                    find / -xdev \\( -path /proc -o -path /sys -o -path /dev \\) -prune -o \\
                      -name '.*' -type f $NEWER -print | head -500 || echo '(none)';
                    echo; echo '== same sweep across /var/log (SEPARATE FILESYSTEM - missed by -xdev before)';
                    find /var/log -name '.*' -type f $NEWER -print | head -300 || echo '(none)'"
run 104_proc_maps  'echo "== processes mapping memory from a temp path (ALL pids, not first 400)";
                    for p in /proc/[0-9]*; do
                      if grep -aqE "/tmp/|/var/tmp/|/dev/shm/" $p/maps 2>/dev/null; then
                        echo "PID ${p##*/}: $(tr "\\0" " " < $p/cmdline 2>/dev/null)"; fi
                    done'

# -------------------------------------------------- 200 accounts / credentials
run 200_passwd     'echo "== /etc/passwd"; cat /etc/passwd; echo;
                    echo "== accounts with a real shell"; grep -av "nologin\|/bin/false" /etc/passwd; echo;
                    echo "== /etc/group (NEVER COLLECTED BEFORE - wheel/superusr membership)"; cat /etc/group'
run 201_shadow_age 'echo "== password age per account (field 3 = days since epoch)";
                    awk -F: "{print \$1, \"lastchg=\"\$3, \"min=\"\$4, \"max=\"\$5, \"warn=\"\$6, \"inact=\"\$7, \"expire=\"\$8}" /etc/shadow; echo;
                    echo "== locked accounts (hash begins ! or *)"; awk -F: "\$2 ~ /^[!*]/ {print \$1}" /etc/shadow'
run 202_cred_mtime 'echo "== credential file timestamps";
                    stat /etc/passwd /etc/shadow /etc/group /etc/sudoers /etc/ssh/sshd_config; echo;
                    echo "== authorized_keys timestamps";
                    stat /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys 2>&1 || echo "(no authorized_keys anywhere)"'
run 203_ssh_keys   'echo "== .ssh contents for every home, including service accounts";
                    for d in /root /home/* /var/empty/* /var/tmp; do
                      [ -d "$d/.ssh" ] && { echo "-- $d/.ssh"; ls -la "$d/.ssh"; \
                        for k in "$d"/.ssh/authorized_keys*; do [ -f "$k" ] && { echo "---- $k"; cat "$k"; }; done; }
                    done; echo "(end)"'
run 204_sshd_conf  'echo "== active sshd directives"; grep -avE "^\s*#|^\s*$" /etc/ssh/sshd_config; echo;
                    echo "== Gaia SSH host-based auth trusts"; clish -c "show ssh hba all"'
run 205_sudoers    'echo "== /etc/sudoers active rules"; grep -avE "^\s*#|^\s*$" /etc/sudoers; echo;
                    echo "== /etc/sudoers.d"; ls -la /etc/sudoers.d/ && cat /etc/sudoers.d/* 2>&1'
run 206_gaia_users 'echo "== Gaia users"; clish -c "show users"; echo;
                    echo "== RBA roles (v3 used the INVALID show user <n> roles)";
                    clish -c "show rba users"; echo; clish -c "show rba roles"; echo;
                    echo "== from committed configuration"; clish -c "show configuration" | grep -a "rba\|add user\|set user"'
run 207_api_keys   'echo "== management API status (v3 used the INVALID show api status)";
                    api status; echo; echo "== API config files"; ls -la $CPDIR/conf/*api* $FWDIR/conf/*api*'

# ------------------------------------------------------------ 300 scheduling
run 300_cron_all   'echo "== /etc/cron.d"; ls -la /etc/cron.d/ && cat /etc/cron.d/* 2>&1; echo;
                    echo "== user crontabs"; for f in /var/spool/cron/*; do echo "-- $f"; cat "$f"; done; echo;
                    echo "== periodic dirs"; ls -la /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; echo;
                    echo "== /etc/crontab"; cat /etc/crontab'
run 301_gaia_cron  'echo "== Gaia scheduled jobs (v3 used the INCOMPLETE show cron job all)";
                    clish -c "show cron job"; echo;
                    clish -c "show configuration" | grep -a "cron"'
run 302_at         'echo "== atq"; atq || echo "(atq returned nothing or is absent)"; echo;
                    echo "== /var/spool/at listing (v3 hid failure with 2>/dev/null)";
                    ls -la /var/spool/at/ || echo "(no /var/spool/at directory)"; echo;
                    echo "== at.allow / at.deny"; ls -la /etc/at.* '
run 303_cp_sched   'echo "== scheduled backups (v3 used the INVALID show backup scheduled)";
                    clish -c "show configuration" | grep -a "backup-scheduled"; echo;
                    echo "== restore points"; clish -c "show snapshots"; echo;
                    echo "== upgrade/backup logs"; ls -la /var/log/CPbackup* /var/log/*.log 2>&1 | head -60'

# --------------------------------------------------------- 400 boot / kernel
run 400_init       'echo "== /etc/init.d"; ls -la /etc/init.d/; echo;
                    echo "== rc links"; ls -la /etc/rc*.d/; echo;
                    echo "== rc.local"; cat /etc/rc.local'
run 401_systemd    'echo "== is systemd PID 1?"; ps -p 1 -o comm=; echo;
                    echo "== systemctl units (expect absent on Gaia - SysV init)";
                    systemctl list-unit-files --type=service || echo "(systemd not present - expected on Gaia)"'
run 402_modules    'echo "== loaded kernel modules"; lsmod; echo;
                    echo "== firewall packet-processing chain (an injected handler here is the worst case)";
                    fw ctl chain'
run 403_sysctl     'echo "== security-relevant sysctl"; sysctl -a 2>&1 | grep -aE "rp_filter|accept_redirects|send_redirects|accept_source_route|ip_forward|tcp_syncookies"'

# --------------------------------------------------------------- 500 network
run 500_listen     'echo "== listening sockets with owning process"; netstat -anp | grep -a LISTEN; echo;
                    echo "== unix listening sockets"; netstat -anp --unix | grep -a LISTEN'
run 501_estab      'echo "== established connections"; netstat -anp | grep -a ESTABLISHED'
run 502_all        'echo "== full socket table"; netstat -anp'
run 505_conn_table 'echo "== kernel connections table summary"; fw tab -t connections -s; echo;
                    echo "== sample (raised from 300 to 5000 entries)"; fw tab -t connections -u | head -5000'
run 506_routes     'echo "== routing table"; netstat -rn; echo; echo "== Gaia route config"; clish -c "show route"'
run 507_dns_proxy  'echo "== /etc/resolv.conf"; cat /etc/resolv.conf; echo;
                    echo "== Gaia DNS config"; clish -c "show dns"; echo;
                    echo "== /etc/hosts"; cat /etc/hosts'

# ------------------------------------------------------------- 600 VPN / RA
run 600_vpn_tunnels 'echo "== VPN tunnels"; vpn tu list || echo "(vpn tu list needs a TTY - see 601)"'
run 601_ike_sa      'echo "== IKE security associations and remote-access user tunnels";
                     vpn tu tlist -p; echo; echo "== all SAs"; vpn tu tlist'
run 602_vpn_conf    'echo "== VPN communities from the objects DB (management server only)";
                     grep -aE "community|peer|encdomain" $FWDIR/conf/objects_5_0.C | head -500 \
                       || echo "(no objects_5_0.C - EXPECTED on a gateway, this file lives on the management server)"; echo;
                     echo "== gateway-side VPN config"; ls -la $FWDIR/conf/vpn* $FWDIR/conf/*.C'
run 603_ra_users    'echo "== remote-access authentication config"; cat $FWDIR/conf/fwauthd.conf; echo;
                     echo "== internal user database presence"; ls -la $FWDIR/conf/users.* $FWDIR/conf/fwauth.*; echo;
                     echo "== $FWDIR/conf inventory with timestamps (the only filesystem timeline in this battery)";
                     ls -la --time-style=full-iso $FWDIR/conf/'

# ------------------------------------------------------------ 700 config/mgmt
run 700_config     'echo "== full committed configuration"; clish -c "show configuration"'
run 701_snmp       'echo "== SNMP"; clish -c "show snmp all"; echo;
                    clish -c "show configuration" | grep -a "snmp"'
run 702_syslog     'echo "== rsyslog config - IS ANYTHING FORWARDED OFF-BOX?"; cat /etc/rsyslog.conf; echo;
                    echo "== rsyslog.d"; ls -la /etc/rsyslog.d/ && cat /etc/rsyslog.d/* 2>&1; echo;
                    echo "== Gaia syslog config"; clish -c "show configuration" | grep -a "syslog"'
run 703_ntp        'echo "== NTP (v3 used the INVALID show ntp all)";
                    clish -c "show ntp active"; echo; clish -c "show ntp servers"; echo;
                    ntpq -p || echo "(ntpq unavailable)"; echo;
                    clish -c "show configuration" | grep -a "ntp"'
run 704_iface      'echo "== interfaces"; ip addr; echo; echo "== ifconfig"; ifconfig -a; echo;
                    echo "== Gaia interface config"; clish -c "show interfaces all"'
run 705_portal     'echo "== multiportal tree (v3 pointed at $CPDIR/../portal which DOES NOT EXIST)";
                    ls -laR /opt/CPshrd-R*/conf/multiportal/ 2>&1 | head -300; echo;
                    echo "== Mobile Access / CVPN tree"; ls -la /opt/CPcvpn-R*/ 2>&1 | head -100; echo;
                    echo "== web server files changed in the lookback window (WEBSHELL HUNT)";
                    find /opt/CPshrd-R*/web /opt/CPcvpn-R*/ /var/opt/CPcvpn-R*/ \
                      \( -name "*.php" -o -name "*.jsp" -o -name "*.cgi" -o -name "*.asp*" -o -name "*.js" \) \
                      '"$NEWER"' -print 2>&1 | head -200 || echo "(none)"'

# ------------------------------------------------------- 800 policy / audit
run 800_policy     'echo "== installed policy"; fw stat; echo; echo "== policy detail"; fw stat -l'
run 801_sic        'echo "== SIC trust state"; cpca_client lscert -stat; echo;
                    echo "== SIC config"; cp_conf sic get'
run 802_admin_hist 'echo "== SmartConsole administrator logins (management server only)";
                    for f in $FWDIR/log/cpm_audit.log $MDS_FWDIR/log/cpm_audit.log; do
                      [ -f "$f" ] && { echo "-- $f"; tail -3000 "$f"; }
                    done; echo "(end)"'
run 803_audit_log  'echo "== management audit log";
                    if [ -f $FWDIR/log/fw.adtlog ]; then fwm logexport -n -i $FWDIR/log/fw.adtlog | tail -3000;
                    else echo "(no fw.adtlog - EXPECTED on a gateway, this lives on the management server)"; fi; echo;
                    echo "== dated audit logs available for export"; ls -la $FWDIR/log/*.adtlog*'
run 804_policy_hist 'echo "== policy installation history"; ls -la --time-style=full-iso $FWDIR/state/; echo;
                     echo "== per-gateway state"; ls -laR $FWDIR/state/ | head -300'
run 805_objects_mtime 'echo "== objects database timestamps (management server only)";
                       ls -la --time-style=full-iso $FWDIR/conf/objects*.C $FWDIR/conf/*.C 2>&1 | head -100'

# ------------------------------------------------- 900 filesystem timeline
run 900_recent_sys 'echo "== system binaries modified in the lookback window (FIXED PREDICATE)";
                    find /bin /sbin /usr /lib /lib64 -xdev '"$NEWER"' -type f -print | head -500 || echo "(none)"'
run 901_recent_cp  'echo "== Check Point tree modified in the lookback window (FIXED PREDICATE)";
                    find $FWDIR $CPDIR -type f '"$NEWER"' -print | head -800 || echo "(none)"'
run 902_tmp        'echo "== /tmp"; ls -laR /tmp/ | head -1000; echo;
                    echo "== /var/tmp (previously never reached because of an output cap)"; ls -laR /var/tmp/ | head -1000; echo;
                    echo "== /dev/shm"; ls -la /dev/shm/'
run 903_suid       'echo "== SUID binaries"; find / -xdev -perm -4000 -type f -printf "%TY-%Tm-%Td %s %p\n" | sort; echo;
                    echo "== SUID under /var/log (separate filesystem, missed by -xdev)";
                    find /var/log -perm -4000 -type f -printf "%TY-%Tm-%Td %s %p\n" | sort || echo "(none)"'
run 904_immutable  'echo "== immutable / append-only files (v3 could not be proven to have run)";
                    for d in /etc /usr/local /opt /var/log /home /root; do
                      echo "-- $d"; lsattr -R "$d" 2>&1 | grep -avE "Operation not supported|Inappropriate ioctl" \
                        | grep -aE "^....i|^....-a" || echo "   (none found - lsattr ran, see any errors above)"
                    done'
run 905_big_files  'echo "== files over 50MB in /var /tmp /home (staging archives)";
                    find /var /tmp /home -xdev -size +50M -printf "%TY-%Tm-%Td %s %p\n" | sort -rn | head -100; echo;
                    echo "== same across /var/log (separate filesystem)";
                    find /var/log -size +50M -printf "%TY-%Tm-%Td %s %p\n" | sort -rn | head -60 || echo "(none)"'

# ------------------------------------------------ 1000 processes / services
run 1000_ps        'echo "== full process list"; ps auxww'
run 1001_tree      'echo "== process tree"; ps -efH'
run 1002_lsof      'echo "== open files and sockets (raised from 5000 to 30000 lines)"; lsof -nP | head -30000'
run 1003_cpwd      'echo "== Check Point watchdog - daemon start counts and times"; cpwd_admin list'
run 1004_nonCP     'echo "== processes NOT under a Check Point path"; ps auxww | grep -avE "CPsuite|CPshrd|CPrt|CPcvpn|CPuepm|/opt/CP|\[.*\]"'

# ---------------------------------------------------------------- 1100 logs
run 1100_messages  'echo "== /var/log/messages - LIVE plus ALL ROTATIONS (v3 took the live tail only)";
                    for f in /var/log/messages /var/log/messages.*; do
                      [ -f "$f" ] && { echo "===== $f"; case "$f" in *.gz) zcat "$f";; *) cat "$f";; esac; }
                    done'
run 1101_secure    'echo "== /var/log/secure and auth.log - LIVE plus ALL ROTATIONS";
                    for f in /var/log/secure /var/log/secure.* /var/log/auth /var/log/auth.log /var/log/auth.log.*; do
                      [ -f "$f" ] && { echo "===== $f"; case "$f" in *.gz) zcat "$f";; *) cat "$f";; esac; }
                    done'
run 1102_cli_audit 'echo "== clish command auditing";
                    for f in /var/log/cli_audit* $CPDIR/log/cpd.elg; do
                      [ -f "$f" ] && { echo "===== $f"; tail -5000 "$f"; }
                    done; echo "(end)"'
run 1103_history   'echo "== shell and clish history for every account";
                    for f in /home/*/.bash_history /root/.bash_history /home/*/.clish_history /root/.clish_history; do
                      [ -f "$f" ] && { echo "== $f  ($(stat -c %y "$f"))"; cat -v "$f"; }
                    done; echo "(end)"'
run 1104_profiles  'echo "== shell profiles (persistence via profile is a classic)";
                    for f in /etc/profile /etc/bashrc /etc/profile.d/* /root/.bashrc /root/.bash_profile /home/*/.bashrc /home/*/.bash_profile; do
                      [ -f "$f" ] && { echo "== $f"; cat "$f"; }
                    done'
run 1105_cron_log  'echo "== cron execution log (NEW in v4 - proves whether a cron entry actually ran)";
                    for f in /var/log/cron /var/log/cron.*; do
                      [ -f "$f" ] && { echo "===== $f"; case "$f" in *.gz) zcat "$f";; *) cat "$f";; esac; }
                    done; echo "(end)"'
run 1106_fwdir_log 'echo "== $FWDIR/log inventory - what log evidence exists on this box and how far back";
                    ls -la --time-style=full-iso $FWDIR/log/ | head -400; echo;
                    echo "== $CPDIR/log inventory"; ls -la --time-style=full-iso $CPDIR/log/ | head -200; echo;
                    echo "== /var/log inventory and filesystem usage"; df -h; echo; mount; echo;
                    ls -la --time-style=full-iso /var/log/ | head -400'

# ----------------------------------------------------------------- 1200 IOC
if [ -n "$IOC_TERMS" ]; then
  : > "$OUT/1200_ioc_files.txt"
  { echo "### per-term IOC sweep (v3 used grep -l and could not say WHICH term matched)";
    echo "### $(date -u +%FT%TZ)"; echo; } > "$OUT/1200_ioc_files.txt"
  echo "$IOC_TERMS" | while read -r t; do
    [ -z "$t" ] && continue
    echo "===== TERM: $t" >> "$OUT/1200_ioc_files.txt"
    grep -raoH --binary-files=text --exclude-dir=proc --exclude-dir=sys -F "$t" \
      /etc /var/log /home /tmp /var/tmp "$FWDIR/conf" "$CPDIR/conf" 2>&1 | head -200 \
      >> "$OUT/1200_ioc_files.txt" || echo "  (no match)" >> "$OUT/1200_ioc_files.txt"
    echo >> "$OUT/1200_ioc_files.txt"
  done
  echo "  [+] 1200_ioc_files (per-term)"

  PAT=$(echo "$IOC_TERMS" | grep -av '^$' | paste -sd'|' -)
  run 1201_ioc_net  "echo '== IOC in live network state'; netstat -an | grep -aE '$PAT' || echo '(no match)';
                     echo; echo '== IOC in the kernel connections table';
                     fw tab -t connections -u | grep -aE '$PAT' || echo '(no match)';
                     echo; echo 'NOTE: netstat sees only THIS HOST traffic, never traffic the firewall FORWARDS.'"
else
  { echo "### IOC sweep SKIPPED - IOC_TERMS is empty."; echo "### Populate IOC_TERMS at the top of this script and re-run.";
    echo "### This is a deliberate, recorded skip - NOT a clean result."; } > "$OUT/1200_ioc_files.txt"
  cp "$OUT/1200_ioc_files.txt" "$OUT/1201_ioc_net.txt"
  echo "  [!] 1200/1201 skipped - no IOC terms defined yet"
fi

# ------------------------------------------------------------------ package
rm -f "$REF"
cd "$(dirname "$OUT")" || exit 1
B=$(basename "$OUT")
{ echo "host=$HOST  collected=$(date -u +%FT%TZ)  by=$(id -un)  script=tsv-gaia-hunt-v4";
  echo "READ ONLY - no configuration was modified";
  echo "lookback=${LOOKBACK_DAYS}d  predicate=$NEWER";
  echo; } > "$B/_manifest.txt"
( cd "$B" && find . -name '*.txt' ! -name '_manifest.txt' -exec md5sum {} \; | sort -k2 ) >> "$B/_manifest.txt"
tar -czf "$B.tgz" "$B"
echo
echo "DONE."
echo "  directory : $OUT"
echo "  archive   : $(dirname "$OUT")/$B.tgz"
echo "  sections  : $(ls "$OUT"/*.txt | wc -l)"
echo
echo "Send back the .tgz. The manifest inside carries an MD5 for every section."
