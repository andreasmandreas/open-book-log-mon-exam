# Logging and Monitoring – Exam Study Guide

Dec 11, 2026 · @Andreas

## How the exam asks, and how to answer

The exam has 20 questions, mostly scenarios: you get a **config, a network diagram, log lines or command output**, and must work out what actually happens. Many are **select-all-that-apply**, so judge each option on its own. You rarely need history or vendor facts; you need to know **how things behave** well enough to trace them.

This guide is organised that way. Each section gives:

- **How it works**: the rules you apply when tracing.
- **What goes wrong**: the faults and traps the questions are built around.
- **Worked scenario**: a trace in the exam's style.

General method for any scenario:

1. **Read every given artefact** (each config box, the IPs and subnets on the diagram, the timedatectl output). Questions hide the key detail in one of them.
2. **Trace step by step**: line by line, hop by hop, rule by rule. Write down what survives each step.
3. **For each option, find the exact reason it's right or wrong.** Wrong options usually give a plausible but false *reason* ("port 514 can only be UDP", "Loki pulls logs like Prometheus").
4. **Match the fix to the problem**: reading vs changing vs losing data, protocol vs port vs permission, time zone vs clock drift.

Words like *always*, *only*, *guarantees* and *enough* are usually traps.

## 1. Syslog essentials

Every syslog message carries a **facility** (who sent it) and a **severity** (how important). Routing in rsyslog and syslog-ng is decided by these two values, so tracing questions start here.

### Severities (lower number = more severe)

| Code | Name | Code | Name |
| --- | --- | --- | --- |
| 0 | **emerg** | 4 | **warning** |
| 1 | **alert** | 5 | **notice** |
| 2 | **crit** | 6 | **info** |
| 3 | **err** | 7 | **debug** |

Memorise the order: **emerg, alert, crit, err, warning, notice, info, debug** ("Every Awesome Cisco Engineer Will Need Ice cream Daily"). Severity is chosen by the programmer, so it's an opinion, not a measurement.

### Facilities you'll see

`kern` (0), `user` (1, e.g. `logger`), `mail` (2), `daemon` (3), `auth` (4), `syslog` (5), `lpr` (6), `cron` (9), `authpriv` (10, sensitive auth such as sshd and sudo), `local0`–`local7` (16–23, custom apps).

### PRI number

PRI = facility × 8 + severity. Decode: facility = PRI ÷ 8 (whole part), severity = remainder.

- `<30>` → 30 = 3 × 8 + 6 → **daemon.info**
- `<34>` → 4 × 8 + 2 → **auth.crit**
- `<134>` → 16 × 8 + 6 → **local0.info**

### Message formats

- **RFC 3164 (BSD)**: `<34>Oct 11 22:14:15 host sshd[123]: message`
- **RFC 5424 (IETF)**: `<34>1 2026-10-11T22:14:15Z host app 123 ID47 [sd@1 key="v"] message`. Recognise it by the version `1` after the PRI, the ISO timestamp and the `[ ]` structured data.

### How a selector matches (the core tracing rule)

A selector is `facility.severity`. It matches that severity **and everything more severe**.

| Selector | Matches |
| --- | --- |
| `*.err` | Any facility, severity err, crit, alert, emerg |
| `*.info` | Any facility, everything except debug |
| `mail.*` | All mail messages, any severity |
| `*.info;mail.none` | Everything info or more severe, **except** mail |
| `kern.info;kern.!err` | Kernel info, notice, warning only (`!err` removes err and above) |
| `kern.=warning` | Exactly warning (rsyslog; `=` means only this level) |
| `daemon,lpr.debug` | Two facilities, same level |
| `*.emerg` | Emergencies only |

Two rules decide most questions:

1. A message is written to **every** rule it matches, not only the first one.
2. `none` on a facility **excludes** that facility from that whole line.

### Ports

| Service | Port |
| --- | --- |
| Syslog | **UDP 514** (TCP 514 in rsyslog/syslog-ng) |
| Syslog over TLS | **TCP 6514** |
| SNMP requests / traps | UDP 161 / UDP 162 |
| NTP | UDP 123 |
| NetFlow | UDP 2055 (common, not fixed) |

Classic syslog over UDP has **no delivery guarantee, no encryption and no source authentication**. That's why TCP and TLS exist.

## 2. rsyslog

rsyslog is the default syslog daemon on most Linux systems. Config: **/etc/rsyslog.conf** plus files in **/etc/rsyslog.d/**. Rules are read **top to bottom** and each message is checked against **every** rule.

### How it works

**Three syntaxes that can appear in one file:**

| Style | Example |
| --- | --- |
| Classic selector + action | `*.err /var/log/error` |
| Legacy `$` directives | `$ModLoad imtcp`, `$AllowedSender TCP, 192.168.10.0/24` |
| RainerScript (modern) | `module(load="imtcp")`, `input(type="imtcp" port="514")`, `action(type="omfwd" ...)` |

**Actions:**

| Action | Meaning |
| --- | --- |
| `/var/log/file` | Write to file |
| `@host:514` | Forward over **UDP** |
| `@@host:514` | Forward over **TCP** |
| `action(type="omfwd" target="10.0.5.40" port="5140" protocol="tcp")` | Forward (modern form): read target, port and protocol from it |
| `?TemplateName` | Write to a file whose name comes from a template (e.g. per host) |
| `& stop` or `& ~` | Stop processing this message (later rules never see it) |
| `username` / `*` | Write to a user's terminal / all users |

**Receiving (server side):** the server only accepts what its loaded inputs listen for.

- `module(load="imudp")` + `input(type="imudp" port="514")` → listens on **UDP** 514.
- `module(load="imtcp")` + `input(type="imtcp" port="514")` → listens on **TCP** 514.
- `$AllowedSender TCP, 127.0.0.1, 192.168.10.0/24` → only these sources may send over TCP (a separate `$AllowedSender UDP, …` line covers UDP). Check the client's IP against the subnet.
- Modules: `im*` = input, `om*` = output (`omfile`, `omfwd`, `ommysql`, `omelasticsearch`).

**Filters beyond facility/severity:**

- Property filter (starts with `:`): `:msg, contains, "error" /var/log/errors`. Operators: `contains`, `isequal`, `startswith`, `regex`, `ereregex`; `!contains` negates. Case-sensitive.
- Expression filter: `if $msg contains "error" then { action(type="omfile" file="/var/log/errors") stop }`.

**Queue for reliability (client):** `$ActionQueueType LinkedList`, `$ActionQueueFileName q`, `$ActionResumeRetryCount -1` keep messages on disk and retry while the server is down.

**TLS:** encrypts transport and authenticates both sides (port 6514, certificates from a CA). It protects the **network path only** (hop by hop); it doesn't stop fake content created on the sender, and it doesn't protect the local file.

### What goes wrong (forwarding checklist)

| Problem | Symptom |
| --- | --- |
| Client `@` (UDP) but server loads only `imtcp` | Nothing arrives from that client |
| Client `@@` (TCP) but server loads only `imudp` | Nothing arrives |
| Client sends to the wrong port (e.g. another service's port) | Nothing arrives where expected |
| Client IP outside `$AllowedSender` subnet | Server drops it, even though network routing works |
| Firewall on server blocks 514 | Nothing arrives (check "no firewall" in the question) |
| rsyslog not restarted after config change | Old behaviour continues |
| `& stop` placed before a later rule | Later rule never sees the message |

Traps: TCP works fine on port 514. Clients in another subnet do **not** need UDP; they need routing and an allowed source. Adding a host to `$AllowedSender TCP` does nothing for a client that sends UDP.

### Worked scenario: routing

```
*.err                          /var/log/error
*.info;mail.none;authpriv.none /var/log/messages
authpriv.*                     /var/log/secure
mail.*                         /var/log/maillog
kern.info;kern.!err            /var/log/kernel-info
```

| Message | error | messages | secure | maillog | kernel-info |
| --- | --- | --- | --- | --- | --- |
| authpriv.notice | No (notice is less severe than err) | No (authpriv.none) | **Yes** | No | No |
| mail.err | **Yes** | No (mail.none) | No | **Yes** | No |
| kern.warning | No | **Yes** | No | No | **Yes** (warning is below err) |

### Worked scenario: forwarding

logsrv (192.168.10.10) loads only `imtcp` port 514 and has `$AllowedSender TCP, 127.0.0.1, 192.168.10.0/24`.

- web01 192.168.10.21, `*.* @192.168.10.10:514` → UDP, server has no UDP input → **nothing arrives**. Fix: `@@`.
- app01 192.168.10.22, `*.* @@…` → TCP, allowed subnet → **arrives**.
- db01 192.168.20.31, `*.* @@…` → TCP and routed fine, but 192.168.20.0/24 is **not an allowed sender** → dropped. Fix: add 192.168.20.0/24 to `$AllowedSender TCP`.

## 3. syslog-ng

syslog-ng is an alternative syslog daemon with a C-like config (**/etc/syslog-ng/syslog-ng.conf**, first line `@version: …`, statements end with `;`, everything case-sensitive).

**Why `@version` matters:** it tells syslog-ng which version's config syntax and defaults the file is written for, so it must be the first line of syslog-ng.conf. Without it, syslog-ng assumes an old 2.x config and runs in compatibility mode with warnings; if it is older than the installed syslog-ng, syslog-ng warns and may keep the old default behaviour. Versioned configs were introduced in syslog-ng 3.0. Files pulled in with `@include` are snippets and must not contain their own `@version`: they follow the main file's version. Don't confuse it with the `1` after the PRI in an RFC 5424 message, which is the syslog protocol version.

### How it works

The model is **source → filter → destination, wired together by `log { }` statements**. Sources, filters and destinations do nothing on their own; only a `log` statement connects them.

```
source s_src      { system(); internal(); };          # local OS logs + syslog-ng's own
source s_net      { network(transport("tcp") port(601)); };
destination d_auth { file("/var/log/auth.log"); };
destination d_remote { network("10.0.0.5" transport("tcp") port(514)); };
filter f_auth     { facility(auth, authpriv); };
filter f_crit     { level(crit..emerg); };
log { source(s_src); filter(f_auth); destination(d_auth); };
```

Tracing rules:

1. **Every `log { }` statement is evaluated separately.** A message can match several and be written to several files.
2. Inside one `log { }`, **all** filters must pass (AND). Several filters in one filter statement combine with `and`, `or`, `not`.
3. `level(a..b)` is an inclusive range from less severe to more severe: `level(info..emerg)` = everything except debug; `level(crit..emerg)` = crit, alert, emerg; `level(warning)` = warning only.
4. `not facility(auth, authpriv)` removes those facilities from that path.

Other filter functions: `host()`, `program()`, `match("text" value("MESSAGE"))`, `message()`, `netmask(192.168.10.0/24)`, `source()`.

Useful extras: templates (`template("${R_ISODATE} ${HOST} ${MESSAGE}\n")`; `R_` macros = time received, without `R_` = time in the message), parsers (`csv-parser()`, `regexp-parser()`), `disk-buffer()` to keep messages while a destination is down, `flow-control` (only works over TCP), TLS via `transport("tls")` + `tls(key-file() cert-file() ca-dir())`.

### What goes wrong

- A message matches two paths and lands in two files (often the intended trap answer).
- A filter is defined but never used in a `log { }` statement, so it has no effect.
- `level(crit)` vs `level(crit..emerg)`: the first is crit only.
- Source protocol doesn't match the sender (client sends UDP, source is `network(transport("tcp"))`).

### Worked scenario

```
filter f_auth   { facility(auth, authpriv); };
filter f_cron   { facility(cron); };
filter f_crit   { level(crit..emerg); };
filter f_syslog { level(info..emerg) and not facility(auth, authpriv); };
log { source(s_src); filter(f_auth);   destination(d_auth); };     # auth.log
log { source(s_src); filter(f_cron);   destination(d_cron); };     # cron.log
log { source(s_src); filter(f_crit);   destination(d_crit); };     # critical.log
log { source(s_src); filter(f_syslog); destination(d_syslog); };   # syslog
```

| Message | auth.log | cron.log | critical.log | syslog | Result |
| --- | --- | --- | --- | --- | --- |
| authpriv.info | Yes | No | No | No (auth excluded) | auth.log only |
| cron.info | No | Yes | No | Yes | cron.log + syslog |
| kern.crit | No | No | Yes | Yes (crit is inside info..emerg) | critical.log + syslog |

## 4. Linux logs and journald

### Where things are

| File | Contents |
| --- | --- |
| `/var/log/auth.log` (Debian/Ubuntu), `/var/log/secure` (RHEL) | SSH logins, sudo, authentication |
| `/var/log/syslog` or `/var/log/messages` | General system messages |
| `/var/log/kern.log` | Kernel messages, iptables LOG output |
| `/var/log/wtmp` / `/var/log/btmp` | Logins (`last`) / failed logins (`lastb`) |
| `/var/log/journal/` | Persistent journald storage (exists only if configured) |

### Reading auth.log lines

| Line | Meaning |
| --- | --- |
| `Accepted password for teacher from 10.0.0.15 port 50110 ssh2` | Successful password login |
| `Accepted publickey for backup from 10.0.0.99` | Successful key login |
| `Failed password for root from 203.0.113.7` | Wrong password for an existing account |
| `Failed password for invalid user admin from …` | Login attempt for a **non-existent** account (scanning, guessing) |
| `Invalid user Winter2026! from 10.0.0.15` | Someone typed a **password into the username field**: the password is now in the log |
| `Connection closed by invalid user admin … [preauth]` | Disconnected before authenticating |
| `sudo: teacher : TTY=pts/0 ; PWD=/home/teacher ; USER=root ; COMMAND=/usr/bin/tail /var/log/auth.log` | teacher ran a command as root |

Many failures followed by an `Accepted` from the same IP = a password guess that worked.

### File permissions and log confidentiality

`-rw-r--r-- 1 syslog adm 48211 Dec 3 09:20 /var/log/auth.log` means owner **syslog** read/write, group **adm** read, **others read**. With `r` for others, every user (even `student` with uid 1003 in no special group) can read it, including any leaked password.

| Fix for "too many people can read the log" | Works? |
| --- | --- |
| `chmod 640 auth.log` and put the allowed people in the group (adm or a logs group) | **Yes**: owner rw, group r, others nothing |
| `chattr +a` (append-only) | No: stops modification, not reading |
| Delete the lines with `sed` / a text editor | No: destroys evidence and doesn't prevent the next leak |
| Send logs to a central server over TLS | No: protects the network copy, the local file is still readable |

Permission digits: r = 4, w = 2, x = 1 per owner/group/others; 640 = rw- r-- ---, 644 = rw- r-- r--, 600 = rw- --- ---.

### journald and journalctl

systemd-journald stores logs in a **binary** journal, in **RAM by default** (lost at reboot) unless `/var/log/journal` exists or `Storage=persistent` is set. It runs alongside rsyslog.

| Command | Shows |
| --- | --- |
| `journalctl -u sshd` | One unit |
| `journalctl -f` | Follow live |
| `journalctl -b` / `-b -1` | This boot / previous boot |
| `journalctl -p err` | err and more severe |
| `journalctl --since "2026-12-03 09:00" --until "1 hour ago"` | Time range |
| `journalctl -k` | Kernel only |
| `journalctl -o verbose` | Every field of each entry |
| `journalctl SYSLOG_IDENTIFIER=sshd` | Filter by a field |

### Spotting forged entries (very likely exam topic)

Any local process can write a log line that *claims* to be from sshd: `logger -t "sshd[2177]" "Accepted publickey for backup …"`. In `journalctl -o verbose`, compare two kinds of fields:

| Set by the sender (can be faked) | Added by journald (trusted, start with `_`) |
| --- | --- |
| `SYSLOG_IDENTIFIER`, `SYSLOG_PID`, `MESSAGE` | `_PID`, `_UID`, `_COMM`, `_EXE`, `_SYSTEMD_UNIT` |

Genuine sshd entry: `_COMM=sshd`, `_EXE=/usr/sbin/sshd`, `_UID=0`, `_PID` equals `SYSLOG_PID`. Forged entry: `_COMM=logger`, `_EXE=/usr/bin/logger`, `_UID=1000` → written with **logger by the user with UID 1000**, whatever the message says.

What does **not** prevent forgeries: uninstalling logger (any process can write to /dev/log), or TLS forwarding (the fake is forwarded faithfully). What helps: trusting the `_` fields, **Forward Secure Sealing** (`journalctl --setup-keys` / `--verify`) to detect later tampering, and limiting who has shell access.

### logrotate

Rotates logs so they don't fill the disk: renames the current file, starts a new one, compresses and deletes old ones. Config **/etc/logrotate.conf** + **/etc/logrotate.d/**, run daily by cron.

```
/var/log/app.log {
    weekly          # how often
    rotate 4        # keep 4 old files
    compress
    delaycompress   # don't compress the newest old file yet
    missingok
    notifempty      # skip empty logs
    create 0640 syslog adm   # new file's permissions
}
```

Security angle: an attacker who knows rotation is size-based can flood the log until their entries are rotated away and deleted.

### Other basics

- **Never open logs in a text editor**: it can change the file and its timestamps, ruining it as evidence. Use `less`, `tail`, `grep`.
- `logger -p user.info -t mytag "text"` writes a test message (facility.severity, tag).
- systemd is PID 1; services are units (`systemctl status|restart rsyslog`). After changing rsyslog config, restart it.

## 5. Reading logs with commands

### How to trace a pipeline

Number the input lines, then apply each command left to right and note which lines survive. `head`/`tail` act on what is left at that point, not on the original file.

| Command | Effect |
| --- | --- |
| `grep "text" f` | Keep lines containing text (case-sensitive) |
| `grep -i` | Ignore case |
| `grep -v` | Keep lines that do **not** match |
| `grep -c` | Print the count instead of lines |
| `grep -E 'a\|b'` | Extended regex: a OR b (`egrep` = same) |
| `grep -w` / `-o` / `-n` | Whole word / only the match / line numbers |
| `zgrep` | grep inside .gz (rotated) files |
| `tail -n 2` / `head -n 2` | Last / first 2 lines |
| `tail -f` | Follow a file live |
| `sort` | Sort alphabetically; `-n` numeric, `-r` reverse, `-u` unique |
| `uniq` | Remove **adjacent** duplicates (so sort first); `uniq -c` adds counts |
| `wc -l` | Count lines |
| `cut -d: -f1` | Field 1 split on `:` |
| `awk '{print $1}'` | Field 1 split on whitespace |
| `tr -d '"'` | Delete a character |
| `sed 's/a/b/g'` | Replace a with b; never changes the file without `-i` |

### Worked scenario

```
1 Accepted publickey for backup from 10.0.0.99
2 Failed password for root from 203.0.113.7
3 Failed password for root from 203.0.113.7
4 Failed password for invalid user admin from 203.0.113.7
5 Connection closed by invalid user admin 203.0.113.7 [preauth]
6 Failed password for teacher from 10.0.0.15
7 Accepted password for teacher from 10.0.0.15
8 Failed password for invalid user test from 198.51.100.23
9 sudo: teacher : ... COMMAND=/usr/bin/tail /var/log/auth.log
10 Failed password for root from 198.51.100.23
```

`grep "Failed password" auth.log | grep -v "invalid user" | tail -n 2`

1. "Failed password" → 2, 3, 4, 6, 8, 10
2. not "invalid user" → 2, 3, 6, 10
3. last two → **6 and 10**

Variations to practise on the same lines:

- `grep -c "Accepted" auth.log` → 2
- `grep "invalid user" auth.log | wc -l` → 3 (lines 4, 5, 8)
- `grep "203.0.113.7" auth.log | head -n 1` → line 2
- `grep -i "FAILED" auth.log | grep root | wc -l` → 3 (lines 2, 3, 10)

### awk and the web access log

```
192.168.1.100 - - [10/Jan/2024:13:55:36 +0000] "GET /index.html HTTP/1.1" 200 2326 "-" "Mozilla/5.0"
     $1              $4            $5      $6        $7         $8      $9   $10
```

$1 client IP, $6 method (with a `"`), $7 path, **$9 status code**, $10 bytes, `$NF` last field.

| Pipeline | Result |
| --- | --- |
| `awk '{print $1}' access.log \| sort \| uniq -c \| sort -rn \| head` | Top client IPs (top talkers), count first |
| `awk '{print $9}' access.log \| sort \| uniq -c \| sort -rn` | Count of each status code |
| `awk '$9 == 404 {print $7}' access.log \| sort \| uniq -c \| sort -rn` | Most requested missing pages |
| `awk '{print $1}' access.log \| sort -u \| wc -l` | Number of unique IPs |
| `awk '{s+=$10} END {print s}' access.log` | Total bytes |
| `awk -F: '{print $1}' /etc/passwd` | Usernames (separator `:`) |

`NR` = line number, `NF` = number of fields, `BEGIN{}` runs before input, `END{}` after.

### Regex

| Token | Meaning |
| --- | --- |
| `.` | Any one character |
| `*` / `+` / `?` | 0 or more / 1 or more / 0 or 1 of the previous item |
| `^` / `$` | Start / end of line |
| `[abc]`, `[0-9]` | One character from the set |
| `[^#]` | One character **not** in the set |
| `a\|b` (basic) or \`a | b`  ( `-E\`) |
| `\.` | A literal dot |

Examples: `^[^#]` = lines not starting with `#`; `\.[0-9]+$` = a dot and digits at the end of the line; `fatal .* error` needs "fatal ", anything, " error". Attack indicators: `UNION|SELECT|%27` (SQL injection), `\.\./` (directory traversal), `<script>` (XSS), user agent `Nikto`/`sqlmap` (scanner).

Remember: a high count or a 404 is something to look at, not proof of an attack.

## 6. Time and NTP

Correlating logs from several hosts only works if their clocks agree. NTP keeps them synchronised, so events can be put in the right order.

### How it works

- **NTP uses UDP 123.** The server must allow incoming 123/udp (`ufw allow 123/udp`); clients send requests to it.
- Typical design: **one internal NTP server** (e.g. ntp01) gets time from public pools (`pool 0.europe.pool.ntp.org iburst`); all other hosts get time from ntp01. Only ntp01 needs Internet access.
- Client config: `server ntp01 prefer iburst` = use ntp01 as the preferred source, `iburst` = sync quickly at start. The name ntp01 must resolve: via DNS or a line in **/etc/hosts** (`10.0.0.5 ntp01`).
- Clocks drift continuously, so the NTP service must **keep running**. `ntpdate` sets the time **once**.
- Strata: 0 = reference clock (atomic/GPS), 1 = server attached to it, 2+ = further down, **16 = unsynchronised**. NTPv3+ supports authentication.
- On systemd systems: `timedatectl` shows status; `systemd-timesyncd` is the built-in client.
- NTP only distributes time. It does not receive or timestamp logs.

### Reading timedatectl

```
               Local time: Mon 2026-12-07 14:02:10 EET
           Universal time: Mon 2026-12-07 12:02:10 UTC
                Time zone: Europe/Tallinn (EET, +0200)
System clock synchronized: no      <- clock may have drifted
              NTP service: inactive <- nothing is correcting it
```

### Clock drift or time zone?

Find the **same event** in two logs (same source IP and port) and compare.

| Difference | Likely cause |
| --- | --- |
| Whole hours (e.g. exactly 2 h) | **Time zone** (one logs UTC, one local) |
| Seconds to minutes, host shows `synchronized: no` | **Clock drift**: that host isn't using NTP |
| Order impossible (login logged before the connection was opened) | The unsynced clock is wrong in that direction |

Fix for drift: point the host at the same NTP server as the trusted host and enable the service. Fix for time zones: normalise all timestamps to UTC before correlating.

### Worked scenario

fw01 (synced to ntp01) logs the SYN from 203.0.113.7 port 40112 at **10:15:03**. web01 logs `Accepted password for root from 203.0.113.7 port 40112` at **10:11:52**. web01: `synchronized: no`, `NTP service: inactive`.

The login can't happen before the connection starts, so web01's clock is **about 3 minutes behind**. Not a time zone issue (that would be hours). No sign of tampering. Fix: make web01 use ntp01 and enable NTP.

### True/false patterns

| Statement | Verdict |
| --- | --- |
| Clients ask ntp01 over UDP 123, so 123/udp is allowed on ntp01 | True |
| NTP keeps the clocks in sync so log times can be compared and ordered | True |
| `server ntp01` makes ntp01 the time source; /etc/hosts gives the name its address | True |
| Setting the clock once with ntpdate is enough | False: clocks drift |
| Hosts send logs to the NTP server, which adds the correct time | False |
| Every client must also reach the public NTP servers | False: only ntp01 does |

## 7. Log pipelines and the observability stack

Questions here show several servers with ports and configs. Trace the data hop by hop and check that **protocol, port and direction** match at every hop.

### Who does what

| Component | Role | Direction | Usual port |
| --- | --- | --- | --- |
| rsyslog / syslog-ng | Collect and forward syslog | **Push** to next hop | 514 (UDP/TCP), 6514 TLS |
| **Fluentd** | General log collector/router: receives, tags, filters, sends on | Receives pushes, pushes onward | syslog input set in config (e.g. 5140); forward input **24224** |
| **Fluent Bit** | Lightweight Fluentd (C, low memory) for nodes, often feeding Fluentd | Push | – |
| **Loki** | Log store, "Prometheus for logs", queried with **LogQL** | **Receives pushes** (from Fluentd, Alloy, Promtail). Never pulls | **3100** |
| **Prometheus** | Metrics store, queried with **PromQL** | **Pulls (scrapes)** targets' `/metrics` | **9090** |
| node\_exporter | Exposes host metrics for Prometheus | Gets scraped | **9100** |
| Alertmanager | Sends Prometheus alerts (email, Slack) | Receives from Prometheus | 9093 |
| **Grafana** | Dashboards; queries Loki, Prometheus, Mimir | Reads | **3000** |
| Mimir | Long-term storage for Prometheus metrics | Prometheus pushes via `remote_write` | – |

Key contrasts: **Prometheus pulls metrics**, everything in the log chain **pushes**. Prometheus has nothing to do with logs; Loki stores no metrics. A host missing from Prometheus's scrape targets is never scraped.

### Reading a Fluentd config

```
<source>
  @type syslog         # receive syslog
  port 5140            # on this port
  <transport tcp>      # over TCP (default is UDP)
  </transport>
  tag syslog           # events get tags like syslog.<facility>.<severity>
</source>
<match syslog.**>      # route events whose tag starts with syslog.
  @type loki           # send to Loki
  url http://127.0.0.1:3100
  extra_labels {"job":"syslog"}
</match>
```

`<source>` = input, `<filter>` = modify (e.g. `grep`, `record_transformer`), `<match>` = output, `@type` = plugin. Every event has a **tag** (routing), a **time** and a **record** (JSON fields).

### Loki: labels vs log lines

Loki indexes **only labels**. Each unique combination of labels is a separate **stream**; the log lines themselves are compressed and not indexed.

- Good labels: few, low-cardinality values (`job`, `host`, `level`).
- Bad labels: client IP, URL, user ID, request ID. Each new value creates a new stream, so the index grows and queries get slower and costlier.
- Search the content with a line filter instead: `{job="nginx"} |= "203.0.113.7"`.
- Other LogQL: `{job="app"} | json | status >= 500`; `sum by (host) (rate({job="sshd"} |= "Failed password" [5m]))`.

### Worked scenario

web01 sends `action(type="omfwd" target="10.0.5.40" port="5140" protocol="tcp")`; db01 sends to the same host on **port 3100**. Fluentd on loki01 listens for syslog on 5140/TCP and pushes to Loki on 127.0.0.1:3100.

- web01 → 5140 → Fluentd → Loki → appears in Grafana.
- db01 → 3100 is **Loki's HTTP push API**, which doesn't accept raw syslog → nothing ever arrives. Fix: send to 5140.
- Wrong explanations: "Loki pulls from hosts" (it doesn't), "Fluentd's syslog input only accepts UDP" (this one has `<transport tcp>`), "Prometheus must scrape the logs first" (Prometheus is metrics only).

### Docker logs in one line

Containers should log to stdout/stderr; `docker logs <id>` reads them. The **fluentd logging driver** sends container logs to Fluentd's forward input on port 24224.

## 8. Monitoring protocols: SNMP, NetFlow, packet capture

### SNMP

The **manager (NMS)** polls **agents** on devices; agents also send unsolicited notifications. What can be asked is defined in the **MIB**; each object has an **OID** (e.g. `1.3.6.1.2.1.1.3.0` = sysUpTime, `…1.1.5.0` = sysName).

| Operation | Direction | Port | Notes |
| --- | --- | --- | --- |
| GET / GETNEXT / GETBULK | Manager → agent | **UDP 161** | Read values; GETNEXT is how `snmpwalk` works |
| SET | Manager → agent | UDP 161 | Change a writable value |
| **TRAP** | Agent → manager | **UDP 162** | Unsolicited, **not acknowledged** |
| **INFORM** | Agent → manager | UDP 162 | Like a trap but **acknowledged** |

| Version | Security |
| --- | --- |
| v1, v2c | **Community string** (shared password, e.g. `public`), sent in **plain text**; read-only or read-write |
| **v3** | **Users** instead of communities; levels noAuthNoPriv, authNoPriv (authentication), **authPriv** (authentication + encryption) |

What goes wrong: wrong community string or version → no answer; UDP 161 blocked → polling fails but traps (162) may still arrive; v2c on an untrusted network → community string can be sniffed. Best practice: SNMPv3 authPriv + ACLs. Command: `snmpwalk -v2c -c public 10.0.0.1`.

### NetFlow (flows)

A **flow** summarises one direction of a conversation by its key: src IP, dst IP, src port, dst port, protocol (+ interface, ToS in Cisco's 7-key version). The record holds **packet and byte counts and start/end times, never the payload**.

- **Exporter** (router/switch/probe) builds flows and sends them over **UDP** (often 2055) → **collector** stores them → **analyser** queries them.
- v5 = fixed format; **v9 / IPFIX** = template-based (the collector needs the template first); **sFlow** = sampled.
- One long connection can produce several records (active timeout); one export packet holds many records.

### Flows vs packets

| Question | Flows | Packet capture (PCAP) |
| --- | --- | --- |
| Who talked to whom, how much, how often | Yes, cheaply | Yes, expensively |
| Top talkers on a big network, long retention | **Best** | Too costly |
| The URL, password or command sent | No | **Yes** (if not encrypted) |
| Encrypted (TLS) traffic | Metadata still useful | Payload unreadable |

Patterns: many flows to many hosts on one port with no replies = **scanning / spam** (fan-out); one host contacted repeatedly at regular intervals in both directions = **beaconing / C2** (or normal polling); few flows with huge byte counts = **bulk transfer / exfiltration**. High bytes ≠ many flows.

### Packet capture

- A sensor only sees traffic at its position. Get visibility with a **TAP** (passive splitter, fail-safe) or a **SPAN / mirror port** on the switch.
- **Capture filter** (tcpdump/BPF, e.g. `tcpdump -i eth0 udp port 514 -w x.pcap`) decides what is **recorded**. **Display filter** (Wireshark, e.g. `ip.src == 10.0.0.5 && tcp.dstport == 25`) only decides what is **shown**.
- `tcp.flags.syn == 1 && tcp.flags.ack == 0` = connection attempts only. Unanswered SYNs prove attempts, not delivered data.
- Syslog over UDP 514 is plain text: anyone sniffing the path can read it.

### Monitoring tools (recognise the idea)

Agent-based = software installed on the target (Zabbix agent, node\_exporter); **agentless** = server queries with protocols the device already speaks (SNMP, SSH, WMI). PRTG counts **sensors**; Cacti graphs SNMP data with RRDtool; Nagios/Zabbix check availability and alert; ntopng shows top talkers from packets or flows.

## 9. Filtering, normalization and correlation

Automated log analysis runs in this order: **raw logs → filtering → normalization → correlation → action** (alert, report, storage). Questions usually describe a check and ask what kind it is.

### The steps

- **Filtering**: decide what to keep. Safe to drop from analysis: debug output, health checks, repeated identical messages. Never drop: authentication success/failure, privilege changes, config changes, audit trails, anything regulation requires. "Dropping" means moving out of the analysis path to cheap storage, not deleting. **Artificial ignorance** (Marcus Ranum): filter out everything known to be harmless and look at what's left.
- **Normalization**: parse each vendor's format and map its fields to **one common schema** (e.g. `SRC=`, `src`, `client` all become `src_ip`). The result is called an **event**. Includes **categorization** (vendor code "ID 6856" → "login failure") and converting timestamps. Keep the raw message too, as evidence.
- **Correlation**: connect events so that individually unimportant ones reveal something bigger.

### Micro-level vs macro-level correlation

| Type | Uses | Examples |
| --- | --- | --- |
| **Micro-level** (atomic) | Only the fields of the events themselves | Portscan AND firewall reject with the same src and dst; count how many distinct hosts one IP tried in a minute (counting); N failed logins then a success |
| **Macro-level** (fusion) | Events **plus outside context** | Login checked against **office hours, holidays, maintenance windows**; IDS alert checked against **vulnerability scan** results; source IP on a **watch list**; OS fingerprint/asset data; geo-location |

Test: does the check need information that is not in the log events? Yes → macro. No → micro.

Correlation can be **rule-based** (explicit conditions) or **statistical** (deviation from a baseline). Engines that remember earlier events are **stateful** and use **timeouts** to forget old state.

### Worked scenario: classify the check

Events: 02:10 IDS portscan 203.0.113.50 → 10.0.0.21; 02:10 two firewall rejects from the same IP; 02:14 VPN login success by hr.assistant. Office hours Mon–Fri 08–18.

| Check | Type |
| --- | --- |
| Alert on the VPN login because Saturday 02:14 is outside office hours | **Macro-level** (business-hours context) |
| Count how many hosts 203.0.113.50 tried within one minute | Micro-level (counting) |
| Map the IP fields of IDS and firewall messages to one `src_ip` field | Normalization |
| Fire whenever a portscan event occurs | Simple single-event rule (micro) |

### SEC (Simple Event Correlator)

Perl tool by Risto Vaarandi; rules match regex patterns and keep state in **contexts**.

```
type=Single
ptype=RegExp
pattern=portscan (\S+) -> (\S+)
desc=$0
action=create PORTSCAN_$1_$2
```

Rule types to recognise: **Single** (match → act), **SingleWithScript** (run a script, exit 0 → action, else action2), **SingleWithSuppress** (act once, ignore repeats for t seconds), **Pair** (two related events), **SingleWithThreshold** (N matches within a time window → act).

## 10. Statistics, baselines and reports

### How it works

- **Baseline** = what normal looks like for one measure (failed logins per hour, bytes out per day). Build it from **separate, clean historical data**: if the value you're judging is in its own baseline, it hides itself.
- **Threshold** = where a value leaves the baseline range. Always tied to a **time window** ("23 per hour", not "23").
- **Normal range = μ ± 2σ** (about 95% of values if the data is roughly bell-shaped; ±3σ ≈ 99.7%). Use it to judge **single values**.
- **Confidence interval** of the mean (μ ± 1.96·σ/√n) describes how well the **average** is known. It narrows with more data and must **not** be used to judge single events.
- **z-score** = (x − μ) / σ: how many standard deviations away. High = unusual, not proof of an attack.
- Log data is often skewed (many small values, a few huge) → **median and percentiles (p95, p99)** are safer than mean ± σ.
- **Windowing**: separate baselines for comparable periods (03:00 vs earlier 03:00s, weekday vs weekend). 40 logins can be normal at 10:00 and alarming at 03:00.
- **Top-N** (top talkers) finds the biggest; it misses low-and-slow attacks. **Count distinct** (one source failing on many systems) finds breadth.
- Rare ≠ malicious (weekly backup); ordinary ≠ safe (slow exfiltration).

### Worked arithmetic

Mean 10 failed logins/hour, σ = 3 → normal range 4–16. Values 5, 12, 15 are normal; **19 is flagged** (z = 3).

Mean 6, σ = 2 → range 2–10; 11 is outside. A CI of the mean like 5.3–6.7 is irrelevant for judging the single value.

### Alerts vs reports vs dashboards

| Channel | For |
| --- | --- |
| **Alert** | Needs action now (critical source went silent, strong attack signal) |
| **Report** (daily/weekly) | Review and trends: login failures per user, changes, top talkers |
| **Dashboard** | Interactive investigation |

Too many alerts → **alert fatigue**, real ones get ignored.

### Monitor the logging pipeline itself

A **silent log source looks exactly like a quiet network**. Watch for: sources that stop sending, ingestion lag, unparsed messages (rules silently stop matching), clock skew (correlation breaks).

### Error rates (OpenSearch/Kibana-style questions)

Error rate = failures ÷ requests **of the same population** (e.g. customer web requests for one service). Don't filter to errors first (the rate becomes 100%). Missing value ≠ zero. Tiny denominators (2 of 3 = 67%) give unstable rates.

## 11. Log security: match the defence to the attack

Most security questions give a problem and four fixes. Decide first **what is threatened**, then pick the defence that addresses exactly that.

| Threat | Means | Defences that work | Defences that don't |
| --- | --- | --- | --- |
| **Confidentiality**: someone *reads* logs they shouldn't | World-readable file; sniffing UDP 514; stolen DB password; secrets written into logs | File permissions (`chmod 640` + group); TLS for transport; restricted log-server accounts; don't log passwords | Append-only (`chattr +a`); deleting lines |
| **Integrity**: someone *changes, deletes selectively or fakes* entries | Edit/delete lines; `logger` fake messages; spoofed UDP syslog; ARP-spoofing man-in-the-middle | Central log copy; append-only files; hashes/signing (syslog-sign), WORM storage; TLS with mutual auth (stops network injection); journald `_` fields + Forward Secure Sealing | Encryption alone (protects reading, not changing); uninstalling logger |
| **Availability**: logs are *lost or unusable* | `rm /var/log/*`, `killall syslogd`; filling the disk so rotation removes evidence; flooding the network or log server; drowning analysts in fake alerts | **Real-time forwarding to a secured central server**; enough disk; rate limiting; TCP with queues | Local permissions (root bypasses them) |

Key facts:

- **Encryption protects confidentiality, not integrity.** TLS is hop-by-hop: it protects the network path, not the file on the source, and it forwards fake content faithfully.
- Root on the source can do anything locally, including removing `chattr +a`. Only an **off-host copy** survives.
- Classic UDP syslog has no source authentication: anyone on the network can inject messages that look like they come from a real host.
- Never edit logs to remove sensitive data: that destroys their value as evidence. Prevent the exposure (permissions) and change the leaked password instead.
- Logs used as evidence must be provably unchanged: keep hashes/copies, never open them in an editor.

### Decoys

**Honeypots** (e.g. Cowrie fake SSH) and a **fake log server** that no legitimate host contacts: any connection to it means an intruder is inside, with almost no false alarms. **Stealth logging** hides the real logging process (renamed daemon, kernel module) so an attacker's `killall syslogd` misses it.

### Incident review order

Identify sources → centralise copies → remove known-benign noise → **check timestamps and time zones** → focus on failures, changes, admin access → work backwards from now → correlate across logs → form and test theories.

## 12. Windows Event Log and Linux firewall basics

### Windows Event Log

Windows stores events in its own binary format (.evtx), viewed in **Event Viewer** or with PowerShell `Get-WinEvent`. Main logs: **Application**, **Security** (logons, privilege use, audit), **System** (OS, drivers, services), Setup, Forwarded Events. Agents can convert events to syslog for a central server.

| Event ID | Meaning |
| --- | --- |
| **4624** | Successful logon |
| **4625** | Failed logon |
| 4634 / 4647 | Logoff |
| 4720 / 4726 | Account created / deleted |
| 4740 | Account locked out |
| **1102** | **Security log cleared** (covering tracks) |
| 7045 | Service installed |

Pattern: many 4625 followed by a 4624 for the same account = a guess that succeeded.

### iptables in one screen

Default table **filter** with chains **INPUT** (to this host), **FORWARD** (through it), **OUTPUT** (from it). Rules are checked in order; the first terminating target decides.

| Target | Effect |
| --- | --- |
| ACCEPT | Let through |
| DROP | Discard silently |
| REJECT | Discard and send an error back |
| LOG | Write to the kernel log (kern.log) and **continue** to the next rule |

```
iptables -A INPUT -p tcp --dport 22 -j ACCEPT              # allow SSH
iptables -A INPUT -s 203.0.113.7 -j DROP                   # block one IP
iptables -A INPUT -j LOG --log-prefix "[FW-DROP] "          # log, then continue
ufw allow 514/udp                                          # simpler front end
```

A firewall log line such as `[FW-ACCEPT] IN=eth0 OUT=eth1 SRC=203.0.113.7 DST=192.168.10.21 PROTO=TCP SPT=40112 DPT=22 SYN` reads: arrived on eth0, forwarded out eth1, from 203.0.113.7 port 40112 to 192.168.10.21 port 22 (SSH), a connection attempt (SYN). Rules live in memory and vanish at reboot unless saved.

## 13. Practice scenarios

### New scenarios

**S1.** auth.log, in order: (1) `Accepted password for alice`, (2) `Failed password for root from 10.0.0.9`, (3) `Failed password for invalid user test from 10.0.0.9`, (4) `Failed password for bob from 10.0.0.7`, (5) `Accepted publickey for root`. What does `grep -i "root" auth.log | grep -v "Accepted" | wc -l` print? A) 1 B) 2 C) 3 D) 0

- Answer

  A. "root" matches 2 and 5; removing "Accepted" leaves line 2.

**S2.** Config: `*.warning /var/log/warn`, `cron.*;cron.!notice /var/log/cron-debug`, `*.*;cron.none /var/log/all`. Where does a `cron.info` message go? A) warn B) cron-debug C) all D) nowhere

- Answer

  B only. info is less severe than warning; `!notice` excludes notice and above, so info stays; `cron.none` excludes cron from /var/log/all.

**S3.** syslog-ng: `filter f_err { level(err..emerg); }; filter f_mail { facility(mail); };` and `log { source(s); filter(f_err); filter(f_mail); destination(d_x); };`. Which message reaches d\_x? A) mail.info B) kern.err C) mail.crit D) every mail message

- Answer

  C. Both filters in one path must pass: mail AND err or worse.

**S4.** The log server loads only `imudp` on 514. A client has `*.* @@logsrv:514`. Nothing arrives. Fix? A) Add the client to `$AllowedSender UDP` B) Use `@` on the client or load `imtcp` on the server C) Use port 6514 D) Restart journald

- Answer

  B. `@@` sends TCP; the server only listens on UDP.

**S5.** A synced firewall logs a connection at 14:00:05 (UTC). The synced web server logs the login for the same source port at 16:00:07 (EET, +02:00). Explanation? A) Web server clock 2 h fast B) Different time zones C) Tampering D) Firewall NTP broken

- Answer

  B. Whole hours with both clocks synced = time zone; normalise to UTC.

**S6.** `journalctl -o verbose` shows `SYSLOG_IDENTIFIER=CRON`, `_COMM=bash`, `_UID=1002`, `_EXE=/usr/bin/bash`. Conclusion? A) Genuine cron job B) A shell of user 1002 pretended to be CRON C) Written by root D) Can't tell

- Answer

  B. The `_` fields are set by journald and can't be faked.

**S7.** An attacker with root deletes /var/log/auth.log. Which measure keeps the evidence? A) chmod 600 B) Real-time forwarding to a secured central log server C) HTTPS on the web server D) Raise the logging severity

- Answer

  B. Root bypasses local protections; only an off-host copy survives.

**S8.** Grafana has no metrics for db02. Prometheus targets: `web01:9100`, `db01:9100`. node\_exporter runs on db02:9100. Why? A) db02 must push to Prometheus B) db02 isn't a scrape target C) Loki must restart D) Grafana must scrape db02

- Answer

  B. Prometheus pulls; unlisted hosts are never scraped.

**S9.** Which is macro-level correlation? A) Alert on >20 rejects from one IP per minute B) Alert when an attacked host is marked vulnerable in the latest scan C) Rename `srcaddr` to `src_ip` D) Drop health checks

- Answer

  B (outside context). A = micro counting, C = normalization, D = filtering.

**S10.** Failed logins/hour: mean 6, σ = 2. At 03:00 there are 11. A colleague says the mean's 95% CI is 5.3–6.7, so anything outside is anomalous. What's right? A) 11 is anomalous because it's outside the CI B) Compare single values with μ ± 2σ = 2–10: 11 is outside, worth a look, ideally against a 03:00 baseline C) 11 is normal D) Only negative z-scores matter

- Answer

  B.

**S11.** A switch's fan fails. The NMS receives nothing even though polling works. The switch is configured to send traps to the NMS. What's the most likely reason? A) Traps use UDP 161 B) UDP 162 is blocked between switch and NMS C) Traps need SNMPv3 D) GET requests must be enabled

- Answer

  B. Polling uses 161 (works); traps go to the manager on 162.

**S12.** The security team wants to keep 90 days of "who talked to whom and how much" for the whole campus, and later prove which URL a host requested. Which combination fits? A) Full packet capture for 90 days B) Flow records for 90 days, plus targeted short packet captures when needed C) SNMP polling only D) Flow records alone prove the URL

- Answer

  B. Flows are cheap for long retention but carry no payload; packets prove content.

**S13.** rsyslog line `:msg, contains, "error" /var/log/errors`. Which message is written there? A) `ERROR: disk full` B) `fatal error in module` C) `Err 42` D) none

- Answer

  B. `contains` is case-sensitive and needs the exact substring "error".

**S14.** A user's auth.log line contains their password in the username field. The file is `-rw-r--r-- syslog adm`. Which statements are correct? (Select all.) A) Every local user can read the password B) The user should change the password C) Removing the line with sed is the right fix D) `chmod 640` stops non-group users reading it

- Answer

  A, B, D. Editing the log destroys evidence and doesn't prevent recurrence.

## Appendix: tool names in one table

In case an option mentions a tool by name, this is all you need to recognise it.

| Tool | What it is |
| --- | --- |
| rsyslog, syslog-ng | Syslog daemons (collect, filter, forward) |
| systemd-journald | Binary system journal, read with journalctl |
| Fluentd / Fluent Bit | Log collector-router / its lightweight agent |
| Logstash, Beats, Elastic Agent | Ingest pipeline / shippers for Elasticsearch |
| Elasticsearch + Kibana (ELK) | Search engine + dashboards for logs |
| OpenSearch | Open-source fork of Elasticsearch/Kibana |
| Splunk | Commercial log search/SIEM (query language SPL) |
| Graylog | Central log management |
| Grafana Loki | Label-indexed log store (LogQL) |
| Prometheus, Alertmanager | Pull-based metrics (PromQL), alert sender |
| Grafana | Dashboards for Loki/Prometheus/others |
| Grafana Mimir | Long-term Prometheus metrics storage |
| OpenTelemetry | Vendor-neutral standard for logs, metrics, traces |
| Kafka | Message streaming buffer between collectors and stores |
| OSSEC / Wazuh | Host intrusion detection (file integrity, log rules) |
| Microsoft Sentinel, IBM QRadar | Commercial SIEMs |
| SEC | Rule-based event correlator (Perl) |
| PRTG, Nagios, Zabbix, Cacti | Infrastructure/network monitoring |
| ntopng, NetFlow analysers | Traffic and flow analysis |
| Wireshark, tcpdump, tshark | Packet capture and analysis |
| Snort, Suricata | Network intrusion detection |
| Cowrie, Canary | Honeypots |
| Event Viewer, Log Parser, Get-WinEvent | Windows log viewing/querying |
| lnav, logwatch | Local log viewer / daily log summary |

Standards and laws that require logging (recognise only): ISO 27001, NIST SP 800-92, PCI DSS, HIPAA, GDPR, NIS2, E-ITS (Estonia).
