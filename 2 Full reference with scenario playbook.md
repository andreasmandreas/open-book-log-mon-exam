# Logging and Monitoring – Exam Study Guide

Dec 11, 2026 · @Andreas

## How to use this guide

The exam is 20 multiple-choice questions, many of them select-all-that-apply scenarios: you get a config, a network diagram or log lines and must trace what happens. Start with the Scenario playbook below (a method and a worked example for each question type), then use the numbered sections for the facts. Section 16 has new practice scenarios. Everything here comes from your ICS0020 slides and your own notes.

- **Must know cold (★★★):** syslog facilities, severities and PRI; RFC 3164 vs 5424; ports; syslog.conf selectors; rsyslog and syslog-ng config structure; journald/journalctl; logrotate; Windows Event Log categories; SNMP; NetFlow; Prometheus; grep/awk/sed/regex; filtering → normalization → correlation; baselines and statistics; CIA attacks on logs.
- **Know what it is (★★):** Fluentd/Fluent Bit, Docker logging, ELK/OpenSearch, Splunk, Loki/Mimir, OSSEC/Wazuh, Graylog, SEC, iptables, NTP.
- **Recognise the name (★):** PRTG, Cacti, Nagios, Zabbix, ntopng, ElastiFlow, Datadog, Sentinel, QRadar, Kafka, Spark, Plaso and the rest of the tool zoo.

Multiple-choice tactics: words like *always*, *never*, *guarantees* are usually wrong (syslog over UDP guarantees nothing; a severity is "an opinion" of the programmer). When two answers look right, pick the one that matches the exact layer asked: transport vs application, collector vs agent, push vs pull.

## Scenario playbook: how to solve the exam's question types

Exam questions are typically **scenarios**: a config, a network diagram or some log lines, then "which lines", "which statements are correct" or "what is the most likely explanation". Many are **select-all-that-apply**, so judge every option on its own. The method for each type is below, each with a worked example. The other sections hold the facts these methods rely on.

### Type A – Trace a command pipeline

Method: number the input lines, then apply each command **left to right**, writing down which line numbers survive each stage. Watch for `-v` (invert), `-i` (case), `head`/`tail -n N` (first/last N of what *remains*), `sort -u`, `uniq -c`, `wc -l`.

Worked example: `grep "Failed password" auth.log | grep -v "invalid user" | tail -n 2`

1. `grep "Failed password"` keeps lines 2, 3, 4, 6, 8, 10 (not "Accepted", not "Connection closed", not sudo).
2. `grep -v "invalid user"` removes 4 and 8 → 2, 3, 6, 10.
3. `tail -n 2` keeps the last two → **lines 6 and 10**.

Trap: `head`/`tail` act on the *filtered* output, not the original file.

### Type B – Route a message through rsyslog / syslog.conf

Method: **check every rule line separately**; a message is written to *every* line it matches (not just the first), unless a `stop`/`& ~` ends processing.

For each line ask:

1. Does the facility match? (`*` = all; `mail.none` / `authpriv.none` **removes** that facility from the line.)
2. Is the message's severity **equal to or more severe** than the selector's? (emerg 0 … debug 7; `.err` matches err, crit, alert, emerg.)
3. `kern.!err` = *exclude* err and above, so `kern.info;kern.!err` = info, notice, warning only.

Worked example config:

```
*.err                          /var/log/error
*.info;mail.none;authpriv.none /var/log/messages
authpriv.*                     /var/log/secure
mail.*                         /var/log/maillog
kern.info;kern.!err            /var/log/kernel-info
```

| Message | error (`*.err`) | messages | secure | maillog | kernel-info | Result |
| --- | --- | --- | --- | --- | --- | --- |
| sshd **authpriv.notice** | No (notice < err) | No (authpriv.none) | Yes | No | No | **secure only** |
| postfix **mail.err** | Yes | No (mail.none) | No | Yes | No | **maillog + error** |
| kernel **kern.warning** | No (warning < err) | Yes (info+) | No | No | Yes | **messages + kernel-info** |

### Type C – Route a message through syslog-ng

Method: every `log { }` statement is evaluated **independently**; a message goes to each log path whose filters **all** pass. Expand each filter: `level(crit..emerg)` = crit, alert, emerg; `level(info..emerg)` = everything except debug; `not facility(auth, authpriv)` excludes those facilities.

Worked example: filters f\_auth = facility(auth, authpriv); f\_cron = facility(cron); f\_crit = level(crit..emerg); f\_syslog = level(info..emerg) and not facility(auth, authpriv).

| Message | auth.log | cron.log | critical.log | syslog | Result |
| --- | --- | --- | --- | --- | --- |
| sshd **authpriv.info** | Yes | No | No | No (auth excluded) | **auth.log only** |
| CRON **cron.info** | No | Yes | No | Yes | **cron.log + syslog** |
| kernel **kern.crit** | No | No | Yes | Yes (crit is within info..emerg) | **critical.log + syslog** |

Trap: "crit" is also inside "info..emerg", so a critical message lands in both files.

### Type D – Why don't the logs arrive? (forwarding troubleshooting)

Check each client against the server, in this order:

| Check | Client side | Server side |
| --- | --- | --- |
| Protocol | `@` = UDP, `@@` = TCP, `protocol="tcp"` | Which input is loaded: `imudp` and/or `imtcp` |
| Port | `:514`, `port="5140"` | input(... port="514") |
| Address | target IP correct? | – |
| Allowed? | source IP of the client | `$AllowedSender TCP, 127.0.0.1, 192.168.10.0/24` (per protocol) |
| Path | routed network reachable? firewall? | listening (`ss -tunelp \| grep 514`)? |

Worked example: logsrv loads only `imtcp` on 514 with `$AllowedSender TCP, 127.0.0.1, 192.168.10.0/24`.

- web01 `*.* @192.168.10.10:514` → single `@` = UDP, server only listens on TCP → **no logs**. Adding web01 to AllowedSender would not help; switching to `@@` would.
- app01 `*.* @@…` from 192.168.10.22 → TCP, inside the allowed subnet → **arrives**. Port 514 works fine for TCP too.
- db01 `*.* @@…` from 192.168.20.31 → TCP is fine and the router forwards it, but **192.168.20.0/24 is not an allowed sender** → dropped. A client in another network does *not* need UDP.

### Type E – Comparing timestamps from two hosts (clock skew)

Method: find the **same event** in both logs (same source IP and port), subtract the times, then read the `timedatectl` output.

- `System clock synchronized: no` and `NTP service: inactive` → that clock drifts; trust the NTP-synced host.
- A difference of **whole hours** (e.g. exactly 2 h) points to a **time zone** problem; a difference of a few minutes or seconds points to **clock drift / no NTP**.
- Direction: if the unsynced host logs an *earlier* time for the same event, its clock is **behind**.

Worked example: fw01 (synced to ntp01) logs the SYN at 10:15:03; web01 logs the failed/accepted password for the same connection (port 40112) at 10:11:48–10:11:52; web01 is unsynchronised with NTP inactive. The SSH login must come *after* the SYN, so web01 is **about 3 minutes behind**; fix: point web01 at the same NTP server (ntp01) and enable NTP. Not a time zone issue (that would be hours), and no evidence of tampering.

### Type F – Is this log entry genuine? (journald trusted fields)

`journalctl -o verbose` shows two kinds of fields:

- Fields the **sender can set** (forgeable): `SYSLOG_IDENTIFIER`, `SYSLOG_PID`, `MESSAGE`.
- **Trusted fields** added by journald (start with `_`, cannot be forged): `_PID`, `_UID`, `_COMM`, `_EXE`, `_SYSTEMD_UNIT`.

A real sshd message has `_COMM=sshd`, `_EXE=/usr/sbin/sshd`, `_UID=0`, and `_PID` equal to `SYSLOG_PID`. If you see `_COMM=logger`, `_EXE=/usr/bin/logger`, `_UID=1000`, the entry was **forged with `logger` by the user with UID 1000**.

What does *not* fix it: uninstalling logger (any process can write to /dev/log, attackers bring their own copy); TLS forwarding (it protects transport, not the truth of the content, so the fake goes to the central server too). What helps: trusting `_`-fields, Forward Secure Sealing for stored journals, restricting who can log in.

### Type G – Log confidentiality and permissions

Read `ls -l` output: `-rw-r--r-- 1 syslog adm … /var/log/auth.log` = owner syslog (rw), group **adm** (r), **others (r)** → every user can read it.

Classic leak: someone types a **password into the username prompt**, and sshd logs `Invalid user Winter2026! from …`. Any user who can read auth.log now sees it.

| Proposed fix | Effective? | Why |
| --- | --- | --- |
| `chmod 640` + put the engineers in the group (adm/logs) | **Yes** | Owner rw, group r, others nothing: authorised people still read it |
| `chattr +a` (append-only) | No | Stops changing lines, not *reading* them |
| Delete the lines with sed | No | Tampers with evidence, doesn't stop future leaks |
| Forward over TLS | No | Protects the network path, not the local file |

Rule of thumb: match the defence to the CIA property. Who can **read** → permissions/encryption (confidentiality). Who can **change** → append-only, hashes, signing, central copy (integrity). Data **lost** → central server, disk space, rate limiting (availability).

### Type H – Follow data through a monitoring/logging stack

Method: draw the path with **ports and direction (push or pull)**, and check every hop matches.

| Component | Typical port | Direction |
| --- | --- | --- |
| rsyslog/syslog | 514 UDP/TCP, 6514 TLS | Client **pushes** |
| Fluentd syslog input (as in the example below) | 5140 | Receives pushes |
| Fluentd forward input (Docker driver) | 24224 | Receives pushes |
| **Loki** | **3100** (HTTP push API) | Fluentd/Alloy **push** to Loki |
| **Prometheus** | **9090** | **Pulls** (scrapes) exporters |
| node\_exporter | 9100 | Scraped by Prometheus |
| Alertmanager | 9093 | Receives alerts from Prometheus |
| **Grafana** | **3000** | Queries Loki/Prometheus/Mimir |
| Mimir | 9009 in the lecture | Prometheus `remote_write` pushes |

Worked example: web01 forwards to 10.0.5.40:**5140** (Fluentd's syslog input) → Fluentd tags it, `<match syslog.**>` pushes to Loki at 127.0.0.1:3100 → visible in Grafana. db01 forwards to 10.0.5.40:**3100**, which is Loki's HTTP push API, not the Fluentd syslog input → never arrives. Loki does **not** pull like Prometheus, and Prometheus has nothing to do with logs. TCP is fine because the Fluentd source has `<transport tcp>`.

### Type I – Loki labels and cardinality

Loki indexes **only labels**; each unique label combination is a separate **stream**. Adding high-cardinality values (client IP, URL, user ID, request ID) as labels creates huge numbers of tiny streams and makes Loki slower and more expensive. Keep labels few and low-cardinality (job, host, level), and search content with a line filter: `{job="nginx"} |= "203.0.113.7"`. Loki has **no full-text index**; Fluentd doesn't search files on servers; Prometheus doesn't run LogQL.

### Type J – Name the processing step or correlation type

| Check described | Category |
| --- | --- |
| Drop debug and health-check messages | **Filtering** |
| Map vendor fields (`SRC=`, `src_ip`, `client`) to one common field `src_ip` | **Normalization** |
| Turn vendor code "ID = 6856" into "login failure" | Normalization (categorization) |
| Fire when a single portscan event occurs | Micro-level, simple (atomic) rule |
| Portscan AND firewall reject with the same src/dst | Micro-level **rule correlation** (stateful) |
| Count distinct hosts one IP tried within one minute | Micro-level **counting** (stateful) |
| Login on Saturday 02:14, compared with **office hours** | **Macro-level** (external context: business hours) |
| IDS alert checked against **vulnerability scan** results | Macro-level (vulnerability correlation) |
| Attacker IP on a threat-intel **watch list** | Macro-level |
| Value above μ + 2σ of its baseline | **Statistical** correlation / anomaly detection |

Key test: **macro-level = brings in information from outside the event stream** (schedules, vulnerability data, asset lists, watch lists, geo-IP). Micro-level = uses only fields of the events themselves.

### Type K – Statements about an NTP setup

Correct patterns:

- Clients ask the internal NTP server over **UDP 123**, so 123/udp must be allowed **on the server** (`ufw allow 123/udp`).
- `server ntp01 prefer iburst` makes ntp01 the preferred time source (`iburst` = fast initial sync); `/etc/hosts` maps the name ntp01 to its IP. `pool …` lines on ntp01 point it at public pools.
- NTP keeps all clocks synchronised so logs from different hosts can be **ordered and compared**.

Incorrect patterns:

- "Setting the time once with `ntpdate` is enough": clocks drift, so the service must keep running.
- "Hosts send logs to the NTP server and it adds the time": NTP only distributes time; logs go to the log server.
- "Clients must reach the Internet NTP servers too": only the internal NTP server needs that; clients just need ntp01.

## 1. Logging fundamentals ★★★

**Logging** is keeping a record of events; **monitoring** is observing a system's availability, performance and integrity. Monitoring can be built on logging, and many monitoring tools log on their own.

### Core vocabulary

| Term | Meaning |
| --- | --- |
| Event | A single occurrence in an environment, usually an *attempted state change* |
| Event field | One characteristic of an event (date, time, source IP, user) |
| Event record | Collection of fields describing one event |
| Log | Collection of event records ("audit trail", "event log" mean the same) |
| Audit | The *process of evaluating* logs. Logging alone is not auditing |
| Loghost | Central computer where log messages are collected |
| Event (normalized) | A log message converted to a common format; an intermediate state on its way to a database |

A log message has three basic parts: **timestamp, source, data**. The **5 W's**: what happened, when, where, who was involved, where they came from.

### Three kinds of telemetry

- **Logs** – discrete events with timestamp + description: *what happened and when*.
- **Metrics** – numbers sampled at intervals: *how many / how much / how fast*. Cheap to keep for years.
- **Traces** – path of one request across services: *where the time went*.

A log says a request failed; a metric says 3% are failing; a trace says which service caused it.

### Log categories (lecture 1)

| Category | Purpose | Example |
| --- | --- | --- |
| Informational | Something benign happened | Cisco IOS reboot message |
| Debug | Help developers troubleshoot code | Usually off in production |
| Warning | Something missing, but system still works | Missing optional CLI argument |
| Error | Errors at some level of the system | OS cannot sync buffers to disk |
| Alert | Something *interesting* happened; mainly security devices | IPS blocks a connection |

### Purposes of logging (lecture 3)

- **Security** – detect attacks, malware, data theft (e.g. login records).
- **Operational** – inform operators of failures; extremely broad (web access logs used for business too).
- **Compliance** – overlaps heavily with security; mandated by regulation.
- **Application debug** – for developers, disabled in production.

Other listed purposes: resource management, intrusion detection, troubleshooting, forensics, audit.

### Push vs pull log sources

- **Push**: the device emits the message (to disk or network); a collector must be ready. The three main push sources are **Syslog, SNMP, Windows Event Log**.
- **Pull**: an application fetches logs from the source, client-server, often proprietary or from a database (e.g. Checkpoint OPSEC, **Prometheus**).

### What must never be logged

Passwords (even "before hashing"), session IDs and tokens, API/private keys, DB connection strings, full card numbers and CVCs, personal data beyond the stated purpose. Under GDPR a log with personal data *is* personal data. A log is a copy of your data with weaker access control.

### Architectures

Central log server; **distributed** setup (advantages: redundancy, store-and-forward, authentication, privacy); logging in the cloud; adding a database for long-term storage. Enabling logging = (1) enable it on the device, (2) configure it to send messages, (3) point it at a loghost.

### Standards and compliance

| Name | What it is |
| --- | --- |
| ISO/IEC 27001 | ISMS standard; control **A.12.4** Logging & Monitoring (event logging, protection of logs, admin logs, **clock sync**) |
| NIST 800-53 / **800-92** | US controls / **Guide to Computer Security Log Management** |
| PCI DSS | Organisations handling credit cards |
| FISMA | US federal agencies |
| GLBA | Customer data at financial institutions |
| SOX | Internal controls for financial reporting |
| HIPAA | Health information (Privacy + Security rules) |
| Basel II/III | Banking operational risk |
| GDPR | EU personal data |

Retention depends on the regulator and domain (weeks to years) and belongs in corporate policy; \~400 days was cited as a common figure.

### Time synchronisation: NTP

Correlation requires synchronised clocks. **NTP uses UDP 123** (RFC 1305). **Stratum 0** = atomic/GPS reference clocks; **stratum 1** = primary servers attached to them; stratum 2+ sync from above; **stratum 16 = unsynchronised**. **NTPv3+** adds cryptographic authentication; also restrict with ACLs. On systemd Linux the client is **systemd-timesyncd** (`timedatectl`). VMs tend to drift. Even a globally wrong time is useful if all devices share it.

## 2. Syslog protocol and syslog.conf ★★★

Syslog is the standard Unix logging protocol: client (generates/sends) → server (loghost, collects). It was built for **debugging**, not security, so classic syslog has **no reliability (UDP), no encryption, no authentication**. Daemon: **syslogd**, config **/etc/syslog.conf**, local socket **/dev/log**. After editing the config send **SIGHUP** (`kill -HUP <pid>`) so it re-reads it.

### Ports to memorise

| Protocol | Port |
| --- | --- |
| Syslog (classic) | **UDP 514** |
| Syslog over TCP (rsyslog/syslog-ng) | TCP 514 (often 601/1514 in labs) |
| Syslog over **TLS** | **TCP 6514** |
| SNMP queries / SNMP traps | **UDP 161** / **UDP 162** |
| NTP | UDP 123 |
| NetFlow | UDP **2055** (also 9555, 9995 – no single fixed port) |
| Prometheus server | 9090 (node\_exporter 9100) |

### Severity (priority) levels – RFC 5424

| Code | Keyword | Meaning |
| --- | --- | --- |
| 0 | emerg | System is unusable |
| 1 | alert | Action must be taken immediately |
| 2 | crit | Critical condition |
| 3 | err | Error condition |
| 4 | warning | Warning condition |
| 5 | notice | Normal but significant |
| 6 | info | Informational |
| 7 | debug | Debug-level |

Mnemonic: **"Every Awesome Cisco Engineer Will Need Ice cream Daily."** Lower number = more severe. **Selecting a level is inclusive**: `info` gives levels 0–6, not 6 alone (the most common config mistake). Severity is an *opinion* chosen by the programmer.

### Facilities (who is talking)

| Code | Facility | Code | Facility |
| --- | --- | --- | --- |
| 0 | kern | 9 | cron |
| 1 | user (e.g. `logger`) | 10 | authpriv (sensitive auth) |
| 2 | mail | 11 | ftp |
| 3 | daemon | 12 | ntp |
| 4 | auth (security) | 13 / 14 | log audit / log alert |
| 5 | syslog (the daemon itself) | 15 | cron (clock) |
| 6 | lpr (printing) | 16–23 | **local0–local7** (custom/in-house apps) |
| 7 | news | – | **mark** (internal heartbeat) |
| 8 | uucp |  |  |

The programmer chooses the facility freely; 24 standard facilities. **MARK** messages (`-- MARK --`, default every 20 min) prove the daemon is alive and help date a crash.

### PRI value

```latex
PRI = facility \times 8 + severity
```

Examples: `daemon.debug` = 3 × 8 + 7 = **31** → `<31>`. `<134>` = 16 × 8 + 6 → local0.info. `<13>` = 1 × 8 + 5 → user.notice. To decode: facility = PRI ÷ 8 (integer), severity = PRI mod 8.

### RFC 3164 vs RFC 5424

- **RFC 3164 (BSD syslog)** – old, loosely defined: `<31>Oct 14 12:00:00 myhost sshd[3179]: This is a test` (PRI, timestamp without year/timezone, host, tag\[pid\]: message).
- **RFC 5424 (IETF syslog)** – standardised, has a **version number**, ISO 8601 timestamp, app-name, procid, msgid and **structured data**: `<134>1 2026-10-14T12:00:00Z api01 api 1234 LAB42 [lab@32473 env="docker"] request completed`. UTF-8 messages start with a BOM.
- RFC 5425 = syslog over TLS, RFC 5426 = syslog over UDP.

Recognise 5424 by the `1` right after `>` and the `[id key="value"]` block.

### syslog.conf rules: `selector <TAB> action`

Selector = `facility.priority`; matches that priority **and higher**.

```
*.info;mail.none;authpriv.none   /var/log/messages   # everything info+ except mail & authpriv
authpriv.*                       /var/log/secure     # all authpriv
mail.*                           -/var/log/maillog
kern.crit                        @logmaster          # forward via UDP to host
kern.crit                        /dev/console        # write to console
kern.info;kern.!err              /var/adm/kernel-info  # info..warning only
kern.crit                        kjs                 # to user kjs's terminal
*.emerg                          *                   # to all logged-in users
daemon,lpr.debug                 /var/log/x          # two facilities, one priority
```

| Symbol | Meaning |
| --- | --- |
| `*` (facility) | all facilities |
| `*` (priority) | all priorities |
| none | exclude this facility |
| , | several facilities, same priority |
| ; | several selectors on one line |
| `!` (`kern.!err`) | *not* this priority and above |
| @host | forward over **UDP** |
| @@host | forward over **TCP** (rsyslog) |
| /path | append to file (classic syslogd won't create it; use `touch`) |
| `user` / `*` | write to that user's tty / all users |

### Related tools

- **logger** – CLI to write a log entry: `logger -p user.info -t mytag "this is a test"` (`-p` priority as facility.level, `-t` tag, `-i` pid, `-s` also stderr, `-f` file).
- **logwatch** – daily summary e-mailed to root (config /etc/log.d). **logSentry** – the security-focused equivalent.
- **Never open logs in a text editor**: it can modify the file and changes access time, destroying evidential value. Use `less`, `more`, `tail`, log viewers.

### Cisco syslog

`logging host <ip>` (destination) → `logging trap <level>` (severity) → `logging source-interface <if>` → `logging on`. `show logging` to view. By default only the **console** gets messages; `logging buffered` keeps them in RAM only. Cisco message format: `%FACILITY-SEVERITY-MNEMONIC`, e.g. `%LICENSE-6-EULA_ACCEPT_ALL` is severity 6 (informational).

## 3. Linux logging, systemd and Linux basics ★★★

Modern Linux runs two logging systems side by side: **systemd-journald** (binary, fast, by default in RAM) and **rsyslog** (text files in /var/log). They do not conflict: journald can forward to rsyslog via /dev/log.

### Where logs live

| Path | Contents |
| --- | --- |
| /var/log/ | Almost all text logs |
| `/var/log/syslog` (Debian/Ubuntu) or `/var/log/messages` (RHEL) | General system log |
| `/var/log/auth.log` (Debian) or `/var/log/secure` (RHEL) | Authentication, sudo, sshd |
| /var/log/kern.log | Kernel (also where iptables LOG target writes) |
| /var/log/wtmp | Login/logout/reboot history, read with **`last`** |
| /var/log/btmp | Failed logins, read with **`lastb`** ("b" = bad) |
| /var/log/journal/ | Persistent journald storage (if the directory exists) |
| /run/log/journal/ | Volatile journald storage (RAM) |

On Linux, look for these strings: success `Accepted password` / `Accepted publickey` / `session opened`; failure `authentication failure` / `Failed password`; logoff `session closed`; sudo `sudo: … COMMAND=` and `FAILED su`.

### journald and journalctl

- Logs are **binary**, written to **RAM by default (volatile, lost on reboot)**; searches are very fast.
- Make it persistent: `sudo mkdir -p /var/log/journal` then `sudo systemctl restart systemd-journald` (or `Storage=persistent` in journald.conf).
- Retention is **boot-based**, not time-based; it does not replace rsyslog.

| Command | Does |
| --- | --- |
| journalctl | Show the whole journal |
| journalctl -u sshd | Entries for one systemd **unit** |
| journalctl -f | Follow live (like `tail -f`) |
| `journalctl -k` / `--dmesg` | Kernel messages only |
| `journalctl -b` / `-b -1` | Current boot / previous boot |
| journalctl -p err | Priority err and more severe |
| journalctl --since yesterday --until "1 hour ago" | Time range |
| journalctl /sbin/crond | Entries from one executable |
| journalctl -o json | Output as JSON |

### logrotate

Prevents logs filling the disk: renames the current file to a backlog, starts a new empty one, deletes or mails old ones. Runs daily from **/etc/cron.daily**. Main config **/etc/logrotate.conf**, per-application files in **/etc/logrotate.d/**.

```
/var/account/pacct {
    daily            # rotate every day (weekly, monthly also exist)
    rotate 31        # keep 31 old files
    compress         # gzip old files
    delaycompress    # but not the most recent one
    notifempty       # skip if empty
    create 0600 root root   # new file permissions/owner
    dateext          # date suffix instead of .1 .2
    postrotate
        /usr/sbin/accton /var/account/pacct
    endscript
}
```

Security angle: an attacker who knows logs rotate at a size limit can flood logs to push their own entries out.

### systemd basics

- **systemd** is **PID 1**, the first process to start and last to stop; it replaced **SysV init**.
- SysV init started services **sequentially** using shell scripts in /etc/init.d and **runlevels**; systemd starts them **in parallel** using **unit files** and **targets**.
- Units: `name.type` (service, socket, mount, target, timer…). Files: /usr/lib/systemd/system (maintainer), **/etc/systemd/system** (admin, takes precedence). Run `systemctl daemon-reload` after edits.
- Unit file sections: `[Unit]` (Description, After, Requires, Wants), `[Service]` (ExecStart, Type), `[Install]` (WantedBy=multi-user.target).
- `systemctl start|stop|restart|status|enable|disable|mask <unit>`.

| Runlevel | Target |
| --- | --- |
| 0 | poweroff.target |
| 1 | rescue.target (single user) |
| 2–4 | multi-user.target (text) |
| 5 | graphical.target |
| 6 | reboot.target |

A **daemon** is a background process started at boot that keeps running (sshd, httpd, crond); Windows calls them services. Config usually in /etc, `#` comments out a line.

### Linux filesystem highlights

- `/etc` configs (`/etc/passwd` users, `/etc/fstab` disks); `/var` variable data incl. **/var/log**, `/var/spool` queues (printing/CUPS); `/proc` in-memory process and kernel info (all sizes 0; `/proc/meminfo`, `/proc/cpuinfo`, `/proc/vmstat` are monitoring goldmines); `/run` runtime state, cleared each boot, lock files in /run/lock; `/dev` device special files; `/lib` shared libraries (`.so`, like Windows `.dll`); `/bin` binaries; `/usr/share/man` manuals.
- Permissions: r = 4, w = 2, x = 1, summed per owner/group/others: `chmod 754 f` = rwxr-xr--. **Sticky bit** (trailing `t`, e.g. /tmp) = only the owner/root can delete a file.
- File type `p` in `ls -l` = **named pipe (FIFO)**.

### Firewalls: iptables

Netfilter in the kernel does the work; **iptables** (newer: **nftables**; simpler front ends: **ufw**, firewalld) configures it. Rules live in memory and vanish on reboot unless saved.

| Table | Chains |
| --- | --- |
| **filter** (default) | INPUT, FORWARD, OUTPUT |
| nat | PREROUTING, OUTPUT, POSTROUTING |
| mangle | all five (special packet alteration) |
| raw | PREROUTING, OUTPUT (connection-tracking exemptions) |

Targets: **ACCEPT**, **DROP** (silently discard), **RETURN**, and extensions **REJECT** (drop + send error back), **REDIRECT**, **LOG** (writes to kernel log /var/log/kern.log; **non-terminating**, processing continues; `--log-prefix` up to 29 chars, `--log-level`).

```
sudo iptables -L -v                               # list rules with counters
sudo iptables -A INPUT -p tcp --dport 22 -j ACCEPT  # append: allow SSH
sudo iptables -A INPUT -s 192.168.1.3 -j DROP       # drop a source
sudo iptables -A INPUT -j LOG --log-prefix "DROP: "
sudo iptables -F                                  # flush
sudo ufw allow 514/udp                            # ufw equivalent style
```

Flags: `-A` append, `-R` replace, `-F` flush, `-Z` zero counters, `-i` interface, `-p` protocol, `-s` source, `--dport` destination port, `-j` jump/target, `-t` table.

## 4. Windows Event Log ★★

Microsoft's own system covering the protocol, transport, storage (proprietary binary **.evtx**) and retrieval. Viewed in **Event Viewer**; open-source agents can convert entries to syslog for a syslog server.

| Windows Log | Contains |
| --- | --- |
| **Application** | Messages from applications on the machine |
| **Security** | Logon attempts (success/failure), privilege use, audited events |
| **Setup** | OS installation and upgrades (domain controller messages too) |
| **System** | Messages from Windows itself (drivers, services) |
| **Forwarded Events** | Events from other machines when this one is a central subscriber |

Plus **Applications and Services Logs** (hardware events, PowerShell, etc.). Event levels in the viewer: Critical, Error, Warning, Information, Verbose (Security log uses Audit Success / Audit Failure).

### Event IDs worth recognising

| Event | ID |
| --- | --- |
| Successful logon | **4624** |
| Failed logon | **4625** |
| Logoff | 4634, 4647 |
| Logon with explicit credentials | 4648 |
| Account created / enabled / disabled / deleted | 4720 / 4722 / 4725 / 4726 |
| Account locked out | 4740 |
| Password change (self / others) | 4723 / 4724 |
| Service installed | 4697, 7045 (System) |
| **Audit log cleared** | **1102** (System log: 104) |

### Tools

- **Event Viewer** – limited filtering.
- **PowerShell `Get-WinEvent`** – modern CLI; has all Log Parser features.
- **Log Parser 2.2** – legacy Microsoft CLI, **SQL-style queries** over logs. **Log Parser Lizard** – GUI version that can visualise.
- **Chainsaw**, **Hayabusa** – free tools for hunting through .evtx files.

## 5. rsyslog ★★★

**rsyslog = "rocket-fast system for log processing"**, the most popular syslog implementation and installed by default on most distros. Core written in C, **modular**, client-server, "swiss army knife of logging": many inputs → transform → many outputs (files, MySQL, PostgreSQL, Elasticsearch…). Default port **514** (UDP or TCP), RFC 3164 with support for 5424/5425/5426. Made by **Adiscon**. Config **/etc/rsyslog.conf** (+ /etc/rsyslog.d/\*.conf); good admins add files to rsyslog.d rather than editing the main file. It is **backward compatible** with syslog.conf.

### Three config formats (can be mixed)

| Format | Looks like | Notes |
| --- | --- | --- |
| **sysklogd** (basic) | \*.err /var/log/error | Old selector + action; fine for simple cases |
| **legacy rsyslog** | $ModLoad imudp | Lines start with **`$`**; only format before v6; not recommended now |
| **RainerScript** | `module(load="imudp")` / `if … then {}` | Newest, most precise; **case-insensitive**; line breaks don't matter; typeless |

Comments: `#` to end of line, or C-style `/* … */` (no nesting). Statements are processed **top to bottom; order matters** (after `stop`, nothing later runs).

### Sections of rsyslog.conf

1. **Global directives** – daemon-wide settings, module loading (`$ModLoad`, `$MainMessageQueueSize`).
2. **Templates** – output format and dynamic file names; defined before use.
3. **Output channels** – predefined outputs with max size and action (used for rotation).
4. **Rules** – selector + action.

### Modules

Naming tells you the role: **im** = input, **om** = output, **mm** = message modification, **fm** = function.

| Module | Role |
| --- | --- |
| `imudp` / `imtcp` | Receive syslog over UDP / TCP |
| imfile | Read a text file as input |
| imjournal | Read from journald |
| immark | Generate mark messages |
| omfile | Write to file |
| omfwd | Forward to remote host |
| `ommysql` / `ompgsql` | Write to MySQL / PostgreSQL |
| omelasticsearch | Write to Elasticsearch |

### Server: receive remote logs

```
module(load="imudp")
input(type="imudp" port="514")
module(load="imtcp")
input(type="imtcp" port="514")
$AllowedSender TCP, 127.0.0.1, 192.168.10.0/24, *.example.com

# store each client's logs in its own folder, one file per program
$template remote-incoming-logs,"/var/log/%HOSTNAME%/%PROGRAMNAME%.log"
*.* ?remote-incoming-logs
& ~          # & = apply to same selector, ~ = discard/stop (new syntax: & stop)
```

`?templatename` = use a template as a **dynamic file name**. Check listening with `ss -tunelp | grep 514`.

### Client: forward logs

```
*.* @192.168.1.10:514     # single @ = UDP
*.* @@192.168.1.10:514    # double @@ = TCP
$ActionQueueType LinkedList        # queue messages on disk if server is down
$ActionQueueFileName queue
$ActionResumeRetryCount -1         # retry forever
$ActionQueueSaveOnShutdown on
```

RainerScript equivalent: `action(type="omfwd" target="192.168.1.10" port="514" protocol="tcp")`.

### Template properties

`%msg%`, `%HOSTNAME%`, `%PROGRAMNAME%`, `%syslogtag%`, `%syslogseverity%`, `%syslogfacility%`, `%FROMHOST-IP%`, `%timegenerated%`, `%TIMESTAMP%`, `%PRI%`, `%APP-NAME%`, `%MSGID%`, `%$year%`.

### Four filter types

1. **Selector-based** (traditional) – `mail.info /var/log/maillog`. Facility and priority only.
2. **Property-based** (unique to rsyslog) – starts with **`:` in column 1**: `:property, [!]compare-operation, "value"`
   - properties: `msg`, `hostname`, `fromhost-ip`, `syslogtag`, `programname`, `timegenerated`… (property names are **case-sensitive**: `msg` works, `MSG` doesn't)
   - operations: **contains** (substring, no wildcards), **isequal** (whole value equal), **startswith** (faster than regex), **regex** (POSIX BRE), **ereregex** (POSIX ERE); `!` negates
   - `:msg, contains, "ID-4711"` is case-sensitive; `:msg, regex, "fatal .* error"` matches "fatal net error" but not "fatal error"
3. **Expression-based** – starts with **`if`** in column 1: `if $msg contains "error" then { action(...) stop }`
4. **BSD-style blocks** – no longer supported since v7; don't use.

### RainerScript control structures

`if / else if / else`, **`call`** (tie rulesets together), **`continue`** (no-op), **`foreach`** (JSON only), `stop`. Built-in functions like `strlen($msg)`, `tolower($syslogtag)`; module functions need `module(load="…")` first. `global()` sets global parameters once; `include(file="…")` pulls in snippets.

```
if ($msg contains "important") then {
    action(type="omfile" file="/var/log/important.log")
} else if ($msg startswith "slow-query:") then {
    action(type="omfile" file="/var/log/slow_log.log")
} else {
    action(type="omfile" file="/var/log/general.log")
}
```

| Legacy | RainerScript action |
| --- | --- |
| /var/log/file | action(type="omfile" file="/var/log/file") |
| `@remote` (UDP) | action(type="omfwd" target="remote" protocol="udp") |
| `@@remote` (TCP) | action(type="omfwd" target="remote" protocol="tcp") |
| :omusrmsg:user | action(type="omusrmsg" users="user") |
| & \~ | stop |

### TLS in rsyslog

Classic syslog is clear text, open to sniffing and man-in-the-middle. TLS gives encryption + **mutual authentication**. Steps: create a **CA** (private + public key with GnuTLS `certtool`), generate server and client keys, certificate requests and CA-signed certificates, copy them over, configure the **gtls** driver. Usual port **6514**.

- Driver mode: **0 = unencrypted**, **1 = TLS**.
- Auth modes: **anon**, x509/fingerprint, x509/certvalid, **x509/name** (certificate valid + subject name matches PermittedPeer).
- TLS is **hop-by-hop**, not end-to-end, and doesn't protect against forged content inside the message (a malicious relay can still inject bad data).

### Rotation via output channel

`$outchannel log_rotation,/var/log/log_rotation.log,1047552,/home/log_rotation_script` defines (name, file, max-size in bytes, command at max). Activate with `*.* :omfile:$log_rotation`.

## 6. syslog-ng and Fluentd / Fluent Bit ★★★

### syslog-ng ("next generation")

Alternative to rsyslog for **centralised and trusted** logging: TCP and TLS transport, **disk-based buffering**, SQL/NoSQL destinations, high performance. Supports RFC 3164, RFC 5424, JSON and journald formats. Open Source Edition = **syslog-ng OSE** (lecture used 3.36). Modes: **client, relay, server**. It also exposes stats about itself (`syslog-ng-ctl stats`, `syslog-ng-ctl status`), and an **exporter** can turn that into monitoring data.

Main config: **syslog-ng.conf**. Syntax is **C-like**, everything is **case-sensitive**, statements end with **`;`**, `-` and `_` are interchangeable, and the **first line must be `@version: 3.36`** (without it syslog-ng assumes a 2.x config). `@include "file"` pulls in snippets (no @version in them), `@module name` / `@requires name` load modules. List modules: `syslog-ng --version`; describe them: `syslog-ng --module-registry`. Validate config: `syslog-ng -s` (syntax only).

**Why `@version` matters:** it tells syslog-ng which version's config syntax and defaults the file is written for, so it must be the first line of syslog-ng.conf. Without it, syslog-ng assumes an old 2.x config and runs in compatibility mode with warnings; if it is older than the installed syslog-ng, syslog-ng warns and may keep the old default behaviour. Versioned configs were introduced in syslog-ng 3.0. Files pulled in with `@include` are snippets and must not contain their own `@version`: they follow the main file's version. Don't confuse it with the `1` after the PRI in an RFC 5424 message, which is the syslog protocol version.

**The model: source → (filter / parser / rewrite) → destination, wired together by a log path.** Sources and destinations are independent objects; only the `log {}` statement connects them.

```
@version: 3.36
@include "scl.conf"

options { use-dns(no); keep-hostname(yes); mark-freq(10); time-reap(30); };

source s_local   { system(); internal(); };
source s_network { syslog(transport(tcp) port(601)); };
source s_udp     { network(transport(udp) port(514)); };

filter f_auth  { facility(auth, authpriv); };
filter f_level { level(info..emerg); };

template t_short { template("${R_ISODATE} ${HOST} ${PROGRAM}: ${MESSAGE}\n"); };

destination d_secure { file("/var/log/lab/secure.log" template(t_short) create-dirs(yes)); };
destination d_remote { network("10.1.2.3" transport("tcp") port(1601)
                         disk-buffer(reliable(yes) capacity-bytes(1048576) dir("/var/lib/sng"))); };

log { source(s_local); source(s_udp); filter(f_auth); destination(d_secure); };
```

| Global option | Meaning |
| --- | --- |
| use-dns(yes/no) | Resolve host names or not |
| keep-hostname(yes/no) | Trust the HOST field in the message vs rewrite it with sender IP/name |
| keep-timestamp(yes/no) | Use sender's timestamp vs time of reception |
| time-reap() | Seconds before an idle file/pipe is closed |
| log-fifo-size() | Output queue size (default 10000) |
| log-msg-size() | Max message length (default 65536) |
| mark-freq() | Seconds between MARK messages (default 1200) |
| perm() | Output file permissions (default 0600) |
| on-error() | What to do if a type conversion fails (default: drop message, log error) |

**Source drivers:** `internal()` (syslog-ng's own messages), `system()` (auto-detect native OS logs), `file()`, `pipe()`/`fifo()`, `program()` (read stdout of an app), `pacct()` (process accounting), `syslog()` (IETF/RFC 5424, TCP/UDP/TLS), `network()`/`tcp()`/`udp()` (BSD/RFC 3164), `unix-stream()`/`unix-dgram()` (local sockets), `snmptrap()`, `mbox()`.

**Destination drivers:** `file()`, `pipe()`, `program()` (send to stdin), `sql()`, `syslog()`, `network()`, `tcp()`/`udp()`, `usertty()` (user's terminal), `smtp()` (email), `snmp()` (send traps), Elasticsearch, etc.

**Filter functions:** `facility()`, `level()`/`priority()` (ranges with `..`), `host()`, `program()`, `match("regex" value("MESSAGE"))`, `message()`, `netmask()`, `source()`, `tags()`, `inlist()`, `filter()` (call another). Combine with `and`, `or`, `not`. A log path with several filters: **all must pass**.

Other building blocks:

- **Templates / macros** format output: `${HOST}`, `${PROGRAM}`, `${MESSAGE}`, `${ISODATE}`. Macros **without `R_`** = time in the message; **with `R_`** (`${R_ISODATE}`) = time of reception. Matters when clocks differ.
- **Parsers** extract fields: `csv-parser()` (split by delimiter), `regexp-parser()`. **Rewrite** rules change a field before later steps.
- **channel {}** embeds several objects (source + parser) inside one object; cheaper than reparsing later.
- **flow-control** pauses reading an input when the destination can't keep up (works for TCP; back-pressure **can't travel back through UDP**). **disk-buffer()** holds messages while a destination is down.
- **TLS**: `transport("tls")` + `tls(key-file() cert-file() ca-dir())`; server needs certificate + key; `peer-verify(optional-untrusted)` disables mutual authentication. Usual port 6514.

### Fluentd

Open-source **data collector** from the **CNCF** (Cloud Native Computing Foundation) that unifies log collection from many sources. Highlights: high performance, built-in reliability (buffering, retries), **structured (JSON) logs**, **pluggable architecture** with 300+ input/filter/output plugins. Turns M sources × N destinations into M + N connections.

Every Fluentd event has **tag** (routing label, e.g. `backend.apache`), **time**, and **record** (key/value JSON). Tags decide which filters and outputs apply. Final destinations are called **sinks**.

```
<source>
  @type tail                    # follow a file
  path /var/log/httpd.log
  format apache2
  tag backend.apache
</source>
<source>
  @type forward                 # receive from Docker / other Fluent nodes
  port 24224
</source>
<filter backend.**>
  @type record_transformer      # add fields
</filter>
<match backend.*>
  @type copy                    # send one event to several outputs
  <store> @type elasticsearch </store>
  <store> @type mongo </store>
</match>
```

Recognise Fluentd by **`<source>`, `<match>`, `<filter>`, `@type`** XML-ish blocks and port **24224** (forward protocol, used by Docker's fluentd logging driver). Useful filters: `grep` (keep/remove records by condition), `record_transformer` (add fields); `copy` output fans out to multiple `<store>`s.

### Fluent Bit

Lightweight collector/forwarder **written in C**, very low memory use, for IoT, embedded systems and Kubernetes nodes (often the **default log agent in Kubernetes**). CNCF graduated. Typical pattern: **Fluent Bit on every node → Fluentd (aggregator) → storage/search backend**.

### Which one when?

| Use | When |
| --- | --- |
| **rsyslog** | Linux host logs, daemon integrated with the OS, high-throughput syslog forwarding |
| **syslog-ng** | Syslog-centric pipelines with strong parsing/filtering, reliable TLS + disk buffering |
| **Fluentd** | Logs from non-syslog sources, already-JSON application events, tag-based routing, need a specific plugin |
| **Fluent Bit** | Resource-constrained nodes, edge collection feeding a central aggregator |

Remember the distinction: **syslog** is the protocol/message format family; **rsyslog** and **syslog-ng** are daemons that implement it; **Fluentd** is a general event collector that can *also* receive syslog.

## 7. Monitoring basics, SNMP and Docker ★★★

### What we monitor and why

Monitoring ensures availability, tracks resource use (**CPU, RAM, disk, bandwidth**), checks hardware (servers, routers, links, UPS, HVAC), services (HTTP/S, DNS, DHCP, SMTP, POP3, IMAP, SSH, NTP, databases) and **SLAs**, so problems are fixed before users notice. Main monitoring protocols in the course: **SNMP (v1/v2/v3), NetFlow (and J-Flow, sFlow, IPFIX), SSH**.

### SNMP – Simple Network Management Protocol

One of the oldest monitoring protocols (**RFC 1157**), application layer, part of TCP/IP, still everywhere. **Lightweight**. Uses two concepts: **polling** (manager asks) and **traps** (device tells). SNMP is *monitoring*, not a log collector.

| Component | Role |
| --- | --- |
| **Manager / NMS** (Network Management System) | Queries agents, receives responses and traps, can set values |
| **Agent** | Small program on the managed device; collects local info, answers the manager, sends traps; can proxy non-SNMP devices |
| **MIB** (Management Information Base) | The "list of things you can ask" a device; virtual database of managed objects, written in **SMI** (subset of ASN.1) |
| **OID** (Object Identifier) | Dotted number path through the MIB tree that names one object |

Agent types: **extensible** (modular, can spawn sub-agents via AgentX, more resilient), **monolithic** (non-extensible, optimised for one platform, less overhead), **proxy/gateway** (for devices that can't run an agent).

OID examples: `1.3.6.1.2.1.1.3.0` = **sysUpTime**, `.1.3.6.1.2.1.1.5.0` = **sysName**. The `1.3.6.1.2.1` prefix is MIB-2 under iso.org.dod.internet.mgmt.

| Operation | Direction | Notes |
| --- | --- | --- |
| **GET** | Manager → agent | Read one known object |
| **GETNEXT** | Manager → agent | Next OID in the tree; basis of **snmpwalk** |
| **GETBULK** | Manager → agent | Many values at once (v2+) |
| **SET** | Manager → agent | Change a writable object |
| **TRAP** | Agent → manager | Unsolicited, **not acknowledged** (e.g. interface down, failed login, fan failure) |
| **INFORM** | Agent → manager | Like a trap but **acknowledged** |

**Ports: UDP 161** for requests/responses (manager initiates), **UDP 162** for traps (agent initiates).

| Version | Key point |
| --- | --- |
| SNMPv1 | Original; 32-bit counters; **community strings** |
| SNMPv2c | 64-bit counters, GETBULK, still **community strings** (plain text) |
| **SNMPv3** | Adds **authentication, encryption (privacy), access control**; uses **users/groups** instead of community strings |

**Community strings** act as embedded passwords shared by manager and agent, **read-only (often "public") or read-write**, sent **unencrypted** in v1/v2c.

SNMPv3 security levels:

| Level | Auth | Encryption |
| --- | --- | --- |
| **noAuthNoPriv** | No (username only) | No |
| **authNoPriv** | Yes (e.g. SHA/MD5) | No |
| **authPriv** | Yes | Yes (e.g. AES/DES) |

Best practice: use **SNMPv3 authPriv**, restrict with **ACLs**, use read-only views in snmpd.conf. Commands: `snmpget`, `snmpwalk -v2c -c public host`, `snmptrap`. Polling is relatively expensive at scale; alternatives like **OpenTelemetry** exist. Metrics are stored in a **time-series database** (indexed by time).

SNMP management functions: configuration, fault, performance, accounting and security management.

### Docker essentials

Docker packages an application and its dependencies into a **container**: a lightweight, isolated process that **shares the host kernel** (a VM runs a full guest OS on a hypervisor). Architecture is **client-server**: `docker` CLI talks to the **dockerd** daemon over a REST API.

- **Image** – read-only template built in **layers**; a layer is rebuilt only if it or anything below it changed (so copy rarely-changing files early in the Dockerfile).
- **Container** – runnable instance of an image; changes not in a volume disappear when it is removed.
- Commands: `docker pull`, `docker images`, `docker run -it -p 8080:80 -v /host:/ctr image`, `docker ps` (`-a` all), `docker exec -it <id> bash`, `docker stop/rm`, `docker logs <id>`, `docker compose up / logs --tail=80 <svc> / restart <svc>`.
- Security practices from the practice: run as non-root (`USER nobody`), multi-stage builds, `.dockerignore`, build secrets via `--mount=type=secret` instead of build args, **Docker Hardened Images**, `docker scout cves` to scan.

**Container logging:** apps should write to **stdout/stderr**; Docker captures it (default `json-file` driver, read with `docker logs`). The **fluentd logging driver** ships container logs to Fluentd's `forward` input on port **24224**; a `program()` source or syslog driver are other options.

## 8. NetFlow, SSH, Prometheus and network monitoring ★★★

### Metrics vs packets vs flows

| Data | What it is | Strength | Limit |
| --- | --- | --- | --- |
| **Metrics** | Pre-summarised numbers (CPU %, request count) | Compact, easy to graph/alert | Don't show *who* |
| **Packets (PCAP)** | Copies of individual packets | Full detail, payload ("what was said") | Huge storage, privacy risk, slow at scale |
| **Flows** | Summaries of conversations | Compact, cheap long retention, top talkers ("who talked to whom, how much, how often") | **No payload** |

Common workflow: **flows to spot and rank** something interesting → **packets to investigate and prove** it. Encryption (TLS) hides payload but flow metadata stays useful.

### NetFlow

Cisco technology (now the generic name) for exporting IP flow statistics from routers/switches; standard for IP operational data; used for network/security monitoring, planning, traffic analysis, accounting/charge-back.

A **flow** = unidirectional sequence of packets sharing the same key. Basic **5-tuple**: src IP, dst IP, src port, dst port, protocol. Original Cisco NetFlow uses **7 keys**: those five + **ingress interface** + **ToS**. A flow record holds the key plus **packet count, byte count, start/end time**, TCP flags, interface. It records **volume and type, not content**.

| Component | Role |
| --- | --- |
| **Flow exporter** | Router/switch/probe that aggregates packets into flows and exports records |
| **Flow collector** | Receives, stores and pre-processes flow records |
| **Analyzer / analysis application** | Queries and summarises (intrusion detection, traffic profiling, top talkers) |

- Export over **UDP**, no fixed port in the standard (RFC 3954); most common **2055**, also 9555, 9995, 9996.
- Versions: **v5** (fixed format, widely deployed, IPv4 only), **v9** (**template-based**, extensible, IPv6; RFC 3954), **IPFIX** (IETF standard based on v9), **sFlow** (**sampling-based**, switches), **J-Flow** (Juniper), NetStream (HP/Huawei).
- v9/IPFIX: the exporter first sends a **template** describing the fields; the collector **can't decode data records without it**; templates are **refreshed periodically** (UDP is unreliable). One UDP export packet carries many flow records, so export packets ≠ flows.
- Flows are exported when idle (inactive timeout), when the **active timeout** is reached (long flows split into several records), on TCP FIN/RST, or when forced.
- Generate flows **on the router** (no extra hardware, some CPU load) or on a **passive probe** fed by a mirror port (softflowd, nProbe).
- Cisco Stealthwatch: flow stitching, deduplication, NAT stitching. Tools: nfdump/NfSen, ntopng, ElastiFlow, ManageEngine NetFlow Analyzer.

Flow analysis patterns: **top sources by bytes** → bulk transfer/exfiltration; **top sources by flow count / many distinct destination ports** → scanning (breadth, little data); **high fan-out** (one source → many destinations on one port, no replies) → scanning/spam; **low fan-out, repetitive, regular timing, bidirectional** → C2 beaconing (or legitimate polling). **High bytes ≠ high flows.**

### Monitoring over SSH

Agentless: the monitoring server logs in over SSH (credentials, preferably root or key) and runs commands. **PRTG SSH sensors**: Disk Free, INodes Free, Load Average (1/5/15 min), Meminfo, Remote Ping, Script. Key auth: `ssh-keygen -t rsa`, `ssh-copy-id server`, `ssh-agent`/`ssh-add` cache the pass-phrase; sshd config in /etc/ssh/sshd\_config (`PasswordAuthentication`, `PubkeyAuthentication`).

### Prometheus

Open-source metrics system (CNCF). A **central server/collector, not an agent**.

- **Pull-based**: Prometheus **scrapes** HTTP `/metrics` endpoints of **targets** at a set interval (default **1 min** in the lecture; tune per service).
- **Exporters** expose metrics for things that don't natively: **node\_exporter** (Linux host metrics, port 9100), **snmp\_exporter** (SNMP devices), **blackbox\_exporter** (probe HTTP/ICMP/TCP services).
- Stores everything as **time series** in a local on-disk TSDB (`/var/lib/prometheus/data`); a series is identified by **metric name + labels** (key/value pairs): `http_requests_total{job="api", status="500"}`.
- Query language **PromQL**, e.g. `up == 0` (target down), `rate(http_requests_total[5m])`, `node_memory_MemAvailable_bytes`.
- Alerting needs the separate **Alertmanager** (email, SMS, Slack). **Grafana** is the usual dashboard.
- Remote storage: **Grafana Mimir** (long-term, scalable, multi-tenant, **100% PromQL-compatible**, Prometheus sends via `remote_write`, data in object storage in 2-hour blocks).
- Push-gateway exists for short jobs, but the default model is pull.

Time series storage options: flat files (limited), relational DB (scaling and gap issues), NoSQL / dedicated TSDB (best).

### Network monitoring tools (know name + one-liner)

| Tool | Key facts |
| --- | --- |
| **PRTG** (Paessler, Germany) | Commercial; unit = **sensor**; **100 sensors free**; agent-based or agentless; 10+ notification methods |
| **Cacti** | Free, open-source (GPL) **performance graphing**; built on **RRDtool**; PHP + MySQL; poller every 5 min via cron; **Spine** = fast multi-threaded poller; data types GAUGE (current value) vs COUNTER (only increases) |
| **Nagios** (Core/XI) | One of the oldest open-source infrastructure monitors; built-in alerting |
| **Zabbix** (Latvia) | Enterprise open-source **distributed** monitoring; free, no limits; agent (Zabbix agent 2) + agentless; JSON API; network discovery/maps |
| SolarWinds NPM | Commercial network performance monitor |
| **ManageEngine NetFlow Analyzer** | Flow analysis (NetFlow, sFlow, J-Flow, IPFIX), capacity planning, NBA anomaly detection mapped to MITRE ATT&CK, IP SLA (jitter, latency, MOS) |
| **ntopng** | Open-source web traffic analysis (successor of ntop); top talkers; nDPI; input from SPAN/TAP or flows via **nProbe** |
| **ElastiFlow** | Flow collector that enriches NetFlow/IPFIX/sFlow into searchable records (now commercial) |
| **Datadog** | Cloud SaaS observability (2010), agent-based + agentless |
| **OpenTelemetry** | Not a dashboard: vendor-neutral **standard/protocol (OTLP)** + SDKs for logs, metrics, traces |

### Getting traffic to a sensor

- **TAP** (Test Access Point): passive physical splitter; forwards *all* traffic incl. physical errors; **fail-safe** (traffic keeps flowing if the TAP fails).
- **SPAN / port mirroring** (Switch Port Analyzer): a switch **feature** copying frames from source ports/VLANs to a destination port; RSPAN extends it across switches. May drop under load.
- A sensor only sees what passes its observation point; on a switched network a normal host does **not** see others' unicast traffic.

### Packet analysis: Wireshark and tcpdump

Wireshark (GUI) and **tshark** (its CLI), **tcpdump** (CLI; windump on Windows) capture to **PCAP**. NetworkMiner is another analyzer.

- **Capture filters** (BPF, applied while capturing; dropped packets are never stored): `tcpdump -i eth0 port 514`, `tcpdump -w out.pcap host 10.0.0.5`, read back with `tcpdump -r out.pcap`.
- **Display filters** (Wireshark, applied during analysis; don't change the file): `ip.src == 147.32.84.165 && tcp.dstport == 25`, `tcp.flags.syn == 1 && tcp.flags.ack == 0` (connection starts only), `http`, `dns`.
- Useful views: Statistics → Protocol Hierarchy, Endpoints, **Conversations** (rank by bytes vs packets), I/O Graph, **Follow TCP Stream** (rebuild plaintext content).
- Lessons: **packet count ≠ connection count ≠ number of targets**; a port only *suggests* a protocol; "TCP" is a transport-level fact; hash evidence (SHA-256) before analysis; normalise timestamps to UTC.
- **SDN** separates the **control plane** from the **data plane**; a network controller (e.g. WLC) decides what traffic goes where.

## 9. Manual log analysis: grep, awk, sed, regex ★★★

**Log analysis** = gathering, correlating and analysing log information centrally to understand what is happening and give business insight (root cause, trends). Why: compliance, situational awareness, ROI/retention planning, measuring security, incident response. Main problem: **volume** and complex relationships; **correlation is the hardest part**; analysts drown in alerts, most of which are **benign triggers**. Manual review is exhausting and only easy for simple logs.

### Classic tools

| Tool | Use |
| --- | --- |
| `cat`, `less`, `more` | View; `less` handles GB files and searches with `/GET` |
| `head -5`, `tail -20` | First/last lines |
| **`tail -f` / `tail -F`** | Follow live (`-F` survives rotation) = **real-time review** |
| `grep`, `grep -E` (= `egrep`) | Search patterns |
| `zgrep`, `zcat` | Search/view **compressed** (.gz, rotated) logs without unzipping |
| awk | Field-based processing language |
| sed | **Stream editor**: substitute/delete lines |
| cut -d':' -f1,6 | Pick fields by delimiter |
| `sort`, `sort -u`, `sort -rn` | Sort, unique, reverse numeric |
| `uniq`, `uniq -c` | Remove *adjacent* duplicates / count them (so **sort first**) |
| wc -l | Count lines |
| tr -d '"' | Delete characters |
| jq | Query **JSON** logs |
| journalctl | systemd journal |
| **lnav** | Logfile Navigator: merges, tails, filters, runs **SQL** over local logs |
| Logwatch | Daily summaries |

Never use a text editor on evidence; use read-only tools.

### grep options

| Option | Meaning |
| --- | --- |
| -i | Ignore case |
| -v | **Invert**: lines that do *not* match (grep NOT) |
| -c | Count matching lines |
| -E | Extended regex (`\|` not needed for OR) |
| -F | Fixed string, no regex |
| `-w` / `-x` | Whole word / whole line |
| -r | Recursive |
| -n | Show line numbers |
| -o | Print only the matching part |
| -e p1 -e p2 | Several patterns (OR) |

OR: `grep 'Tech\|Sales'`, `grep -E 'Tech|Sales'`, `egrep 'Tech|Sales'`, `grep -e Tech -e Sales`. AND (no operator): `grep -E 'Dev.*Tech'` or pipe `grep Manager f | grep Sales`. NOT: `grep -v Sales`.

### Regular expressions

| Token | Meaning |
| --- | --- |
| . | Any single character |
| \* | Previous item **0 or more** times |
| + | 1 or more (ERE) |
| ? | 0 or 1, optional (ERE) |
| {n,m} | Between n and m times |
| `^` / `$` | Start / end of line (anchors) |
| `[abc]`, `[0-9]` | Character class |
| \[^abc\] | **NOT** these characters (`^` first inside brackets) |
| `\|` / \` | \` |
| ( ) | Group (ERE) |
| `\d` `\w` `\s` | Digit, word char, whitespace (PCRE: `grep -P`) |
| `[:digit:]` `[:alpha:]` `[:space:]` | POSIX classes, used as `[[:digit:]]` |
| \\ | Escape a metacharacter (`\.`) |

Metacharacters: `^ $ . [ ] { } - ? * + ( ) | \`. **BRE** (basic, default grep, rsyslog `regex`) needs `\|`, `\+`; **ERE** (`grep -E`, rsyslog `ereregex`) doesn't.

Examples to recognise: `^[0-9]{1,3}(\.[0-9]{1,3}){3}` = IPv4 at line start; `bash$` = lines ending in bash; `fatal .* error` = "fatal", anything, "error"; `(UNION|SELECT|%27|OR '1'='1)` = SQL-injection indicators; `\.\./` = directory traversal; `<script>|onerror=|javascript:` = XSS indicators.

### Apache combined log and awk fields

```
192.168.1.100 - - [10/Jan/2024:13:55:36 +0000] "GET /index.html HTTP/1.1" 200 2326 "-" "Mozilla/5.0 ..."
   $1        $2 $3        $4              $5     $6      $7        $8     $9   $10   referer  user-agent
```

$1 client IP, $4 timestamp start, $6 method (with `"`), **$7 path**, **$9 status code**, **$10 bytes**. User-agent is at the end (`$NF` = last field).

### awk essentials

- `awk '{print $1}'` – first field (default separator: whitespace). `$0` = whole line.
- `awk -F':' '{print $1}' /etc/passwd` – custom separator (or `BEGIN {FS=":"}`).
- `BEGIN {}` runs once before input, main block per line, `END {}` once after (summaries).
- Variables: **NR** (line number / count of lines read), **NF** (number of fields; `$NF` last field), **FS** / OFS (input/output separator), RS, FILENAME.
- Patterns: `awk '$9 == 404'`, `awk '$9 ~ /404/ {print $7}'`, `awk '/bash$/'`, `awk 'NR < 6'`, `awk 'NR==8,NR==12'`.

### Pipelines to recognise (from your Lab 4)

```
wc -l access.log                                              # total requests
awk '{print $1}' access.log | sort -u | wc -l                 # unique IPs
awk '{print $1}' access.log | sort | uniq -c | sort -rn | head -10   # TOP TALKERS
awk '{print $9}' access.log | sort | uniq -c | sort -rn       # status code distribution
awk '$9 == 404 {print $7}' access.log | sort | uniq -c | sort -rn | head -5  # top missing URLs
grep -i nikto attack_access.log | awk '{print $1}' | sort | uniq -c   # scanner by IP
awk '{print $4}' access.log | cut -d: -f2 | sort | uniq -c    # requests per hour
awk '{print $6}' access.log | tr -d '"' | sort | uniq -c       # HTTP methods
awk '{s+=$10} END {print s/1024/1024 " MiB"}' access.log       # total bandwidth
zgrep "Failed password" /var/log/auth.log.*.gz | wc -l        # search rotated logs
```

`uniq -c` output looks like `     523 66.249.73.135 ` (count first). A high count alone doesn't prove malice (crawlers, heavy users).

### sed

- `sed 's/old/new/'` replaces first match per line; `s/old/new/g` all matches.
- `sed -E 's/\.[0-9]+$/.XXX/'` → anonymise last IPv4 octet (`192.168.1.25` → `192.168.1.XXX`).
- `sed -n '10,20p'` print lines 10–20; `sed '/DEBUG/d'` delete lines containing DEBUG; `sed 's/\s\+/ /g'` squeeze whitespace.
- sed never changes the file unless `-i` is given.

### Windows equivalents

Event Viewer (filter by type, category, Event ID, source, user, time), **Log Parser** (`SELECT * FROM System` SQL-like), Log Parser Lizard (GUI), PowerShell `Get-WinEvent`.

### Acting on analysis results

- **Summaries and trends** (top 10 attacks, top suspicious IPs, top bandwidth users) can trigger action.
- **Correlated events**: individually unimportant events that together indicate something bigger.
- **Pattern discovery** (now often AI-assisted).

## 10. Filtering, normalization and correlation ★★★

The automated logging process runs in a fixed order: **raw log data → filter → normalize → correlate → action** (to analysts, alerts, notifications, long-term storage). Dropped messages go to an **exceptions store** for later review.

### Filtering

Keeping or discarding log data (and parsing it into a common format where possible). Dropping means removing from the **analysis path, not deleting** – send it to cheap/slow storage.

| Usually safe to drop | Never drop |
| --- | --- |
| Debug/trace output | Authentication success **and** failure |
| Health checks | Privilege, role, group changes |
| Repeated identical messages | Config/policy changes |
| Verbose success messages | Audit trails, security alerts |
|  | Anything required by regulation |

**Artificial ignorance** (coined by **Marcus Ranum**): filter out everything you *know* is harmless; whatever survives is worth looking at. Classic pipeline: strip variable parts with `sed`, then `sort | uniq -c | sort -n` to see how often each message type occurs – rare ones float to the top.

### Normalization

Parsing log messages into components (timestamps, IPs, users…) and mapping every vendor's format to **one common schema**. The result is called an **event**. Includes **categorization** (e.g. vendor's `ID = 6856` becomes "login failure"), which makes correlation rules robust and vendor-independent.

Steps: (1) get product documentation, (2) read what each raw field means, (3) write the parsing expression (usually **regex**), (4) test on sample data, (5) deploy.

Important normalized fields: **source/destination IP**, **source/destination port**, **taxonomy** (category of meaning), **timestamps** (two kinds: generated on device vs received by logging system; the hardest field; run NTP), **user info**, **priority** (vendor's opinion; re-map to low/medium/high for *your* environment).

- **Keep the raw log**: either inside the normalized event or on disk with a pointer back to it. Needed to prove validity and for retention rules.
- **Enrichment**: adding fields (geo-IP, asset owner) during parsing.
- Free-text logs need parsers that break when the vendor rewords a message; structured (JSON) logs only need field renaming. Parsing tools: **Logstash grok**, dissect, Fluent Bit parsers, syslog-ng csv/regexp parsers.

### Correlation

Tying several similar or dissimilar events into one piece of knowledge that something bigger is happening (a connection here + failed login there + app launch elsewhere = compromise). Two basic forms: **rule-based** and **statistical**.

**Micro-level (atomic) correlation** – within fields of one event or a set of events; depends on good normalization.

- **Field correlation**: items of interest in one or more fields.
- **Rule correlation**: a rule models a behaviour, e.g. "event E1 is a portscan AND event E2 has same src/dst AND is a firewall reject → act".
- Engines that remember state are **stateful rule engines (SRE)**. Features: **counting** (N occurrences, or unique occurrences like one port across many hosts), **timeout** (age out unmatched state to save memory), **rule reuse**, **priorities**, a rule **language** (XML, Lisp, proprietary), **actions**.

**Macro-level (fusion) correlation** – pulls in **other sources (context)**:

- **Vulnerability correlation**: compare IDS events with vulnerability-scan data (Nessus) to cut false positives (is the attacked host actually vulnerable?).
- **Profile/fingerprint correlation**: OS fingerprints, banners (**nmap -A**), NetworkMiner.
- **Anti-port correlation**: alert on traffic to ports that aren't known to be open (slow/low attacks, worms).
- **Watch list correlation**: known bad sources (e.g. SANS ISC top attackers).
- **Geographic location correlation**.
- **Environment data**: business hours, holidays, vacations, access rights, scheduled scans/backups, maintenance windows.

### SEC – Simple Event Correlator

Perl-based open-source correlation tool by **Risto Vaarandi** (Estonia); fills the gap between open-source tools and commercial SIEMs. Its core idea is **contexts** (placeholders that make it stateful).

| Rule type | Behaviour |
| --- | --- |
| **Single** | Match an event → run action |
| **SingleWithScript** | Match, run a script; exit 0 → `action`, else `action2` |
| **SingleWithSuppress** | Match, then ignore repeats for t seconds |
| **Pair** | Combine two events into one within a time range |
| **PairWithWindow** | Wait t seconds for the second event |
| **SingleWithThreshold** | Count matches in a window; act once threshold is hit |
| **SingleWith2Thresholds** | Act at threshold 1, then again if count falls below threshold 2 |
| **Suppress** | Matches and discards; no action |
| **Calendar** | Act at times like cron |

```
type=Single
ptype=RegExp
pattern=portscan (\d+\.\d+\.\d+\.\d+) -> (\d+\.\d+\.\d+\.\d+)
desc=$0
action=create PORTSCAN_$1_$2

type=Single
ptype=RegExp
pattern=reject (\d+\.\d+\.\d+\.\d+) -> (\d+\.\d+\.\d+\.\d+)
context=PORTSCAN_$1_$2
desc=$0
action=write - Portscan and firewall reject from $1 to $2
```

`$0` = whole matched line, `$1`, `$2` = regex groups. Actions: `write file|-`, `shellcmd`, `spawn` (output fed back into SEC), `event`, `create` (context). Related legacy tools: **Logsurfer**, **swatch**, LogHound (Vaarandi's pattern miner).

## 11. Statistical analysis and reporting ★★★

Statistics turn huge log volumes into context: they support detection and investigation, and show whether an alert's indicators appear elsewhere. Workflow: normalized data → aggregate → baseline → compare new values → visualise/report → act.

### Core techniques

- **Top talkers** – hosts responsible for most communication, built from flow/session data (NetFlow, firewall logs; SiLK `rwstats`, Kibana "top values"). A host that *suddenly enters* the list deserves a look.
- **Frequency** – count IPs/users/URLs/event IDs; **always within a time window** (300 hits per minute ≠ per month) and compare with that item's own history.
- **Baseline** – what "normal" looks like for a measure over time. Gives situational awareness, discovery of unknown threats, context for automation, security metrics. Needs plenty of normalized data and expert feedback; takes months to establish.
- **Threshold** – marks when a value leaves its baseline range; tie it to a window ("23 failures *per hour*"). Static vs **dynamic** (μ ± kσ per window).
- **Anomaly detection** – deviation from expected, incl. never-seen activity; a baseline is its basic form (UEBA applies it per user/host). A steady rise in connections can reveal a DoS early.
- **Windowing** – separate baselines for comparable periods (hour of day, weekday vs weekend, holidays). 40 logins at 03:00 is anomalous even if 40 at 10:00 is normal. Window types: **tumbling** (fixed, non-overlapping) and **sliding** (moving).

### The maths

```latex
\mu = \frac{1}{n}\sum x_k \qquad \sigma = \sqrt{\frac{\sum (x_k-\mu)^2}{n}} \qquad SE = \frac{\sigma}{\sqrt{n}} \qquad z = \frac{x-\mu}{\sigma}
```

- **Normal range μ ± 2σ** covers \~95% of values (μ ± 3σ \~99.7%) *if data is roughly normal*. Example: mean 10 failed logins/hour, σ = 3 → range 4–16; 23 is worth investigating.
- Use n − 1 instead of n for a sample σ.
- **Confidence interval** (μ ± 1.96·SE) describes uncertainty about the **mean**, narrows as n grows, and **cannot judge single events**. Judge individual values against the **normal range**.
- **z-score**: how many σ a value is from the mean; makes different metrics comparable; high z = unusual, *not proof of attack*; undefined when σ = 0.
- Log data is usually **skewed** (many small, few huge) → prefer **median and percentiles (p95, p99)**, and robust spread like **MAD** (median absolute deviation).
- Keep the **baseline period separate from the evaluation period** (otherwise the anomaly inflates μ and σ and hides itself), exclude past incidents, and roll the baseline forward.
- **Rarity ≠ risk**: a weekly backup is rare but fine; a "low and slow" attacker looks ordinary. Scores are rankings, not probabilities. Attackers can poison baselines.

### Things to baseline / not to baseline

Baseline: logons/logoffs (success and failure), privileged account use, MFA denials, processes on servers, bytes in/out, traffic per port, DNS queries, **log volume per source**, cloud API calls, first-seen usernames/ports. Don't baseline: things unrelated to what you monitor, measures with no security meaning, measures with too little data.

### Reports

| Technique | Example |
| --- | --- |
| **Top-N** | Top talkers, largest transfers (misses low-volume attacks) |
| **Bottom-N / rare** | Least common malware, first-seen processes, rare domains |
| **Baseline & threshold** | Failed logins per hour above μ + 2σ |
| **Windowing** | Logins outside business hours |
| **Count distinct** | One source failing on many systems (password spraying); one host using many ports |
| **Sequence (correlation)** | Many failures **followed by a success**; account created, used, deleted |
| **Trend** | Weekly log volume or failure trend |

Report categories: authentication & authorization, system & data change, network activity, resource access (files, databases, email), malware activity, critical errors & failures, identity & cloud, **logging pipeline health**.

**Pipeline health**: a **silent log source looks like a quiet network** (blind spot). Also watch ingestion lag, unparsed data (rules silently stop matching), clock skew (correlation breaks). Report it separately.

**Alerts vs reports vs dashboards**: alert = needs action now; daily/weekly report = review and trends; dashboard = interactive investigation. Move what needs fast action from reports into alerts. Too many alerts → **alert fatigue**.

Good charts state system, measure and period; honest axis scale; show thresholds and gaps. Actionable report = finding + why it matters + evidence + urgency + next step and owner. Regulations that require log reporting: ISO 27001 (A 8.15/8.16), **PCI DSS Req. 10**, **NIS2** (24 h early warning, 72 h notification), DORA, GDPR (72 h breach notice), **E-ITS OPS.1.1.5** (Estonian public sector), HIPAA.

**Machine learning**: clustering similar events, anomaly scoring, template mining, triage; LLMs can summarise but need checking; ML still needs good normalized data and baselines.

## 12. Log analysis tools and platforms ★★

### Build, buy or outsource

Log management is a **cost of doing business**, rarely a core competency.

| Option | Pros | Cons |
| --- | --- | --- |
| **Build** (usually open source) | Exactly what you need; low upfront cost; full control | You are the support; key-person risk; scalability; maintain compliance yourself |
| **Buy** (commercial) | Fast; many log sources; **SLAs**, vendor updates, training | Ongoing staff cost; **vendor lock-in**; vendors get acquired |
| **Outsource** (SaaS, managed SIEM, **MSSP/MDR**) | Provider does daily work; small footprint | **Loss of data control** (GDPR, data residency); provider doesn't know your environment; API/retention limits |

Selection checklist: collects 100% of logs, secure transport and storage, reports, alert on anything, proof of review, fast search, correlation, **cost per GB ingested and per day retained**, can you leave with your data.

### Quick tool map

| Need | Open source / free | Commercial / SaaS |
| --- | --- | --- |
| Quick look at a file | grep, awk, jq, journalctl, **lnav** | Log Parser Lizard |
| Ship and route logs | **Fluent Bit**, **OTel Collector**, Vector, **Logstash**, **Kafka**, rsyslog, syslog-ng | Cribl Stream |
| Search and dashboards | **Elastic (ELK)**, **OpenSearch**, Graylog Open, **Grafana Loki** | **Splunk**, Datadog, Sumo Logic, Loggly |
| Host intrusion detection (HIDS) | **OSSEC**, **Wazuh** | Atomic OSSEC |
| SIEM | Wazuh, Security Onion, Elastic Security | Splunk ES, **Microsoft Sentinel**, IBM QRadar, Google SecOps, Cortex XSIAM |
| Forensic timeline | **Plaso (log2timeline)**, Timesketch | – |
| Big data / data science | Spark, Drill, Jupyter | Databricks |

### Query languages (frequent MCQ material)

| Platform | Language |
| --- | --- |
| Elasticsearch / Kibana | Query DSL (JSON), **KQL**, ES\|QL (Lucene syntax too) |
| OpenSearch | Query DSL, **DQL** in Dashboards, SQL, **PPL** |
| Splunk | **SPL** (Search Processing Language) |
| Microsoft Sentinel | **KQL** (Kusto Query Language) |
| Grafana Loki | **LogQL** |
| Prometheus / Mimir | **PromQL** |
| Google SecOps | YARA-L |
| Graylog | Pipeline rules |

### The main platforms

- **Elastic Stack (ELK)** = **Elasticsearch** (search/analytics engine) + **Logstash** (ingest/transform pipeline, grok parsing) + **Kibana** (visualisation, Discover, dashboards). **Beats** (Filebeat, Winlogbeat) = lightweight shippers; **Elastic Agent + Fleet** is now the recommended collector. Elastic Security = SIEM with MITRE ATT&CK rules. Licensing: Apache 2.0 → SSPL/Elastic License → AGPLv3 added.
- **OpenSearch** = **AWS fork of Elasticsearch 7.10 + Kibana** (→ OpenSearch Dashboards), Apache 2.0, Linux Foundation. Security Analytics with **Sigma rules**. Powers Amazon OpenSearch Service, the Wazuh indexer, Graylog Data Node.
- **Splunk** (now Cisco): commercial leader; SPL; Splunkbase apps; **Universal Forwarder** (light agent) / Heavy Forwarder; **HTTP Event Collector (HEC)**; Enterprise (on-prem) vs Cloud. **Splunk Free: 500 MB/day**, no alerting, no users/auth, single instance; 60-day Enterprise trial.
- **Graylog**: centralised log management/SIEM; inputs syslog, **GELF**, Beats; OpenSearch for logs, **MongoDB** for config; streams, pipeline rules.
- **Grafana Loki**: "**like Prometheus, but for logs**"; **indexes only labels, not full text** → cheap object storage; queried with **LogQL** in Grafana; collector **Grafana Alloy** (Promtail is EOL); common for Kubernetes. Each unique label set = a **stream**, compressed into **chunks**. Keep labels **low-cardinality** (job, host, level), not user IDs or IPs. Part of the **LGTM** stack: Loki (logs), Grafana (view), Tempo (traces), Mimir (metrics).
  - `{job="nginx"} |= "error"` → nginx lines containing "error"
  - `{job="app"} | json | status >= 500` → parse JSON, keep 5xx
  - `sum by (host) (rate({job="sshd"} |= "Failed password" [5m]))` → failed SSH logins/sec per host
- **OSSEC**: open-source **HIDS**: log analysis, **file integrity monitoring**, **rootkit detection**, **active response**. Rules in **XML**: atomic (single event) vs composite (`frequency` + `timeframe` + `if_matched_sid`). Central server is Unix/Linux only; install dir `/var/ossec`; alerts in `/var/ossec/logs/alerts/alerts.log` and `YYYY/Mon/ossec-alerts-DD.log.gz`.
- **Wazuh**: **GPLv2 fork of OSSEC** (2015), "unified XDR and SIEM": agents, server, indexer (OpenSearch-based), dashboard; adds vulnerability detection, compliance mapping (PCI DSS, HIPAA, GDPR), MITRE ATT&CK.
- **Security Onion**: free threat hunting / NSM / log management distro: **Suricata** (IDS), **Zeek** (network metadata), full packet capture, osquery, Elasticsearch.
- **Adiscon LogAnalyzer**: PHP web front end for syslog/rsyslog data (same company as rsyslog).
- **Microsoft Sentinel**: cloud-native **SIEM + SOAR** on Azure (Log Analytics workspaces), **KQL**, playbooks (Logic Apps).
- **IBM QRadar**: DSMs, offense-based correlation, strong compliance reporting; SaaS sold to Palo Alto (Cortex XSIAM).
- **Loggly** (SolarWinds, SaaS, open standards, no proprietary agent), **Sumo Logic** (cloud-only, AWS-based), **Datadog** (logs + metrics + traces, "Logging without Limits").
- **Plaso / log2timeline**: builds a forensic **super timeline** from many sources; useful when logs may be altered; `psort`, Timesketch.
- Legacy/research: **Logsurfer** (groups related messages, like swatch), **LogHound** (frequent pattern mining, Vaarandi), Lire.

### Pipelines and big data

- **OpenTelemetry (OTel)**: CNCF vendor-neutral standard (**OTLP**) + SDKs for logs, metrics, traces; OTel Collector = receive → process → export. Benefits: less lock-in, **PII filtering before storage**, fan-out to several tools.
- **Apache Kafka**: distributed **event streaming** platform (from LinkedIn); buffers and fans out logs to multiple platforms; Kafka 4.0 dropped ZooKeeper (KRaft).
- **Apache Spark** (distributed analytics, Spark SQL, MLlib, from UC Berkeley), **Apache Drill** (schema-free SQL over files incl. syslog and PCAP), **Jupyter** (interactive notebooks, threat-hunting with MSTICPy).

### OpenSearch concepts (Lab 13)

| Term | Meaning |
| --- | --- |
| Document | One JSON record (one log event) |
| Index | Named collection of documents (like a table) |
| Shard (primary / replica) | Piece of an index; replica = copy on a *different* node |
| Node / cluster | One server / several working together |
| Mapping | The schema: field types decide what searches are possible |

- Cluster health: **green** = all shards allocated; **yellow** = all primaries but not all replicas (normal on a single node, no redundancy, no data loss); **red** = a primary missing, some data unavailable.
- Field types: **keyword** (exact value, filters/aggregations, case-sensitive), **text** (analysed into lowercase tokens for full-text search), numeric (ranges, averages), date.
- Queries: **match** (any words, analysed) → broadest; **match\_phrase** (words adjacent, in order); **term** (exact stored value, use on keyword fields). `bool` with `filter` (no scoring, fast), `must`, `must_not`, `should`. Time ranges with `gte`/`lt` (half-open).
- Aggregations (like SQL GROUP BY): `terms`, `date_histogram`, `cardinality` (approximate distinct), `avg/sum/max`.
- Bulk API can return HTTP **200 with `errors: true`**: check each item or rejected events vanish silently. Stable `_id` makes reloads **idempotent**.
- Error rate = failures / requests **of the same population**; missing ≠ zero; tiny denominators give unstable percentages; dashboards are for review, detection rules are explicit decisions (population + window + condition → ALERT / OK / INSUFFICIENT).

## 13. Logging security ★★★

Log analysis needs **integrity** (data correct and unaltered), **resilience** against modification/deletion, and **granular access control**. Proving integrity decides whether logs count as **legal evidence**; edited data is immediately invalid (keep copies and checksums/hashes).

### Attackers and motives

Not only outsiders: also an angry or merely curious **insider admin**, embezzlement, selling trade secrets. Motives: **avoid getting caught** (logs are evidence; misdirection), **steal information from logs** (credentials, transactional data), intelligence gathering. Goals: not being logged, destroying, modifying, or reading logs.

**Attack points**: source host (or the logging app), **transit** network, collector/agent, log data store, analysis system, and the **human analyst**.

### CIA model applied to logs

| Property | Attack | Examples | Defences |
| --- | --- | --- | --- |
| **Confidentiality** | Attacker **reads** logs | Sniff UDP 514 with tcpdump; learn apps, hosts, sudo users, leaked credentials; stolen DB password | Encrypt in transit (**syslog over TLS RFC 5425, port 6514**, RELP over TLS, HTTPS agents, SSH/stunnel/IPsec/WireGuard tunnels); restricted server accounts; **stealth log server**; encrypt DB connections; least-privilege queries |
| **Integrity** | Attacker **alters, deletes selectively, or inserts** fake entries | Selective deletion of own traces; modified messages; **bogus messages** with `logger` ("distraction", fake errors, framing others); UDP spoofing; **ARP-spoofing MITM** | **TCP + TLS with mutual auth**, **syslog-sign (RFC 5848)**, IPsec; **append-only** files (`chattr +a`, root can reset); journald trusted fields `_PID`, `_UID`, `_COMM` expose fake `logger` messages; **Forward Secure Sealing** (`journalctl --setup-keys` / `--verify`); static ARP / Dynamic ARP Inspection; hash chains, INSERT-only DB accounts, **WORM storage** (S3 Object Lock) |
| **Availability** | Attacker **deletes** logs, **disables** logging, or **blocks** analysis | `killall syslogd`, `rm`/zap of /var/log, linking .bash\_history to /dev/null (tools: zap, clear, cloak); **flooding** the network (packet loss) or log server; filling disk to force **rotation** of evidence; overwhelming the **analyst** with fake alerts (stick, snot) | **Central log server** (copy survives when the host copy is deleted); enough disk space; **rate limiting**; data reduction; source authentication |

Key reminders:

- **Encryption protects confidentiality, not integrity**: to detect tampering you need signatures, hashes, append-only or WORM storage.
- Classic syslog over UDP has **no authentication of source IP and no acknowledgement**, so anyone on the network can inject forged messages. Always prefer **TCP**.
- Attacks on the log *server* are worse than on a source, because **all** collected data is at stake.
- Attackers who know AI analyses logs may try to **poison the AI**.

### Stealthy logging and decoys

- **Stealthy logging** = hiding logging from attackers: hide it completely, or hide it and run a **fake/decoy logging daemon**. Amateurs usually just `killall syslogd`; a renamed syslog daemon (e.g. "cachefd") logging to an odd directory survives that.
- Advanced hiding uses kernel capabilities or a **loadable kernel module (LKM)**: effectively a **logging rootkit** (an attacker's own rootkit may interfere). LKMs load on demand with full kernel privileges; normal use = drivers, malicious use = rootkits.
- **Decoy syslog destination**: send fake logs to a fake server, unused IP, or (best) a **honeypot**. **Snort** can act as a fake log source; traffic to the fake log server means an **intruder is inside**, with almost no false alarms.
- **Honeypots** log network transactions, host activity and IDS alerts. **Cowrie** = SSH/Telnet honeypot logging logins and commands; **Thinkst Canary** = fake internal device; **Canarytokens** = bait files/links that alert when opened.

### Incident log review checklist (8 steps)

1. Identify usable log sources and automated tools.
2. **Centralise**: copy logs to one place.
3. Reduce noise: hide routine entries *after confirming they're benign*.
4. Check timestamps: reliable? time zones?
5. Focus on recent changes, failures, errors, status changes, access and admin events, anything unusual.
6. **Work backwards** in time from now.
7. **Correlate** across logs.
8. Form theories and confirm or disprove them with the logs.

Log sources: OS logs (/var/log, Windows Security/System/Application), application logs (web, DB), security tool logs (AV, change detection, IDS/IPS), outbound proxy logs, plus non-log sources.

What to look for: Linux (`Accepted password`, `Failed password`, `session opened/closed`, `new user`, `sudo: … COMMAND=`); Windows (4624, 4625, 4720, 4740, 1102); firewalls/Cisco ASA (`Built … connection`, `access-list … denied`, `Teardown TCP connection … bytes`, `User priv level changed`); web servers (many 404s on non-existent files, SQL/HTML code in the URL, 401/403 failures, 200 on files that aren't yours).

## 14. Recognise-the-example cheat sheet

If a question shows a snippet, these clues tell you what you're looking at.

### Which config file / tool is this?

| You see | It is |
| --- | --- |
| \*.info;mail.none   /var/log/messages | syslog.conf / rsyslog **sysklogd** selector + action |
| `$ModLoad imudp` / `$UDPServerRun 514` | rsyslog **legacy** format (starts with `$`) |
| `module(load="imtcp")` / `input(type="imtcp" port="514")` / `action(type="omfwd" …)` | rsyslog **RainerScript** |
| :msg, contains, "error" | rsyslog **property-based filter** |
| if $msg contains "x" then { … } | rsyslog **expression-based filter** |
| \*.\* @@10.0.0.5:514 | rsyslog forwarding over **TCP** (one `@` = UDP) |
| `& ~` or `& stop` | Stop processing this message after the previous action |
| `@version: 3.36`, `source s_x { … };`, `log { source(); destination(); };` | **syslog-ng.conf** |
| filter f { facility(auth) and level(warning..emerg); }; | syslog-ng filter |
| `${R_ISODATE}` vs `${ISODATE}` | syslog-ng macro: reception time vs message time |
| `<source> @type tail </source>`, `<match app.**>` | **Fluentd** config |
| \[Unit\] … \[Service\] ExecStart=… \[Install\] WantedBy=multi-user.target | **systemd unit file** |
| `weekly`, `rotate 4`, `compress`, `postrotate … endscript` | **logrotate** config |
| iptables -A INPUT -p tcp --dport 22 -j ACCEPT | Append firewall rule allowing SSH |
| -j LOG --log-prefix "X: " | iptables LOG target → kern.log, non-terminating |
| `scrape_interval`, `targets: ['host:9100']` | **Prometheus** config scraping node\_exporter |
| remote\_write: - url: http://mimir:9009/api/v1/push | Prometheus sending to **Mimir** |
| rate(http\_requests\_total\[5m\]) | **PromQL** |
| {job="nginx"} \|= "error" | **LogQL** (Loki) |
| index=web status=404 \| stats count by clientip | **SPL** (Splunk) |
| SecurityEvent \| where EventID == 4625 | **KQL** (Sentinel) |
| type=Single  ptype=RegExp  pattern=…  action=… | **SEC** rule |
| \<rule id="100002" level="10" frequency="8" timeframe="120"> | **OSSEC/Wazuh** XML composite rule |
| SELECT \* FROM System | **Log Parser** (Windows) |
| snmpwalk -v2c -c public 10.0.0.1 | SNMP walk with v2c community string |
| ip.src == 10.0.0.5 && tcp.flags.syn == 1 | **Wireshark display filter** |
| tcpdump -i eth0 udp port 514 -w x.pcap | **tcpdump capture** (BPF capture filter) of syslog traffic |
| `logging host 10.0.0.9` / `logging trap 4` | **Cisco IOS** syslog config |
| flow exporter … destination … transport udp 2055 | Cisco Flexible NetFlow exporter |

### Which log line is this?

| Line | What it tells you |
| --- | --- |
| <34>Oct 11 22:14:15 mymachine su: 'su root' failed for lonvick | RFC 3164; PRI 34 = facility 4 (auth) × 8 + severity 2 (crit) |
| <165>1 2003-10-11T22:14:15.003Z host app 1234 ID47 \[exampleSDID@32473 iut="3"\] msg | RFC 5424 (version `1`, structured data); PRI 165 = local4 (20) × 8 + notice (5) |
| Jan 2 08:44:54 ns1 sshd\[23661\]: Accepted publickey for anton from 65.211.15.100 | Successful SSH login (auth/authpriv log) |
| Failed password for invalid user admin from 1.2.3.4 port 5555 ssh2 | Brute-force / invalid user attempt |
| sudo: bob : TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/bash | Privilege escalation via sudo |
| %LINEPROTO-5-UPDOWN: Line protocol on Interface Gi0/1, changed state to up | Cisco: facility LINEPROTO, severity 5 (notification) |
| %SEC-6-IPACCESSLOGP: list 110 denied tcp 10.0.0.2(113) -> 10.0.0.15(34237) | Cisco ACL deny log, severity 6 |
| -- MARK -- | syslog MARK facility heartbeat |
| 10.1.1.1 - - \[10/Jan/2024:13:55:36 +0000\] "GET /index.html HTTP/1.1" 200 2326 | Apache combined/common log: $1 IP, $7 path, $9 status, $10 bytes |
| "GET /index.php?id=1' UNION SELECT …" | SQL injection attempt |
| "GET /../../etc/passwd" | Directory traversal |
| User-agent `Nikto` or `sqlmap` | Automated vulnerability scanner |
| Many SYNs to port 25 at many IPs, no SYN-ACK | SMTP scanning/spam bot (high fan-out) |
| `165.84.32.147.bl.spamcop.net` DNS query | DNSBL lookup of 147.32.84.165 (octets reversed) |
| \[1:1002:2\] WEB-IIS cmd.exe access \[Classification: …\] \[Priority: 1\] | **Snort** IDS alert |
| Windows event 4625 repeated, then 4624 | Failed logons followed by success: possible successful brute force |
| Event 1102 | Someone **cleared the Security log** |

### Pipeline output to recognise

```
$ awk '{print $1}' access.log | sort | uniq -c | sort -rn | head -3
    311 68.107.81.110
    219 92.96.127.2
    194 121.72.176.220
```

This is a **top talkers / top 10 visitors** report: count first, then IP, sorted by count descending.

### Easily confused pairs

| Pair | Difference |
| --- | --- |
| Trap vs Inform | Inform is acknowledged |
| UDP 161 vs 162 | Queries vs traps |
| `@` vs `@@` | UDP vs TCP forwarding |
| DROP vs REJECT | Silent vs sends error back |
| Capture filter vs display filter | Decides what's recorded vs what's shown |
| Push vs pull | Syslog/SNMP traps/Windows Event Log push; Prometheus pulls |
| Agent vs agentless | Software on target (Zabbix agent, PRTG probe) vs remote protocols (SNMP, SSH, WMI) |
| Micro vs macro correlation | Within events vs adding external context (fusion) |
| Normal range vs confidence interval | Judge single values vs uncertainty of the mean |
| Filtering vs normalization | Keep/drop vs convert to common format |
| Integrity vs confidentiality defence | Signing/hashing/append-only vs encryption |
| journald vs rsyslog | Binary, RAM by default, journalctl vs text files in /var/log |
| SysV init vs systemd | Sequential runlevels vs parallel targets |
| Fluentd vs Fluent Bit | Full aggregator (many plugins) vs lightweight C agent |
| Elasticsearch vs OpenSearch | Original vs AWS fork of 7.10 |
| OSSEC vs Wazuh | Original HIDS vs GPLv2 fork with SIEM features |
| Mimir vs Loki | Long-term metrics (PromQL) vs logs (LogQL, labels only) |
| NetFlow v5 vs v9 vs IPFIX vs sFlow | Fixed vs template vs IETF standard vs sampled |

## 15. Practice questions

Twenty questions in the exam's format. Answer first, then open the toggle.

**1.** A syslog message starts with `<30>`. What are its facility and severity? A) kern.alert  B) daemon.info  C) user.err  D) auth.notice

- Answer

  B. 30 ÷ 8 = 3 (daemon), remainder 6 (info).

**2.** In syslog.conf, what does `kern.warning /var/log/kern.log` log? A) Only warning  B) warning and everything less severe  C) warning and everything more severe  D) All kernel messages

- Answer

  C. A selector matches the given priority and all higher (more severe) ones: warning, err, crit, alert, emerg.

**3.** Which rsyslog line forwards all messages to 10.0.0.5 over TCP? A) `*.* @10.0.0.5:514`  B) `*.* @@10.0.0.5:514`  C) `*.* :omfwd:10.0.0.5`  D) `*.* ?10.0.0.5`

- Answer

  B. Double `@@` = TCP, single `@` = UDP.

**4.** Which rsyslog configuration format starts lines with `$`? A) sysklogd  B) RainerScript  C) legacy rsyslog  D) BSD-style blocks

- Answer

  C.

**5.** In syslog-ng, which statement connects sources to destinations? A) `channel`  B) `options`  C) `log`  D) `template`

- Answer

  C. The log path (`log { source(); filter(); destination(); };`).

**6.** By default, where does systemd-journald store logs on most systems, and what happens after a reboot? A) /var/log/syslog, kept  B) RAM (/run/log/journal), lost  C) /var/log/journal, kept  D) /etc/journal, lost

- Answer

  B. Volatile unless /var/log/journal exists or Storage=persistent is set.

**7.** Which command shows only the systemd journal entries for the SSH service and follows new ones? A) `journalctl -k sshd`  B) `journalctl -u sshd -f`  C) `tail -f sshd`  D) `journalctl -b sshd`

- Answer

  B.

**8.** Which SNMP message is sent by an agent without being asked and is NOT acknowledged? A) GET  B) SET  C) INFORM  D) TRAP

- Answer

  D. INFORM is the acknowledged version.

**9.** Which SNMP version replaces community strings with users and adds encryption? A) v1  B) v2c  C) v3  D) None of them

- Answer

  C. Security level authPriv gives both authentication and encryption.

**10.** Which statement about NetFlow is correct? A) It stores full packet payloads  B) It summarises conversations by key fields like the 5-tuple  C) It always uses TCP 2055  D) It is pull-based like Prometheus

- Answer

  B. Flows carry no payload; export is over UDP (2055 is common, not mandatory).

**11.** Prometheus collects metrics by A) receiving syslog messages  B) agents pushing to it over SNMP  C) scraping HTTP endpoints exposed by exporters  D) reading Windows Event Logs

- Answer

  C. It's pull-based; node\_exporter, snmp\_exporter, blackbox\_exporter expose /metrics.

**12.** What does this pipeline produce? `awk '{print $9}' access.log | sort | uniq -c | sort -rn` A) Top client IPs  B) Count of each HTTP status code, most frequent first  C) Total bytes  D) Unique URLs

- Answer

  B. In the combined log format $9 is the status code.

**13.** Which grep option prints lines that do NOT match the pattern? A) `-i`  B) `-c`  C) `-v`  D) `-w`

- Answer

  C.

**14.** What does the regex `^[^#]` match? A) Lines that start with #  B) Lines that start with any character except #  C) Lines containing #  D) Empty lines

- Answer

  B. Outside brackets `^` is the line start; first inside brackets it negates the class. Useful to skip comment lines.

**15.** Converting different vendors' log formats into one common format is called A) Filtering  B) Correlation  C) Normalization  D) Rotation

- Answer

  C. The normalized result is called an event.

**16.** Comparing IDS alerts with vulnerability-scan results to see if the target is really vulnerable is an example of A) Micro-level field correlation  B) Macro-level (fusion) correlation  C) Artificial ignorance  D) Statistical baselining

- Answer

  B. Vulnerability correlation brings in external context.

**17.** A server averages 10 failed logins per hour with σ = 3. Using μ ± 2σ, which hourly value should be flagged? A) 5  B) 12  C) 15  D) 19

- Answer

  D. Normal range is 4–16.

**18.** Moving syslog from UDP to TLS mainly protects against which attacks? A) Disk-filling availability attacks  B) Eavesdropping and spoofed/injected messages in transit  C) Insider deleting local files  D) Log rotation

- Answer

  B. TLS gives encryption (confidentiality) and, with mutual certificates, source authentication. It is hop-by-hop and doesn't stop local deletion.

**19.** Which tool indexes only labels (not full log text) and is queried with LogQL? A) Elasticsearch  B) Splunk  C) Grafana Loki  D) Graylog

- Answer

  C.

**20.** Windows Security event ID 1102 means A) Successful logon  B) Account locked out  C) The audit log was cleared  D) Service installed

- Answer

  C. A classic sign of an attacker covering tracks (an integrity/availability attack on logs).

### Extra quick-fire checks

- What does SEC's `SingleWithThreshold` do? *Counts matches in a time window and acts once the threshold is reached.*
- Which OpenSearch query finds an exact value in a keyword field? *term.*
- Which iptables table is the default? *filter (INPUT, FORWARD, OUTPUT).*
- Who coined "artificial ignorance"? *Marcus Ranum.*
- Which Fluentd port receives Docker logs via the forward protocol? *24224.*
- What is stratum 16 in NTP? *Unsynchronised.*
- Which tool is the AWS fork of Elasticsearch 7.10? *OpenSearch.*
- Which is the Perl correlation tool by Risto Vaarandi? *SEC.*

## 16. Scenario practice

Practice questions in the exam's scenario style, to try the playbook methods on.

**S1. Pipeline.** auth.log contains, in order: (1) `Accepted password for alice`, (2) `Failed password for root from 10.0.0.9`, (3) `Failed password for invalid user test from 10.0.0.9`, (4) `Failed password for bob from 10.0.0.7`, (5) `Accepted publickey for root`. What does `grep -i "root" auth.log | grep -v "Accepted" | wc -l` print? A) 1  B) 2  C) 3  D) 0

- Answer

  A. "root" matches lines 2 and 5; `-v Accepted` removes 5 → 1 line.

**S2. rsyslog routing.** Config: `*.warning /var/log/warn` and `cron.*;cron.!notice /var/log/cron-debug` and `*.*;cron.none /var/log/all`. A message `cron.info` arrives. Where is it written? (Select all.) A) /var/log/warn  B) /var/log/cron-debug  C) /var/log/all  D) nowhere

- Answer

  B only. info is less severe than warning (not in warn); `cron.!notice` excludes notice and above, so info and debug stay (in cron-debug); `cron.none` removes cron from /var/log/all.

**S3. syslog-ng.** `filter f_err { level(err..emerg); }; filter f_mail { facility(mail); };` with `log { source(s); filter(f_err); filter(f_mail); destination(d_x); };`. Which message reaches d\_x? A) mail.info  B) kern.err  C) mail.crit  D) all mail messages

- Answer

  C. Both filters in one log path must pass: facility mail AND severity err or worse.

**S4. Forwarding.** The server loads `imudp` on port 514 only. A client has `*.* @@logsrv:514`. Nothing arrives. Best fix? A) Add the client to `$AllowedSender UDP`  B) Change the client to `*.* @logsrv:514` or load `imtcp` on the server  C) Change the port to 6514  D) Restart journald

- Answer

  B. `@@` sends TCP but the server only listens on UDP; match the protocols.

**S5. Time.** A firewall (NTP-synced) logs a connection at 14:00:05. The web server logs the login for the same source port at 16:00:07; `timedatectl` shows the web server synced, time zone EET (+02:00), while the firewall logs in UTC. Most likely explanation? A) Web server clock 2 hours fast  B) Different time zones, not a clock error  C) Logs were tampered with  D) NTP is broken on the firewall

- Answer

  B. A difference of exactly whole hours with both hosts synced = time zone; normalize to UTC before correlating.

**S6. Forged entry.** `journalctl -o verbose` shows `SYSLOG_IDENTIFIER=CRON`, `_COMM=bash`, `_UID=1002`, `_EXE=/usr/bin/bash`. Conclusion? A) Genuine cron job  B) Written by a shell of user 1002 pretending to be CRON  C) Written by root  D) Cannot be decided

- Answer

  B. `_`-fields are set by journald and can't be forged; a real cron entry would come from the cron process, not bash run by UID 1002.

**S7. Defence matching.** An attacker with root on a web server deletes /var/log/auth.log to hide a login. Which measure keeps the evidence? A) chmod 600 on auth.log  B) Forwarding logs in real time to a secured central log server  C) TLS on the web server's HTTPS  D) Raising the severity level

- Answer

  B. Availability/integrity attack at the source; a central copy survives. Root can bypass local permissions and even `chattr +a`.

**S8. Stack.** Grafana shows no metrics for db02 while other hosts work. Prometheus targets list `web01:9100`, `db01:9100`. node\_exporter runs on db02:9100. Why? A) db02 must push metrics to Prometheus  B) db02 is missing from Prometheus's scrape targets  C) Loki must be restarted  D) Grafana must scrape db02 directly

- Answer

  B. Prometheus pulls; a host it doesn't list as a target is never scraped.

**S9. Correlation type.** Which check is macro-level correlation? A) Alert when one source IP gets more than 20 firewall rejects in a minute  B) Alert when an IDS attack targets a host that the latest vulnerability scan marks as vulnerable  C) Rename `srcaddr` to `src_ip`  D) Drop health-check messages

- Answer

  B. Brings in outside context (vulnerability scan data). A = micro counting, C = normalization, D = filtering.

**S10. Statistics.** Failed logins per hour on a server over 30 days: mean 6, σ = 2. Tonight at 03:00 there are 11. A colleague says the 95% confidence interval of the mean is 5.3–6.7, so anything outside that is anomalous. What's right? A) 11 is anomalous because it's outside the CI  B) Judge single values against the normal range μ ± 2σ = 2–10; 11 is outside, worth a look, and ideally compared with a 03:00 baseline  C) 11 is normal  D) Only z-scores below 0 matter

- Answer

  B. The confidence interval is about the mean, not individual values; windowing (night hours) gives a fairer baseline.
