# Logging and Monitoring – study index

## Study guide (Claude Doc, three tabs)

- [Scenario guide – methods and worked examples](https://claude.ai/artifact/TJm6r5kbzk3R21HVV87HYC) – current version, organised by exam scenario type. Each section: how it works, what goes wrong, a worked scenario. Sections: syslog basics, rsyslog, syslog-ng, Linux logs and journald, grep/awk tracing, NTP and timestamps, Fluentd/Loki/Prometheus/Grafana, SNMP/NetFlow/packet capture, correlation, statistics, log security, Windows and iptables, practice scenarios with answers, tool-name appendix.
- [Full reference + scenario playbook](https://claude.ai/artifact/TJm6r5kbzk3R21HVV87HYC#c98097c1-a3e0) – the detailed fact reference (all 15 topic sections) plus the scenario playbook (a method and worked example per question type) and extra practice. Best for Ctrl+F.
- [Full reference – facts and syntax](https://claude.ai/artifact/TJm6r5kbzk3R21HVV87HYC#62c24445-85d2) – the first detailed fact reference: ports, facilities, config syntax, event IDs, tools, standards, recognise-the-example cheat sheet, 20 practice questions.

## Lecture slides

| Week | Slides | Topics |
| --- | --- | --- |
| 1 | [lecture 1 - introduction.pdf](Lecture%20slides/lecture%201%20-%20introduction.pdf) | Intro: logging vs monitoring, log categories, severity scale, loghost, architectures, compliance |
| 2 | [lecture 2 - Linux Basics.pdf](Lecture%20slides/lecture%202%20-%20Linux%20Basics.pdf) | Linux filesystem, permissions, grep and regex, iptables/ufw |
| 3 | [lecture 3 - basics of logging.pdf](Lecture%20slides/lecture%203%20-%20basics%20of%20logging.pdf) | Events and logs, purposes, standards (ISO 27001, NIST, PCI DSS), syslog basics, Cisco logging, NTP |
| 4 | [lecture 4 - syslog unix, windows event.pdf](Lecture%20slides/lecture%204%20-%20syslog%20unix%2C%20windows%20event.pdf) | Push vs pull, syslogd, facilities and priorities, syslog.conf selectors, logger, logrotate, Windows Event Log |
| 5 | [lecture 5 - rsyslog.pdf](Lecture%20slides/lecture%205%20-%20rsyslog.pdf) | journald/journalctl, rsyslog config formats, modules, forwarding, filters, TLS, RainerScript |
| 5 | [MVHLUG_systemd.pdf](Lecture%20slides/MVHLUG_systemd.pdf) | systemd: units, targets vs runlevels, systemctl |
| 6 | [lecture 6 - syslog-ng.pdf](Lecture%20slides/lecture%206%20-%20syslog-ng.pdf) | syslog-ng sources, destinations, filters, log paths, templates, TLS; Fluentd and Fluent Bit |
| 7 | [lecture 7 - monitoring - snmp-  Docker.pdf](Lecture%20slides/lecture%207%20-%20monitoring%20-%20snmp-%20%20Docker.pdf) | Monitoring basics, SNMP (MIB, OID, versions, traps, ports), Docker |
| 8 | [lecture 8 - monitoring - netflow ssh- Prometheus.pdf](Lecture%20slides/lecture%208%20-%20monitoring%20-%20netflow%20ssh-%20Prometheus.pdf) | NetFlow, SSH monitoring, Prometheus |
| 8 | [netflow (1).pdf](Lecture%20slides/netflow%20%281%29.pdf) | NetFlow in depth: flow definition, export, Cisco config, nfdump |
| 8 | [Grafana Mimir  Loki.pdf](Lecture%20slides/Grafana%20Mimir%20%20Loki.pdf) | Grafana Mimir and Loki, LogQL |
| 9 | [lecture 9  - network monitoring_updated.pdf](Lecture%20slides/lecture%209%20%20-%20network%20monitoring_updated.pdf) | PRTG, Cacti, Zabbix, NetFlow Analyzer, ntopng, TAP vs SPAN, Wireshark |
| 10 | [lecture 10 - log analysis - simple tools - manual (1).pdf](Lecture%20slides/lecture%2010%20-%20log%20analysis%20-%20simple%20tools%20-%20manual%20%281%29.pdf) | Manual log analysis, awk, less, Windows Event Viewer, Log Parser |
| 11 | [ICS0020 Filtering, Normalization and Correlation.pdf](Lecture%20slides/ICS0020%20Filtering%2C%20Normalization%20and%20Correlation.pdf) | Filtering, artificial ignorance, normalization, micro/macro correlation, SEC |
| 12 | [ICS0020 Logging and Monitoring – Statistical Analysis and Reporting.pdf](Lecture%20slides/ICS0020%20Logging%20and%20Monitoring%20%E2%80%93%20Statistical%20Analysis%20and%20Reporting.pdf) | Top talkers, baselines, thresholds, windowing, report types |
| 13 | [ICS0020 Lecture 13 – Log Analysis Tools.pdf](Lecture%20slides/ICS0020%20Lecture%2013%20%E2%80%93%20Log%20Analysis%20Tools.pdf) | Build/buy/outsource, ELK, OpenSearch, Splunk, OSSEC/Wazuh, Graylog, Loki, SIEMs |
| 14 | [lecture 14 - security (revised).pdf](Lecture%20slides/lecture%2014%20-%20security%20%28revised%29.pdf) | Attacks on logs (CIA), stealth logging, honeypots, integrity, incident review checklist |
