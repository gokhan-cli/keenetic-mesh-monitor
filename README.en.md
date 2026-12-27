# Keenetic Mesh Monitor

**English** · [Русский](README.ru.md) · [Türkçe](README.md)

Collects the mesh link (backhaul: rate, signal, MCS, channel width, streams), node system state and Wi-Fi clients from the Keenetic controller's RCI API and shows them in Grafana, with Telegram alerts.

```
Keenetic controller (RCI) → keenetic-exporter → Prometheus (90 days) → Grafana :3000
```

## 1. Monitoring user on the router

Users and Access → Create user:
- Name: `monitor`, a strong password
- **Web interface** access only
- Keep **"Prohibit saving system settings"** enabled (read-only)

## 2. Host (example: Proxmox LXC)

A Debian 12 LXC with 1 vCPU / 1 GB RAM / 8 GB disk is enough. For Docker, enable `nesting=1,keyctl=1` in the LXC options.

Install Docker from the official repository:

```bash
apt update && apt install -y ca-certificates curl
install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian $(. /etc/os-release && echo $VERSION_CODENAME) stable" > /etc/apt/sources.list.d/docker.list
apt update && apt install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
```

## 3. Start

```bash
cd keenetic-mesh-monitor
cp .env.example .env && nano .env      # enter the passwords, choose KEENETIC_LANG
docker compose up -d --build
docker logs keenetic-exporter          # should show "RCI session opened"
```

When `.env` changes, `restart` is not enough (the env file is not re-read); recreate the container:

```bash
docker compose up -d --force-recreate keenetic-exporter
```

### Language

Dashboards, Telegram alerts and the texts the exporter produces (durations, application categories, traceroute summaries) come in three languages: set `KEENETIC_LANG=en` (or `ru`, `tr`) in `.env`. Grafana's own interface is set to the same language for users who have no preference. After changing it run `docker compose up -d --build --force-recreate`.

Label values used in queries are language-independent codes (`scope="cloud"`, `ended="ongoing"`, `group_id="social"`); only display labels (`text`, `group`, `stop`, `client`) are in the chosen language, so they start as new series when the language changes. The exporter's log and metric descriptions are in English.

The Turkish files are the source (`grafana/dashboards/tr/`, `grafana/alerting/tr.yml`); the English and Russian versions are generated from them with `python3 tools/i18n_build.py`, and the translations live in `grafana/i18n/en.json` and `ru.json`. When you change or add a text in the source, add its translation to these files; `python3 tools/i18n_build.py --check` lists untranslated texts. A new language needs `grafana/i18n/<lang>.json`, an entry in `LANGS` in `tools/i18n_build.py`, its texts in `exporter/i18n.py` and the Grafana language mapping in `docker-compose.yml`.

Grafana: `http://<host-ip>:3000` → user `admin`, password `GF_ADMIN_PASSWORD` from `.env`.
The dashboards appear in the **Keenetic** folder; the buttons at the top switch between them and keep the selected time range:

| Dashboard | Contents |
|---|---|
| Overview | Mesh status, summary (attacking IPs, admin logins, updates, stopped services; click to open the related dashboard), internet and VPN, traffic per device and per application |
| Wi-Fi and mesh | Mesh link, Wi-Fi clients, mesh roaming, radios, nearby Wi-Fi networks |
| Security | Login protection, attacking IPs, DoS protection, admin logins |
| System and firmware | Firmware and updates, CPU / memory / uptime, Ethernet ports, services |
| Usage time | Most used applications per device and usage time per category (social media, video, gaming…): selected range, daily, hourly and at night (23:00–06:00). Not screen time but minutes with traffic (see `keenetic_client_usage_*`) |

### Exporter only (if you have your own Prometheus / Grafana)

```bash
cp .env.example .env && nano .env      # KEENETIC_* is enough; GF_ADMIN_PASSWORD and TELEGRAM_* are not used
docker compose -f docker-compose.exporter.yml up -d --build
curl -s localhost:9877/metrics | grep keenetic_up    # should be 1
```

The exporter runs in the host network, metrics are on `:9877`. Add it to Prometheus; a collection can take a few seconds, so `scrape_timeout` must be longer than the default 10 s:

```yaml
scrape_configs:
  - job_name: keenetic
    scrape_interval: 30s
    scrape_timeout: 20s
    static_configs:
      - targets: ["<exporter-ip>:9877"]
```

- **Dashboards:** in Grafana → Dashboards → New → Import, import the 5 JSON files under `grafana/dashboards/<lang>/` (`keenetic-mesh`, `-wifi`, `-security`, `-system`, `-usage`) one by one; the buttons between them find each other by the `keenetic` tag. Panels look for the Prometheus data source with `uid: prometheus`; if yours has a different uid, either create the data source with this uid or replace `"uid": "prometheus"` in the files with yours.
- **Alerts (optional):** `grafana/alerting/<lang>.yml` is a Grafana provisioning file (it also contains the Telegram message template); copy it into your Grafana's `provisioning/alerting/` folder (the same `uid: prometheus` condition applies). For Telegram add `telegram.yml.example` as well (see "Telegram alerts").

## Metrics

| Metric | Description |
|---|---|
| `keenetic_mesh_backhaul_txrate_mbps` | Mesh link PHY rate |
| `keenetic_mesh_backhaul_rssi_dbm` | Mesh link signal |
| `keenetic_mesh_backhaul_mcs` / `_spatial_streams` / `_channel_width_mhz` | Link quality |
| `keenetic_mesh_backhaul_uptime_seconds` | A reset = the backhaul dropped |
| `keenetic_mesh_backhaul_wireless` | 1 = Wi-Fi, 0 = wired backhaul |
| `keenetic_mesh_member_cpu_load`, `_memory_*`, `_associations` | Node system |
| `keenetic_mesh_port_link_up` / `_speed_mbps` | Controller and node Ethernet ports (the controller's internet port is marked, e.g. `port="0 (ISP)"`) |
| `keenetic_wifi_client_*` | Wi-Fi clients; `device` = the device it is connected to (controller or mesh member) |
| `keenetic_wifi_neighbor_rssi_dbm` / `_quality` | Nearby Wi-Fi networks (site survey; `scanner` = the scanning device, SSID, BSSID, channel, width, encryption) |
| `keenetic_wifi_neighbor_channel` | Channel of the nearby network (as the value), to follow neighbors changing channel |
| `keenetic_radio_channel` / `_channel_width_mhz` / `_channel_width_configured_mhz` | Radio state per device; if the actual width is below the configured one (e.g. 160→80 after DFS/radar) the dashboard shows "Low". `keenetic_radio_temperature_celsius`: radio temperature |
| `keenetic_radio_dfs_radar_detections_total` / `_last_seen_seconds` | DFS radar detections from the router log (`channel`, `detector`: RDD2 = background detector) |
| `keenetic_firmware_info` / `_update_available` / `_channel_newer` | Installed firmware, the channel followed (LTS/Stable/Preview/Developer) and the latest versions per channel |
| `keenetic_lockout_*` | Login protection (System Security → Authentication security), per device and protocol (http/telnet/ssh): enabled, IPs blocked now / watched / in the last hour / in total, threshold and durations |
| `keenetic_conntrack_*` | Connection flood (DoS) protection: enabled, active, threshold (%), connection counts (`scope` = public/private) and table capacity |
| `keenetic_internet_up` / `keenetic_internet_check` | The router's internet check (gateway, DNS, captive) |
| `keenetic_internet_outage_seconds` | Internet outages (last 50): `started` / `ended` in router time, `text` = duration in the chosen language; value = duration (s). While an outage lasts `ended="ongoing"`. Kept in the exporter, the list empties when it restarts (Prometheus history remains) |
| `keenetic_wan_*` | Interface used for the internet (PPPoE etc.): connected, session time, bytes received/sent, error and drop counters. The `interface` label is the name shown on the router (PPPoE0 if renamed with `interface PPPoE1 rename PPPoE0`); same for VPN and ping check |
| `keenetic_pingcheck_pass` / `_failures` | The router's ping check profiles |
| `keenetic_vpn_enabled` / `_up` / `_uptime_seconds` | VPN tunnels (OpenVPN, WireGuard, IPsec, L2TP, PPTP, SSTP…): enabled in settings, connected, connection time |
| `keenetic_reach_up` / `_rtt_seconds` / `_operator_up` | Reachability and response time of targets on different operators (`operator`, `target`); `_operator_up` = 1 if any of the operator's targets answers. See [Operator reachability](#operator-reachability) |
| `keenetic_reach_outage_seconds` | Operator outages (last 30): `started` / `ended` in router time, `stop` = last hop that answered the traceroute and its owner (AS), `path` = the path. While it lasts `ended="ongoing"`; the list empties when the exporter restarts |
| `keenetic_scan_packets_total` / `keenetic_scan_open_replies_total` | Connection attempts from the internet to the router's WAN address (`proto` = tcp (SYN), udp, icmp; `port`, `service`; ports not in the list are `port="other"`) and ports where the router answered the internet with SYN-ACK. Needs the `kscan` script on the router, see [Connection attempts from the internet](#connection-attempts-from-the-internet) |
| `keenetic_scan_port_recent` / `keenetic_scan_source_packets` / `keenetic_scan_sources` / `keenetic_scan_open_sources` / `keenetic_scan_last_report_seconds` | Attempts per port in the last 24 h (top 30), per source IP (top 50; country, network owner, ports tried), distinct IPs, distinct IPs that reached an open port, time of the script's last report |
| `keenetic_system_*` | CPU load, memory and uptime per device (controller and nodes) |
| `keenetic_client_receive_bytes_total` / `_transmit_bytes_total` | Bytes downloaded / uploaded through the router per device (internet and VPN; local traffic not included). Accumulates since the router started; kept only for devices registered on the router |
| `keenetic_application_receive_bytes_total` / `_transmit_bytes_total` | Bytes downloaded / uploaded per application, all devices (`app`, `group`, `group_id` labels; unregistered devices included). Since the exporter started |
| `keenetic_mesh_roam_events_total` | Events per client from the mesh roaming log (`event`: roam = changed access point/band, join = connected, leave = left), from/to (device and band) and method (`ft` = 802.11r, `pmk`). Counts events since the exporter started |
| `keenetic_mesh_roam_event` | Last 100 events (value = event time); the "Recent events" table on the dashboard |
| `keenetic_*_uptime_text` | Durations as text in the chosen language (`text` label: "1 d 17 h", "14 h 25 min"); the dashboards show these because Grafana's duration units are English only. The value is always 1; use `_uptime_seconds` for calculations |
| `keenetic_security_ip_*` / `keenetic_security_ban_until_seconds` | Attacking IPs from the router log (per device and IP): last seen, ban and malicious request counts, last requested paths, ban end time. Last 24 hours (`LOG_RETENTION`) |
| `keenetic_service_up` / `_enabled` / `_pid` / `_memory_bytes` | KeeneticOS services (`kind=service`) and background processes that are not services (`kind=process`, e.g. tailscaled from Entware) per device: running, enabled in settings, process ID, memory |
| `keenetic_application_active` | Applications the router counted traffic for in the last 3 minutes; if it stays 0 while there is traffic, the Application Traffic Analyser counter has stopped |
| `keenetic_client_usage_seconds_total` / `_bytes_total` | Usage time and traffic per device (`mac`, `name`) and category (`group` = name in the chosen language, `group_id` = language-independent code). From the router's open-connection list (`show ntce hosts`) every minute: a minute is added if more than `USAGE_MIN_BYTES` (50 KB) flowed in the category. Video playing in the background counts; time on mobile data is not visible |
| `keenetic_client_app_usage_seconds_total` | The same measurement per application (`app`: YouTube, WhatsApp, Instagram…, with its `group`). Series exist only for applications with traffic |
| `keenetic_client_usage_today_seconds` | Usage per category today (s); resets at midnight router time. Kept in the exporter; after a restart that day's count starts from zero |
| `keenetic_admin_login_seconds` | Admin logins from the router log (time; user, IP, interface, browser, `scope` = internet / local / cloud). The exporter's own user and the router's internal sessions excluded; kept for 1 hour in the exporter |
| `keenetic_log_lines_total` / `keenetic_log_read_seconds` | Lines read from the router log and last read time, per device |
| `keenetic_log_issue_lines_total` / `keenetic_log_issue_last_seen_seconds` | Error/warning lines in the log: per signature with IPs, MACs and numbers masked, with the firmware version (`version`, `level` = error / warning, `origin` = system / boot / addon) |

## Router log

The exporter reads the log of each device (controller and nodes) over RCI (`show log`; the `monitor` user is enough) every 30 s; no syslog or other setting is needed on the router. Only new lines are processed, and only these are extracted:

- `Netfilter::Lockout::Manager: "Http": ban remote host <IP> for 15 minutes.` → banned IP
- `Core::Scgi::Handler::GetIndex: malicious request: /wp-login.php [<IP>]` → malicious request and the requested path
- `Core::Security::Authority: started a user session [...]` → admin login
- `DFS radar detected on RDD2` and the preceding CAC / channel switch lines → radar detection and its channel

The **Attacking IPs** and **Admin logins** tables on the **Security** dashboard and the Telegram "IP banned" and "Admin login" alerts come from these.
The router keeps roughly the last 4000 lines (about a day); the exporter reads them at start, so the list is not lost on restart.
Error (`E`, `C`) and warning (`W`) lines are also reduced to signatures as firmware bug candidates and counted per version. Attack requests, backtrace frames and the exporter's own attempts are not counted. The counter covers only lines that arrive while the exporter runs; the history read at start is not counted. The comparison is under **System and firmware → Firmware bug candidates**; a Telegram alert is sent when a system signature not seen in the last 30 days appears (silent on the first day). Lines from the first 5 minutes after a device starts are counted with the `boot` origin and raise no alert. Signatures may contain personal data; check them before sharing.

Set `LOG_INTERVAL=0` to turn it off.

## Operator reachability

If the internet is up but a single operator's network cannot be reached, the link between providers is broken: VPN servers and sites on that network fail while others work. To catch this the exporter opens a TCP connection to two sites per operator every 30 s. With `KEENETIC_LANG=tr` the defaults are the major Turkish operators plus international targets (1.1.1.1, 8.8.8.8, 9.9.9.9); with other languages only the international targets are set, so **add the operators of your own country** with `REACH_TARGETS`. If none of an operator's targets answer for two rounds and the internet is up, the exporter runs a traceroute to the operator's first target and records the last hop that answered with its network owner (AS, Team Cymru whois). If the last hop is in your own provider's network, the problem is your provider's link to that operator; if it is in the other operator's network, the problem is on their side.

Status and outages are under **Overview → Internet and VPN**; an outage lasting 3 minutes sends a Telegram alert.
Targets: `REACH_TARGETS` (`Operator=tcp:host:port`, comma separated; `icmp:address` works only if the exporter user's group is within `net.ipv4.ping_group_range`). Targets must not fall into routes published by your VPNs, otherwise the VPN itself is tested. Set `REACH_INTERVAL=0` to turn it off.

## Connection attempts from the internet

The router's firewall drops packets to closed ports (SYN scans, Telnet/SSH/RDP attempts) silently and does not log them. To
see them, a small script is installed in Entware on the router: `tools/router/kscan` uses `tcpdump` on the internet interface
to read only incoming connection requests (TCP SYN, UDP, ping) and the SYN-ACK replies the router sends to the internet. It
looks at packet headers only and sends a summary to the exporter (port 9878) with `curl` every minute. It does not touch the
firewall or open a port on the router. The exporter accepts reports only from the router's address (`SCAN_ALLOW` for other
addresses, `SCAN_PORT=0` to turn it off).

Installation (on the router, Entware, over SSH):

```sh
opkg install tcpdump curl
# copy tools/router/kscan and S99kscan to the router (from the monitoring host: scp -O -P 222 ...)
cp kscan /opt/bin/kscan && chmod +x /opt/bin/kscan
cp S99kscan /opt/etc/init.d/S99kscan && chmod +x /opt/etc/init.d/S99kscan
sed -i 's#192.0.2.10#<exporter-address>#' /opt/etc/init.d/S99kscan   # the exporter's LAN address
/opt/etc/init.d/S99kscan start      # stop | restart | status
curl -s --data-binary "" http://<exporter-address>:9878/scan   # should print "ok 0"
```

The internet interface (`ppp0` with PPPoE) is taken from the default route; if needed, add it after the address in
`ARGS`. Because the script reports to the exporter's address, give that host a fixed IP (DHCP reservation) on the router;
if the host has a firewall, allow 9878/tcp from the router. It uses about 7 MB of memory on the router and no noticeable
CPU. It manages only the `tcpdump` it started and leaves any other `tcpdump` you run alone.

Results are in **Security → Connection attempts from the internet**: attempts per hour, most tried ports, top source IPs
(country and network owner from Team Cymru whois) and the ports the router answers from the internet. Almost all attempts
come from bots that scan every address on the internet all the time, so Telegram alerts only when a port not seen before
answers the internet, not for each attempt. UDP counts are approximate (some reply traffic may be counted); IPv6 attempts
are not counted.

## Telegram alerts

Alerts are sent by Grafana's own alerting and set up from files: `grafana/provisioning/alerting/telegram.yml` defines the connection, `grafana/alerting/<lang>.yml` the rules and the message template (at start Grafana loads only the file of `KEENETIC_LANG`).

1. In Telegram create a bot with @BotFather → `/newbot` and put the token into `.env` as `TELEGRAM_BOT_TOKEN=...`.
2. Send any message to the bot (a bot cannot message someone who has not written to it).
3. Copy the example file, find your chat ID and put it in quotes into `chatid: "..."`:
   ```bash
   cp grafana/provisioning/alerting/telegram.yml.example grafana/provisioning/alerting/telegram.yml
   curl -s "https://api.telegram.org/bot<TOKEN>/getUpdates"   # result[].message.chat.id
   ```
   The ID cannot come from `.env`: Grafana turns a numeric environment value into a number while `chatid` expects text ("cannot unmarshal number ... chatid" error).
4. `docker compose up -d --force-recreate grafana`

If the token is empty or the settings are wrong, Grafana does not start (`docker logs grafana` shows "Failed to provision alerting"). Without `telegram.yml` the rules still work, but alerts only show in Grafana (**Alerting**) and no message is sent.

| Alert | Condition |
|---|---|
| 🔴 Router unreachable | The exporter gets no data from the controller for 5 minutes (`keenetic_up`) or the exporter itself is not running |
| 🔴 Mesh member lost | A member seen in the last hour leaves the list, or it has no internet while the controller has (3 min). Members get their internet status from the controller; while the controller has no internet only "No internet connection" is sent |
| 🟠 Mesh link re-established | `keenetic_mesh_backhaul_uptime_seconds` reset in the last 10 minutes |
| 🟠 Channel width dropped | A radio runs narrower than configured for 15 minutes. 15 minutes so that the ~10-minute DFS listening after a restart raises no alert |
| 📡 Radar detected | A DFS radar detection appears in the router log; one message per channel (repeats within 10 minutes are not re-sent) |
| 🔴 / 🟠 Admin login | A "started a user session" line in the router log, one message: login from the internet 🔴, from the home network or a VPN 🟠. Mobile app and Keenetic cloud sessions (real IP not visible, very frequent) raise no alert |
| 🔴 IP banned | A "ban remote host" line in the router log: device, IP, protocol, last requested paths and an AbuseIPDB link. "Resolved" follows when the ban ends |
| 🔴 Login attempt blocked | The router blocked an IP but the IP could not be read from the log (fallback; no IP) |
| 🔴 DoS protection active | Connection flood protection kicks in |
| 🔴 No internet connection | The router has no internet for 2 minutes, one message. It cannot be sent during the outage and is delivered when the connection returns |
| 🟢 Internet is back | After an outage longer than 2 minutes, one message: duration and start–end time |
| ⏱️ Daily usage over 1 hour | A device goes over 1 hour today in Social, Video and streaming or Gaming; one message per device and category per day (devices without a name on the router excluded). Categories (`group_id`) and duration are in the `keenetic-usage-limit` rule of `grafana/alerting/tr.yml` |
| 🟠 Ping check failing, line up | PPPoE is connected and the gateway answers but the ping check fails for 3 minutes. In this state the router takes the IPv4 route down and up (packet loss, VPN drops); usually the check target is unreachable (captive.keenetic.net in Automatic mode) |
| 🟠 Internet connection re-established | The WAN (PPPoE) session time reset in the last 10 minutes |
| 🟠 Restarted | A device's uptime reset in the last 10 minutes |
| 🔴 VPN connection lost | A tunnel enabled in settings is not connected for 3 minutes (disabled tunnels raise no alert) |
| 🟠 Operator unreachable | With the internet up, none of an operator's targets answer for 3 minutes; the message includes where the traceroute path breaks and the path ([Operator reachability](#operator-reachability)) |
| 🟠 Router answers from the internet on port X | A port not seen in the last 30 days answers a connection from the internet, one message (a router service or port forwarding is open to the internet). Needs `kscan` |
| 🔵 kscan stopped reporting | The `kscan` script on the router has not reported for 15 minutes |
| 🟠 Radio overheating | A Wi-Fi radio stays above 80 °C for 15 minutes (normally 50–65 °C) |
| 🏠 Came home | A Wi-Fi device not seen in the previous 4 hours joins the network, one message (no "Resolved"). Wired devices are not included; no alert if the exporter or router was mostly off during those 4 hours |
| 🔴 Service stopped | A service enabled in settings that ran in the last hour (except those you disabled in the UI) stops for 3 minutes, or a background process that is not a service (e.g. tailscaled) disappears. VPN, PPPoE (they have their own alerts) and on-demand services (iperf3, LLDP) excluded |
| 🟠 Service restarted | A service's process ID changed in the last 10 minutes, one message. Not raised if any mesh device restarted in the last 15 minutes (mesh members restart their services when the controller starts) |
| 🟠 Application Traffic Analyser stopped | While more than 100 kb/s on average is downloaded from the internet, the router counts no application traffic for 30 minutes (the counter may be stuck even if the service looks like it is running) |
| 🔵 Firmware update available | A new version appears on the followed channel (reminded weekly) |

When the problem is resolved a "✅ Resolved" message follows (except event alerts labeled `notify: once`, which go through the `notify=once` route in `telegram.yml` as a single message). An alert repeats at most once a day. The rules appear in Grafana under **Alerting → Alert rules**; since they are provisioned they cannot be changed in the UI: change `grafana/alerting/tr.yml` and run `python3 tools/i18n_build.py`.

## Login method (ndw4 / ndw2)

KeeneticOS 5.x uses the `x-ndw4-interactive` login method (Argon2id + HMAC-SHA3-512, 3 steps). Users created on this firmware **cannot** log in with the old `x-ndw2` (MD5/SHA256) method; they get 401 even with the right password. The exporter uses ndw4 if the router offers it and falls back to ndw2 otherwise or if ndw4 fails. A successful login logs `RCI session opened (ndw4)`.

## Troubleshooting

- **Dashboards empty / `keenetic_up` = 0:** check `docker logs keenetic-exporter`.
- **`auth failed: 401`:** first try logging in from a browser with the same user. If the browser works, the login method may be the problem; it may have changed after a firmware update. Compare the `authenticateWithNdw4` / `phase1Crypto` part of the web interface's `main-*.js` with `_auth_ndw4` in the exporter.
- **`terminated a user session [monitor#...]` in the router log:** the exporter keeps one session per device, and since it is used constantly it does not expire. If this message appears often (e.g. every 5 minutes), sessions are idling out; check the login frequency with `docker logs keenetic-exporter | grep 'session opened'`.
- **`previous login failed, retrying in N s`:** after a failed login the exporter waits 15 minutes (`KEENETIC_AUTH_BACKOFF`) so that its IP is not locked out. Recreate the container to reset the wait.

## Notes

- `txrate` is the PHY rate (link rate); real throughput is usually 60–70% of it.
- The client list is read from the controller and each mesh member every 30 s in the background (`CLIENTS_INTERVAL`); data older than 90 s is not shown.
- No ports other than Grafana's are exposed. If needed, open 3000 to the management network only.
- The scrape interval is 30 s (`prometheus/prometheus.yml`).
- Night use (23:00–06:00) and daily time on the Usage time dashboard use a fixed UTC+3 time zone.
- Scanning nearby networks takes a few seconds per band, so it is not done on every scrape; by default every 5 minutes (`SITE_SURVEY_INTERVAL`). Leave `SITE_SURVEY_INTERFACES=` empty to turn it off.
- The scan runs separately on the main router and each mesh member (their IPs come from `show mws member` automatically); each device sees the networks at its own location. The nodes are accessed with the same `monitor` user.
- Radio state (channel, actual/configured width, temperature) is read from each device every minute in the background (`RADIO_INTERVAL`). The mesh link (backhaul) has no width setting of its own; it uses whatever width the controller's 5 GHz radio runs at.
- Firmware updates are checked hourly on each device (`FIRMWARE_INTERVAL`, 0 = off). The router contacts Keenetic's update server on each check. The exporter only reads; it does not install updates. In the API the channels are `lts-*`, `stable`, `preview`, `draft` (= Developer).
- System Security counters are read from each device every minute (`SECURITY_INTERVAL`, 0 = off). Protocols a device lacks (e.g. SSH on a node) are skipped. The exporter only reads; it does not change protection settings.
- The mesh roaming log (`show mws log`, the controller keeps the last ~1000 events) is read every minute (`ROAM_INTERVAL`, 0 = off). This command returns 404 on GET; it is read with POST like the web interface does, still read-only.
- Per-application traffic is read every minute (`APP_INTERVAL`, at most 150, 0 = off). The source is the same as Application Traffic Analyser in the web interface: `show ntce summary` gives the applications with traffic in the last 3 minutes, `show ntce chart` the exact bytes for each in 3-second slices; the exporter adds new slices to its counters. The router keeps this data per application; there is no device × application breakdown. These commands also return 404 on GET and are read with POST.
- Internet, WAN and VPN state is read from the controller on every scrape. CPU / memory / uptime per device is read every 30 s (`SYSTEM_INTERVAL`, 0 = off).
- Although the `monitor` user is read-only, it can read all router settings (`show running-config`: Wi-Fi passwords, VPN keys). The exporter does not read them, but keep the password in `.env` as safe as an admin password.
