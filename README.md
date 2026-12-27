# Hearth

Local Docker dashboard for UniFi, OPNsense, Pi-hole, and UNAS Pro. A background poll talks to those consoles. The status pages only read PostgreSQL. Admin writes connection settings on this host, not in the database. DNS writes go to the firewall or to Pi-hole, then the poller refreshes.

`/` is the overview, and `/overview` is the same page. The other routes stay: `/security`, `/switching`, `/wireless`, `/dns`, `/storage`, `/admin`. Each page calls `/api/status` every 15 seconds. The poller uses the same interval and does not run faster.

## Pages

- **Overview** (`/` and `/overview`) — Security, Switching, Wireless, DNS & DHCP, and Storage share one two-column grid of equal cells. Each block opens its page. Firewalls stack inside Security. Below 860px the board is one column. Security shows each firewall’s hostname, MASTER/BACKUP, and a few live readings. Switching shows how many UniFi switches are online. Wireless shows access points, clients, and the four experience counts. DNS shows dnsmasq leases, host records, and reservations, plus Pi-hole blocking and blocked percent when Pi-hole is configured. Storage shows pool use and a small chassis. No credentials stays “not set”. A failed poll marks that block only.
- **Security** (`/security`) — OPNsense. Two cards, the configured firewall and the HA peer when sync names one, show gateways, CPU, memory, disk, uptime, load, and states. CPU and memory graphs stay below. The throughput chart defaults to WAN and can switch to the other interfaces that report traffic; those samples stay in the Postgres history table, and the Live / 1h / 24h / 7d switch beside the chart redraws it from that history. Beside throughput, IPv4 and IPv6 show forwarded byte rates from NetFlow Insight, using the same range switch; below 860px the two charts stack. Gateway delay, interfaces, high availability, and the live firewall log follow.
- **Switching** (`/switching`) — UniFi switches. How many are online, then each switch with port and client counts when the controller reports them. Links between switches are colour-coded on the port grid and listed under each card. Hover or tab to a port for its link speed and duplex, PoE draw, live rate and load with a graph of the last few minutes, total traffic, and every client on it (name, IP, MAC, vendor, VLAN, connected time). A thin bar under each port shows its load and turns orange at half the link speed. Below the cards, uplink graphs draw the busiest links (firewall to switch, switch to switch, switch to NAS) from the switch port at one end, with a bandwidth axis and the same range switch, followed by the summed switch throughput. The topology finds the ports each firewall uses from the firewalls' own interface MACs, then from port names and addresses.
- **Wireless** (`/wireless`) — UniFi wireless client count, then a full-width Network experience chart (bars about 96px tall) of every wireless client that reported a signal; the range switch averages longer ranges down to its 30 columns. Access-point rows stay the same height and show a small Ubiquiti CDN photo when the model is U7PG2 (UAP-AC-Pro) or UAL6 (U6 Lite). Clicking a row opens that snapshot: firmware, radios, uplink, and clients. Restart is the only action; this controller's device API accepts only RESTART.
- **DNS & DHCP** (`/dns`) — OPNsense Dnsmasq, only when that service is enabled. One section at a time: records, DHCP reservations, ranges, forwards, and active leases. Records and reservations are the same host overrides; a reservation is a host that has a MAC. Add, edit, and delete those four, and turn a lease into a reservation. Leases themselves stay read-only. Turned off or not installed stays an empty state with no add buttons. Writes go to the configured firewall, then the poller refreshes the snapshot. The API key needs Services: Dnsmasq DNS/DHCP. Pi-hole is its own section under that: blocking on or off, query and blocked counts from the latest snapshot, allow and deny lists, and local DNS records when that API exists. No Pi-hole configured stays a quiet empty state.
- **Storage** (`/storage`) — UNAS Pro. Pool use, CPU, memory, receive rate, disks, and shares when a local user is configured. A chassis about 560px wide draws the screen on the left, bays 1–3 across the top, the RJ45 and SFP+ ports at the top right, and bays 4–7 along the bottom. Healthy bays glow green. A port glows green only when the stored device-info snapshot says that interface is connected. Bay slots are stored with the snapshot.
- **Admin** (`/admin`) — add, update, or remove the UniFi, OPNsense, UNAS Pro, and Pi-hole connections. Pi-hole takes a base URL and either a v6 app password or a v5 API key. Shows where alerts go, with a Send test button, and Sign out when an admin password is set.

A console with no credentials stays unconfigured. If one console is unreachable, that page says so and the others still render. UniFi's WAN health subsystem does not mark the UniFi card bad or raise the header when it is not ok or unknown. An offline UniFi device or an OPNsense gateway that is down still shows as Degraded, and a failed UniFi poll still shows as Needs a look. A Pi-hole or CrowdSec that cannot be reached turns an otherwise quiet header to a warning Needs a look, never Degraded. The header is one of: Waiting on credentials, All quiet, Degraded, or Needs a look. Light and Dark sit beside the clock. The choice is stored in `localStorage` as `hearth.theme`. Dark is the default.

## Run

```sh
cp .env.example .env
docker compose up -d --build
```

Open http://localhost:8123.

Compose publishes host port **8123** to the container port 8080 (`8123:8080`). Port 8080 was already taken on the author's machine, so the host port in `docker-compose.yml` is 8123. Inside the container the app listens on 8080. `.env` is optional; leave a block empty and that console stays unconfigured.

## Credentials

Set them in `.env` (see `.env.example`) or on the Admin page. Admin stores them in `data/hearth.json` (`HEARTH_CONFIG`, mounted at `/app/data`). A value saved from Admin is what the next poll uses for that field. Removing a connection on Admin drops it from `data/hearth.json` and the `.env` value applies again.

`.env` and `data/` are in `.gitignore`. Keep secrets there. Do not commit them.

## Database

Postgres 19 runs as the `postgres` service on the compose network. The volume mounts at `/var/lib/postgresql`, which is where the 18+ image keeps its data. Its port is not published on the host. Hearth connects with `DATABASE_URL`. On startup it creates two tables if they are missing: `snapshot` (one JSON row each for UniFi, OPNsense, DNS, Pi-hole, UNAS, and the HA peer) and `history` (chart samples; see History below). API keys and passwords stay in `data/hearth.json` and `.env`.

Local defaults, only for this network, are database `hearth`, user `hearth`, and password `hearth-local`. Override `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB`, or `DATABASE_URL` in `.env`. The named volume `postgres-data` keeps the database across rebuilds.

After a save, Admin shows a masked secret: the last four characters, or a short mask when the value is four characters or fewer. An empty secret is shown as "not set". `/api/status` and `/api/admin` do not return the full keys.

UniFi needs `UNIFI_URL` and either `UNIFI_API_KEY` or both `UNIFI_USER` and `UNIFI_PASSWORD`. `UNIFI_SITE` defaults to `default`.

OPNsense needs `OPNSENSE_URL`, `OPNSENSE_KEY`, and `OPNSENSE_SECRET`. In OPNsense that user needs Lobby: Dashboard and System: Gateways. DNS & DHCP reads and writes need Services: Dnsmasq DNS/DHCP. The firewall log needs Diagnostics: Logs: Firewall: Live View. High availability needs Status: Interfaces. IPv4 and IPv6 byte rates need Diagnostics: Network Insight, and NetFlow local capture with version 9.

UNAS Pro needs `UNAS_URL` and `UNAS_API_KEY`, or `UNAS_USER` and `UNAS_PASSWORD`. An API key reads pools and disks. A local username and password also lists shares.

Pi-hole needs `PIHOLE_URL` and either `PIHOLE_PASSWORD` (v6 app password, tried first) or `PIHOLE_API_KEY` (v5, used when a key is set). Admin stores those in `data/hearth.json`. A field left out of the file falls back to `.env`.

CrowdSec needs `CROWDSEC_URL` (the central Local API, for example `http://crowdsec.lan:8080`) and either `CROWDSEC_API_KEY` (a bouncer key, reads active decisions) or `CROWDSEC_MACHINE_ID` and `CROWDSEC_MACHINE_PASSWORD` (a machine login, reads the last 24 hours of alerts). With both, the CrowdSec page shows local bans, the community blocklist count, alerts per hour, and a per-server breakdown from each alert's machine ID. CrowdSec being unreachable shows the warning Needs a look. With no `CROWDSEC_URL` set, the page instead shows what the OPNsense CrowdSec plugin reports through the OPNsense API key: blocklist size, packets and bytes blocked, local bans, and bouncers. To watch several servers, list them in `data/hearth.json` under `crowdsec_servers` (each with `name`, `url`, `api_key`, `user`, `password`). The page then shows a card for the firewall and one for each server.

VPN throughput needs `VPN_CADVISOR_URL` (for example `http://kine-cadvisor:8080`) and `VPN_CONTAINER` (one container or several, separated by commas). Hearth reads each container's tunnel interfaces from cAdvisor's `/metrics`. cAdvisor keeps serving its last counters when it loses Docker, so Hearth checks the time cAdvisor stamps on each reading: once a container's newest reading is older than `VPN_STALE_AFTER` seconds (default 120), the VPN card reads Stale since HH:MM, the graph leaves a gap, and an alert is sent. The time is the Hearth container's clock, so set `TZ` (for example `TZ=Europe/London`) if you want it in local time. If the reading fails outright, the card stays in place and shows the error.

## History

Every poll adds one sample per chart (firewall interface counters plus CPU, memory, and the IPv4 and IPv6 byte rates, switch and port counters, access-point counters, and the wireless experience counts) to the `history` table. After each poll Hearth rolls closed buckets up into coarser tiers and drops what has aged out:

| Tier | Resolution | Kept for | Used by |
|---|---|---|---|
| 0, raw | one poll (15 s) | 1 hour | Live and 1h |
| 1 | 1 minute | 48 hours | 24h |
| 2 | 15 minutes | 30 days | 7d |

Counters (bytes, per port and per interface) keep the last sample of each bucket, so a rate over any bucket is still the difference between two samples. CPU, memory and the experience counts are levels, so a bucket stores their average and, as `<key>_max`, their peak. Live shows the last 30 samples held in memory. The 24h and 7d views fill in as the tiers do: a fresh install has nothing in tier 2 for a day or two.

`/api/history?name=<firewall|switching|wireless|experience>&range=<1h|24h|7d>` returns one chart's series for that range, plus a `t` list of timestamps. Like `/api/status` it needs no sign-in. The chosen range is stored in `localStorage` as `hearth.range`.

## Sign-in

Set `HEARTH_ADMIN_PASSWORD` in `.env` and every change needs a signed-in browser: Admin keys, DNS & DHCP edits, Pi-hole changes, and access-point restarts, plus reading `/api/admin`. The dashboard pages, `/api/status` and `/api/history` stay open. The page asks for the password the first time a change needs it, then repeats the change.

A sign-in is an HttpOnly, SameSite=Strict cookie that lasts 12 hours. It is signed with a key derived from the password, so it survives a restart, and changing the password signs everyone out. Behind an HTTPS reverse proxy that sets `X-Forwarded-Proto: https` the cookie is also marked Secure. Five wrong passwords from one address lock that address out for five minutes.

With no `HEARTH_ADMIN_PASSWORD`, Hearth stays open as before and Admin says so in orange. Anyone who can open the published port can then change the keys.

## Alerts

Set `NTFY_URL` (the full topic URL, ntfy.sh or your own server, with `NTFY_TOKEN` for a protected topic) and/or `ALERT_WEBHOOK_URL`. After each poll Hearth checks every configured source, switch, access point, and firewall node. Something has to stay in a new state for `ALERT_CONFIRM` polls (default 2, so 30 seconds) before Hearth sends anything, so one missed poll stays quiet. An outage sends one message and its recovery one more. Only outages alert by default; `ALERT_LEVEL=warn` adds warnings such as gateway loss or delay. The webhook receives a JSON POST with `key`, `name`, `state`, `previous`, `detail`, `title`, and `time`. Alert state lives in memory, so a restart during an outage sends it again.

**Saturated links.** Set `ALERT_LINK_PERCENT` (for example `90`) to also alert when a live switch port's busier direction stays at or above that share of its link speed. `ALERT_LINK_MINUTES` (default 5) is how long it has to hold: every poll in that time must be at or above the line, so a burst that dips below starts the count again. Each port is its own alert, named after the switch, port number and port name, and sends one recovery when it drops back. A busy NAS or backup port can trip this, so start high and lengthen the minutes if it is noisy. It needs `NTFY_URL` or `ALERT_WEBHOOK_URL` like any other alert, and it is off while `ALERT_LINK_PERCENT` is unset.

## Running on a server

Hearth has no TLS of its own, and its read-only pages and API are open, so put it behind a reverse proxy that limits who can reach it.

- **Publish on loopback only.** Keep the app off the network by overriding the port in an untracked `docker-compose.override.yml`:

  ```yaml
  services:
    hearth:
      ports: !override
        - "127.0.0.1:8123:8080"
  ```

- **Proxy it with nginx** (or any proxy) to `http://127.0.0.1:8123`, forwarding `Host` and `X-Forwarded-Proto`, with a certificate from certbot. `/api/status` shows your topology, MAC addresses and clients, and `/api/history` shows traffic, so restrict the vhost (`allow` your LAN or VPN ranges, `deny all`) and set `HEARTH_ADMIN_PASSWORD`.
- **Reach the consoles from the container.** The host must be allowed to reach the firewall, UniFi and the rest. A service bound to the host's loopback or one network device is not reachable from a container, so give it a forwarder on the compose bridge, or pin the bridge subnet in the override so the address stays put.
- **`data/` must belong to uid 65534** (`nobody`, the user the container runs as), with `hearth.json` mode 600, or saving from Admin fails.
- **Update with `./deploy.sh`.** It pulls, rebuilds, waits for the container to be healthy and prints each source's status. If the pull changes a compose file it takes the stack down first, because `docker compose up -d` after a network change can leave the containers without DNS aliases, so `postgres` stops resolving. It leaves `.env` and `data/` alone and keeps the volume.
- **osiris deploys itself.** A user cron job on the live host runs every two minutes and, when `origin/main` has moved, calls `./deploy.sh`. `./deploy.sh` remains the manual path. The timer uses `deploy-if-changed.sh` and skips the rebuild when HEAD already matches `origin/main`.
- **Back up two things.** `data/hearth.json` and `.env` hold every credential and anything saved from Admin. The Postgres database (`pg_dumpall` from the `postgres` container) holds the history. Everything else rebuilds from git.

## Development

```sh
docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d --build
```

`docker-compose.dev.yml` mounts the working copy read-only over the code baked into the image. Edits to `index.html` and `static/` show on a browser refresh. Edits to `app.py` or `hearth/` need `docker compose restart hearth`.

Layout: `app.py` holds the store, poller, and HTTP server. `hearth/` holds one module per source (`core`, `unifi`, `opnsense`, `unas`, `dns`, `pihole`, `crowdsec`) plus `auth` and `alerts`. The page is `index.html` with `static/hearth.css` and `static/hearth.js`.

Checks: `python app.py --self-test`, or `python -m pytest tests`.

## Certificates

Hearth does not verify the consoles' TLS certificates. UniFi, OPNsense, UNAS Pro, and Pi-hole ship self-signed certificates, and the client leaves verification off (`ssl.CERT_NONE`, hostname checks disabled).

## License

[MIT](LICENSE).
