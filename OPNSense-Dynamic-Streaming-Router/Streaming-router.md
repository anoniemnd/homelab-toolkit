# Streaming Router

DNS-based dynamic split tunneling for OPNsense. Automatically routes streaming traffic via WAN while all other traffic stays on the VPN — only for the device that is actually streaming.

## How it works

```
Device performs DNS lookup (e.g. nflxvideo.net)
        ↓
OPNsense Unbound logs the query
        ↓
Syslog forward (UDP) to Streaming Router container
        ↓
Script matches domain against known streaming patterns
        ↓
Resolved IPs are added to an OPNsense alias via the API
        ↓
Floating rule routes traffic from that device via WAN
        ↓
After <COOLDOWN_MINUTES> min without streaming DNS → alias is cleared
```

Two dynamic aliases are used:

- **`streaming_sources`** — contains the IP of the device that is streaming (source)
- **`streaming_destinations`** — contains the resolved IP addresses of streaming CDNs (destination)

A floating rule in OPNsense matches on both aliases and routes that traffic via the WAN gateway. As long as the aliases are empty, the rule does nothing.

## Requirements

- OPNsense with Unbound DNS
- Docker on a host in the same network (e.g. a VM or LXC container)
- OPNsense API key + secret with access to firewall/alias endpoints

## File structure

```
/opt/streamingrouter/
├── docker-compose.yml
├── .env                          # API credentials
├── config/
│   └── streaming_domains.json    # optional: custom domain patterns
└── streaming-router/
    ├── Dockerfile
    ├── requirements.txt
    └── streaming_router.py
```

## Files

### docker-compose.yml
```yml
services:
  streaming-router:
    build: ./streaming-router
    restart: unless-stopped
    ports:
      - "5514:5514/udp"    # syslog reception
    environment:
      - OPNSENSE_URL=https://<your-opnsense-ip-or-hostname>
      - OPNSENSE_KEY=${OPNSENSE_KEY}
      - OPNSENSE_SECRET=${OPNSENSE_SECRET}
      - COOLDOWN_MINUTES=5
      - ALLOWED_DEVICES_ALIAS=my_devices
      - ALIAS_STREAMING_SRC=streaming_sources
      - ALIAS_STREAMING_DST=streaming_destinations
      - LOG_LEVEL=INFO
    volumes:
      - ./config:/app/config
```

### .env
```env
OPNSENSE_KEY=your_api_key
OPNSENSE_SECRET=your_api_secret
```

### config/streaming_domains.json
```json
{
    "netflix": [
        "\\.nflxvideo\\.net$",
        "\\.netflix\\.com$",
        "\\.nflximg\\.net$",
        "\\.nflxso\\.net$",
        "\\.nflxext\\.com$"
    ],
    "disney": [
        "\\.disney\\.com$",
        "\\.disneyplus\\.com$",
        "\\.bamgrid\\.com$",
        "\\.dssott\\.com$",
        "\\.disney-plus\\.net$",
        "\\.starott\\.com$"
    ],
    "prime_video": [
        "\\.primevideo\\.com$",
        "\\.amazonvideo\\.com$",
        "\\.pv-cdn\\.net$",
        "\\.aiv-cdn\\.net$",
        "\\.aiv-delivery\\.net$",
        "\\.media-amazon\\.com$"
    ],
    "hbomax": [
        "\\.hbomax\\.com$",
        "\\.hbomaxcdn\\.com$",
        "\\.max\\.com$"
    ],
    "videoland": [
        "\\.videoland\\.com$",
        "\\.videoland\\.nl$"
    ],
    "npo": [
        "\\.npostart\\.nl$",
        "\\.npo\\.nl$"
    ],
    "apple_tv": [
        "\\.tv\\.apple\\.com$",
        "\\.itunes\\.apple\\.com$"
    ],
    "skyshowtime": [
        "\\.skyshowtime\\.com$",
        "\\.peacocktv\\.com$",
        "\\.nbcuni\\.com$"
    ]
}
```

### streaming-router/Dockerfile
```
FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY streaming_router.py .

CMD ["python", "-u", "streaming_router.py"]
```

### streaming-router/requirements.txt
```
requests
urllib3
```

### streaming-router/streaming_router.py
```python
#!/usr/bin/env python3
"""
Streaming Router — DNS-based dynamic split tunneling for OPNsense.

Listens for syslog messages from OPNsense Unbound, detects streaming DNS queries,
and dynamically updates OPNsense aliases to route streaming traffic via WAN
instead of VPN — only for the device that is actually streaming.
"""

import os
import re
import sys
import json
import time
import socket
import signal
import logging
import threading
from datetime import datetime, timedelta
from pathlib import Path

import requests
import urllib3

# Suppress SSL warnings for self-signed OPNsense certs
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

OPNSENSE_URL = os.getenv("OPNSENSE_URL", "https://opnsense.local")
OPNSENSE_KEY = os.getenv("OPNSENSE_KEY", "")
OPNSENSE_SECRET = os.getenv("OPNSENSE_SECRET", "")
COOLDOWN_MINUTES = int(os.getenv("COOLDOWN_MINUTES", "15"))
POLL_INTERVAL = int(os.getenv("POLL_INTERVAL", "10"))
SYSLOG_PORT = int(os.getenv("SYSLOG_PORT", "5514"))
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()

# If set, only devices in this OPNsense alias are allowed to trigger WAN routing.
# If empty/unset, all devices are allowed.
ALLOWED_DEVICES_ALIAS = os.getenv("ALLOWED_DEVICES_ALIAS", "").strip()

ALIAS_STREAMING_SRC = os.getenv("ALIAS_STREAMING_SRC", "streaming_sources")
ALIAS_STREAMING_DST = os.getenv("ALIAS_STREAMING_DST", "streaming_destinations")

# External config file (optional, for domain overrides)
CONFIG_DIR = Path("/app/config")
DOMAINS_FILE = CONFIG_DIR / "streaming_domains.json"

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger("streaming-router")

# ---------------------------------------------------------------------------
# Streaming domains
# ---------------------------------------------------------------------------

def load_streaming_domains() -> dict[str, list[re.Pattern]]:
    """Load streaming domains from config file."""
    if not DOMAINS_FILE.exists():
        log.error(
            "Streaming domains config not found: %s — "
            "create this file with your streaming domain patterns",
            DOMAINS_FILE,
        )
        sys.exit(1)

    try:
        with open(DOMAINS_FILE) as f:
            domains = json.load(f)
        log.info(
            "Loaded %d services from %s: %s",
            len(domains), DOMAINS_FILE, ", ".join(domains.keys()),
        )
    except Exception as e:
        log.error("Failed to load %s: %s", DOMAINS_FILE, e)
        sys.exit(1)

    compiled: dict[str, list[re.Pattern]] = {}
    for service, patterns in domains.items():
        compiled[service] = [re.compile(p) for p in patterns]
    return compiled


STREAMING_PATTERNS = load_streaming_domains()

# Flat list for quick matching
ALL_PATTERNS: list[tuple[str, re.Pattern]] = [
    (service, pattern)
    for service, patterns in STREAMING_PATTERNS.items()
    for pattern in patterns
]

# ---------------------------------------------------------------------------
# State
# ---------------------------------------------------------------------------

# { "192.168.1.100": { "ips": set(), "last_seen": datetime, "services": set() } }
active_streams: dict[str, dict] = {}
state_lock = threading.Lock()

# Allowed devices (loaded from OPNsense alias or allow-all)
allowed_devices: set[str] = set()
allowed_devices_lock = threading.Lock()
allow_all_devices = not ALLOWED_DEVICES_ALIAS  # True if no alias configured
_allowed_devices_api: "OPNsenseAPI | None" = None  # set in main()


def is_device_allowed(client_ip: str) -> bool:
    """Check if a device is allowed to trigger WAN routing."""
    global allowed_devices

    if allow_all_devices:
        return True

    with allowed_devices_lock:
        if client_ip in allowed_devices:
            return True

    # Not in cache — refresh from OPNsense
    if _allowed_devices_api:
        members = _allowed_devices_api.get_alias_members(ALLOWED_DEVICES_ALIAS)
        if members is not None:
            with allowed_devices_lock:
                allowed_devices = members
            if client_ip in members:
                log.info(
                    "Allowed devices refreshed from alias '%s': %s",
                    ALLOWED_DEVICES_ALIAS, ", ".join(sorted(members)),
                )
                return True

    return False

# Track last synced state to avoid unnecessary API calls
last_synced_src: set[str] = set()
last_synced_dst: set[str] = set()

# ---------------------------------------------------------------------------
# DNS matching
# ---------------------------------------------------------------------------


def match_streaming_domain(domain: str) -> str | None:
    """Return service name if domain matches a streaming pattern, else None."""
    domain = domain.rstrip(".").lower()
    for service, pattern in ALL_PATTERNS:
        if pattern.search(domain):
            return service
    return None


def resolve_domain(domain: str) -> list[str]:
    """Resolve domain to IP addresses."""
    try:
        results = socket.getaddrinfo(domain, None, socket.AF_INET)
        return list({r[4][0] for r in results})
    except socket.gaierror:
        return []


# ---------------------------------------------------------------------------
# OPNsense API
# ---------------------------------------------------------------------------


class OPNsenseAPI:
    def __init__(self, url: str, key: str, secret: str):
        self.url = url.rstrip("/")
        self.session = requests.Session()
        self.session.auth = (key, secret)
        self.session.verify = False
        self._alias_cache: dict[str, str] = {}  # name -> uuid

    def _get_alias_uuid(self, name: str) -> str | None:
        """Get alias UUID by name, with caching."""
        if name in self._alias_cache:
            return self._alias_cache[name]

        try:
            r = self.session.post(
                f"{self.url}/api/firewall/alias/searchItem",
                data='{"current":1,"rowCount":-1}',
                headers={"Content-Type": "application/json"},
                timeout=10,
            )
            r.raise_for_status()
            data = r.json()

            for row in data.get("rows", []):
                if row.get("name") == name:
                    self._alias_cache[name] = row["uuid"]
                    return row["uuid"]

            log.error("Alias '%s' not found in OPNsense", name)
            return None

        except Exception as e:
            log.error("Failed to search aliases: %s", e)
            return None

    def update_alias(self, name: str, ips: set[str]) -> bool:
        """Update an alias with a set of IPs."""
        uuid = self._get_alias_uuid(name)
        if not uuid:
            return False

        try:
            content = "\n".join(sorted(ips)) if ips else ""

            r = self.session.post(
                f"{self.url}/api/firewall/alias/setItem/{uuid}",
                json={
                    "alias": {
                        "content": content,
                        "type": "host",
                        "name": name,
                        "enabled": "1",
                    }
                },
                timeout=10,
            )
            r.raise_for_status()

            # Apply changes
            r = self.session.post(
                f"{self.url}/api/firewall/alias/reconfigure",
                timeout=15,
            )
            r.raise_for_status()

            log.info("Alias '%s' updated: %d IPs", name, len(ips))
            return True

        except Exception as e:
            log.error("Failed to update alias '%s': %s", name, e)
            return False

    def get_alias_members(self, name: str, _depth: int = 0) -> set[str] | None:
        """Get the current members (IPs/hosts) of an alias, resolving nested aliases."""
        if _depth > 5:
            log.warning("Alias nesting too deep (>5) at '%s', stopping", name)
            return set()

        uuid = self._get_alias_uuid(name)
        if not uuid:
            return None

        try:
            r = self.session.get(
                f"{self.url}/api/firewall/alias/getItem/{uuid}",
                timeout=10,
            )
            r.raise_for_status()
            data = r.json()

            alias_data = data.get("alias", {})
            content = alias_data.get("content", {})

            # Content is a dict of { "ip_or_host": { "selected": 1, "value": "..." } }
            raw_members = set()
            if isinstance(content, dict):
                for key, val in content.items():
                    if isinstance(val, dict) and val.get("selected", 0):
                        raw_members.add(val.get("value", key))
                    elif isinstance(val, str):
                        raw_members.add(val)
            elif isinstance(content, str) and content:
                raw_members = set(content.split("\n"))

            # Separate IPs from potential nested alias names
            ip_pattern = re.compile(
                r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(/\d{1,2})?$"
            )
            resolved = set()
            for member in raw_members:
                member = member.strip()
                if not member:
                    continue
                if ip_pattern.match(member):
                    resolved.add(member)
                else:
                    # Looks like a nested alias name — resolve it
                    log.debug("Resolving nested alias '%s' in '%s'", member, name)
                    nested = self.get_alias_members(member, _depth=_depth + 1)
                    if nested:
                        resolved.update(nested)
                    else:
                        log.warning(
                            "Could not resolve nested alias '%s' in '%s'",
                            member, name,
                        )

            return resolved

        except Exception as e:
            log.error("Failed to get alias '%s' members: %s", name, e)
            return None

    def test_connection(self) -> bool:
        """Test API connectivity."""
        try:
            r = self.session.post(
                f"{self.url}/api/firewall/alias/searchItem",
                data="{}",
                headers={"Content-Type": "application/json"},
                timeout=10,
            )
            r.raise_for_status()
            log.info("OPNsense API connection OK")
            return True
        except Exception as e:
            log.error("OPNsense API connection failed: %s", e)
            return False


# ---------------------------------------------------------------------------
# Syslog receiver
# ---------------------------------------------------------------------------

# Unbound log patterns — adjust if your format differs
# Common formats:
#   "unbound: [12345:0] info: 192.168.1.100 nflxvideo.net. A IN"
#   "<30>1 2024-01-01T12:00:00+00:00 OPNsense.local unbound - - - 192.168.1.100 nflxvideo.net. A IN"
SYSLOG_PATTERNS = [
    # Standard unbound query log
    re.compile(
        r"unbound.*?(?:info:\s*)?(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+"
        r"(\S+?)\.?\s+(?:A|AAAA)\s+IN"
    ),
    # Alternative format
    re.compile(
        r"query\[(?:A|AAAA)\]\s+(\S+?)\s+from\s+(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"
    ),
]


def parse_syslog_line(data: str) -> tuple[str, str] | None:
    """
    Parse a syslog line for DNS query info.
    Returns (domain, client_ip) or None.
    """
    for pattern in SYSLOG_PATTERNS:
        match = pattern.search(data)
        if match:
            groups = match.groups()
            # Depending on pattern, groups may be (ip, domain) or (domain, ip)
            # First pattern: (ip, domain), second: (domain, ip)
            if re.match(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", groups[0]):
                return (groups[1].rstrip(".").lower(), groups[0])
            else:
                return (groups[0].rstrip(".").lower(), groups[1])
    return None


def syslog_listener():
    """UDP syslog listener — receives DNS logs from OPNsense."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", SYSLOG_PORT))
    log.info("Syslog listener started on UDP port %d", SYSLOG_PORT)

    while True:
        try:
            data, addr = sock.recvfrom(4096)
            line = data.decode("utf-8", errors="replace")

            parsed = parse_syslog_line(line)
            if not parsed:
                continue

            domain, client_ip = parsed

            # Only process allowed devices
            if not is_device_allowed(client_ip):
                continue

            # Check if it's a streaming domain
            service = match_streaming_domain(domain)
            if not service:
                continue

            # Resolve the domain to IPs
            resolved = resolve_domain(domain)
            if not resolved:
                log.debug("Could not resolve %s", domain)
                continue

            # Update state
            now = datetime.now()
            with state_lock:
                if client_ip not in active_streams:
                    active_streams[client_ip] = {
                        "ips": set(),
                        "last_seen": now,
                        "services": set(),
                    }
                    log.info(
                        "NEW streaming device: %s (%s via %s)",
                        client_ip, domain, service,
                    )

                active_streams[client_ip]["ips"].update(resolved)
                active_streams[client_ip]["last_seen"] = now
                active_streams[client_ip]["services"].add(service)

            log.debug(
                "%s → %s (%s) → %s", client_ip, domain, service, resolved
            )

        except Exception as e:
            log.error("Syslog listener error: %s", e)


# ---------------------------------------------------------------------------
# Main sync loop
# ---------------------------------------------------------------------------


def sync_loop(api: OPNsenseAPI):
    """Periodically clean up expired entries and sync aliases."""
    global last_synced_src, last_synced_dst, allowed_devices

    log.info(
        "Sync loop started (poll=%ds, cooldown=%dm)",
        POLL_INTERVAL, COOLDOWN_MINUTES,
    )

    while True:
        time.sleep(POLL_INTERVAL)

        try:
            cutoff = datetime.now() - timedelta(minutes=COOLDOWN_MINUTES)

            with state_lock:
                # Clean up expired devices
                expired = [
                    ip for ip, data in active_streams.items()
                    if data["last_seen"] < cutoff
                ]
                for ip in expired:
                    services = active_streams[ip]["services"]
                    log.info(
                        "Device %s stopped streaming (was: %s)",
                        ip, ", ".join(services),
                    )
                    del active_streams[ip]

                # Compute current state
                current_src = set(active_streams.keys())
                current_dst = set()
                for data in active_streams.values():
                    current_dst.update(data["ips"])

            # Only update OPNsense if state changed
            if current_src != last_synced_src:
                if api.update_alias(ALIAS_STREAMING_SRC, current_src):
                    last_synced_src = current_src.copy()

            if current_dst != last_synced_dst:
                if api.update_alias(ALIAS_STREAMING_DST, current_dst):
                    last_synced_dst = current_dst.copy()

        except Exception as e:
            log.error("Sync loop error: %s", e)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main():
    global allowed_devices

    log.info("=" * 60)
    log.info("Streaming Router starting")
    log.info("=" * 60)
    log.info("OPNsense URL:    %s", OPNSENSE_URL)
    if ALLOWED_DEVICES_ALIAS:
        log.info("Device filter:   OPNsense alias '%s'", ALLOWED_DEVICES_ALIAS)
    else:
        log.info("Device filter:   disabled (all devices allowed)")
    log.info("Cooldown:        %d minutes", COOLDOWN_MINUTES)
    log.info("Source alias:    %s", ALIAS_STREAMING_SRC)
    log.info("Dest alias:      %s", ALIAS_STREAMING_DST)
    log.info("Services:        %s", ", ".join(STREAMING_PATTERNS.keys()))

    if not OPNSENSE_KEY or not OPNSENSE_SECRET:
        log.error("OPNSENSE_KEY and OPNSENSE_SECRET must be set!")
        sys.exit(1)

    # Init API
    global _allowed_devices_api
    api = OPNsenseAPI(OPNSENSE_URL, OPNSENSE_KEY, OPNSENSE_SECRET)
    _allowed_devices_api = api
    if not api.test_connection():
        log.error("Cannot connect to OPNsense API — check URL and credentials")
        sys.exit(1)

    # Load initial allowed devices from alias
    if ALLOWED_DEVICES_ALIAS:
        members = api.get_alias_members(ALLOWED_DEVICES_ALIAS)
        if members is not None:
            with allowed_devices_lock:
                allowed_devices = members
            log.info(
                "Allowed devices loaded from alias '%s': %s",
                ALLOWED_DEVICES_ALIAS,
                ", ".join(sorted(allowed_devices)) or "(empty)",
            )
        else:
            log.warning(
                "Could not load alias '%s' — will retry on first streaming query",
                ALLOWED_DEVICES_ALIAS,
            )

    # Start syslog listener thread
    syslog_thread = threading.Thread(target=syslog_listener, daemon=True)
    syslog_thread.start()

    # Graceful shutdown
    def shutdown(sig, frame):
        log.info("Shutting down — clearing aliases...")
        api.update_alias(ALIAS_STREAMING_SRC, set())
        api.update_alias(ALIAS_STREAMING_DST, set())
        log.info("Aliases cleared. Bye!")
        sys.exit(0)

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)

    # Run sync loop in main thread
    sync_loop(api)


if __name__ == "__main__":
    main()
```

## Installation

### 1. OPNsense: Create an API key

**System → Access → Users** → select your user → scroll to **API keys** → click **+** to generate a key/secret pair. Save both.

### 2. OPNsense: Create aliases

**Firewall → Aliases** → create two new aliases:

| Name | Type | Content |
|------|------|---------|
| `streaming_sources` | Host(s) | *(leave empty)* |
| `streaming_destinations` | Host(s) | *(leave empty)* |

### 3. OPNsense: Create a floating rule

**Firewall → Rules → Floating**:

| Setting | Value |
|---------|-------|
| Action | Pass |
| Quick | ✅ |
| Direction | Out |
| Source | `streaming_sources` |
| Destination | `streaming_destinations` |
| Gateway | WAN_GW *(your regular WAN gateway, not the VPN)* |

Place this rule **above** your VPN policy routing rule.

### 4. OPNsense: Enable Unbound query logging

**Services → Unbound DNS → Advanced**:

Check the box for "Log Queries".

### 5. OPNsense: Syslog forwarding

**System → Settings → Logging / Targets** → add a new destination:

| Setting | Value |
|---------|-------|
| Enabled | ✅ |
| Transport | UDP(4) |
| Applications | resolver (unbound) |
| Levels | info |
| Hostname | IP of your Docker host (e.g. `192.168.1.50`) |
| Port | `5514` |

### 6. Docker host: Place the files

Copy all files to your Docker project directory, for example `/opt/streamingrouter/`, following the file structure above.

### 7. Docker host: .env file

```env
OPNSENSE_KEY=your_api_key
OPNSENSE_SECRET=your_api_secret
```

**Note:** Do not use quotes around the values — Docker Compose will interpret them as part of the string.

### 8. Start the container

```bash
cd /opt/streamingrouter
docker compose up -d --build
docker logs streaming-router
```

On a successful start you should see:

```
Streaming Router starting
OPNsense API connection OK
Prometheus metrics on port 9101
Syslog listener started on UDP port 5514
Sync loop started (poll=10s, cooldown=15m)
```

## Configuration

All configuration is done via environment variables in `docker-compose.yml`:

| Variable | Default | Description |
|----------|---------|-------------|
| `OPNSENSE_URL` | `https://opnsense.local` | URL of your OPNsense instance |
| `OPNSENSE_KEY` | *(required)* | API key |
| `OPNSENSE_SECRET` | *(required)* | API secret |
| `KNOWN_DEVICES` | *(empty)* | Comma-separated list of device IPs allowed to trigger WAN routing |
| `COOLDOWN_MINUTES` | `15` | Minutes without streaming DNS before a device is removed from the alias |
| `POLL_INTERVAL` | `10` | Interval in seconds for the sync loop |
| `ALIAS_STREAMING_SRC` | `streaming_sources` | Name of the source alias in OPNsense |
| `ALIAS_STREAMING_DST` | `streaming_destinations` | Name of the destination alias in OPNsense |
| `SYSLOG_PORT` | `5514` | UDP port for syslog reception |
| `PROMETHEUS_PORT` | `9101` | Port for the Prometheus metrics endpoint |
| `LOG_LEVEL` | `INFO` | Log level (DEBUG, INFO, WARNING, ERROR) |

### Adding other services

Edit `config/streaming_domains.json`:

```json
{
    "viaplay": [
        "\\.viaplay\\.com$",
        "\\.viaplay\\.nl$"
    ],
    "paramount": [
        "\\.paramountplus\\.com$",
        "\\.cbsi\\.com$"
    ]
}
```

Restart the container after making changes:

```bash
docker compose restart streaming-router
```

## Troubleshooting

### Container won't start / API connection failed

1. Check that the `.env` file does not contain quotes around the values
2. Test the API manually:
   ```bash
   docker compose run --rm streaming-router python3 -c "
   import requests, os
   r = requests.post(
       os.getenv('OPNSENSE_URL') + '/api/firewall/alias/searchItem',
       data='{}', headers={'Content-Type': 'application/json'},
       auth=(os.getenv('OPNSENSE_KEY'), os.getenv('OPNSENSE_SECRET')),
       verify=False)
   print(r.status_code, r.text[:200])
   "
   ```

### No DNS queries received

1. Check that Unbound query logging is enabled (`log-queries: yes`)
2. Test syslog reception: `nc -lu 5514` on the Docker host
3. Perform a DNS lookup from a known device and check if anything arrives
4. Check that the syslog target in OPNsense is enabled and points to the correct IP/port

### Queries arrive but are not matched

1. Set `LOG_LEVEL=DEBUG` in docker-compose.yml and restart
2. Check that the device IP is listed in `KNOWN_DEVICES`
3. Check that the syslog format is parsed correctly — the script expects the Unbound query log format

### Alias is not populated

1. Check that the aliases `streaming_sources` and `streaming_destinations` exist in OPNsense
2. Check the container logs for API errors
3. Verify that the API key has permissions on the firewall/alias endpoints

## How traffic flows

### Normal (no streaming)

```
Device → OPNsense → VPN tunnel → Internet
```

Aliases are empty, the floating rule matches nothing.

### During streaming

```
Streaming traffic:  Device → OPNsense → WAN → Internet (streaming CDN)
Other traffic:      Device → OPNsense → VPN tunnel → Internet
```

Only traffic from the streaming device to the streaming IPs goes via WAN. All other traffic from that device (and all other devices) stays on the VPN.

### After streaming stops (+ cooldown)

After `COOLDOWN_MINUTES` without streaming DNS queries from that device, the aliases are cleared and all traffic goes back through the VPN.

## Graceful shutdown

On `docker compose down` or a SIGTERM, the script automatically clears both aliases so no stale entries remain.

## Limiting Docker logging

Add the following to `docker-compose.yml` to limit log growth:

```yaml
services:
  streaming-router:
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"
```