#!/usr/local/bin/python3.11
"""
pia_pfrest.py - keep a PIA WireGuard tunnel on pfSense pointed at a working PIA server, using the pfSense
REST API package (pfrest, API v2). Optionally keeps a PIA forwarded port and a firewall alias for it.

The PIA side follows FingerlessGlov3s/OPNsensePIAWireguard (token -> server list / DIP lookup -> addKey,
getSignature/bindPort for port forwarding). The firewall side uses pfrest instead of the OPNsense API.

--setup creates the tunnel, peer, interface and gateway once and saves their names to the config.
Normal runs only edit those objects, writing just the values PIA changed and applying them in order:
  tunnel IP on the interface -> PATCH /api/v2/interface        (interface apply, short bounce)
  gateway / monitor IP       -> PATCH /api/v2/routing/gateway  (routing apply, restarts gateway monitor)
  peer endpoint/port/pubkey  -> PATCH /api/v2/vpn/wireguard/peer, then WireGuard apply
A tunnel counts as broken when its handshake is stale OR pfSense's gateway monitor reports it down.

Port forwarding ("port_forward": true in the config) gets a port from PIA, re-binds it every ~10 minutes
(PIA drops it after 15) and keeps a firewall port alias (default <setup_name>_PORT) for NAT rules.
It must run on the pfSense box itself, because those requests go through the tunnel.

Standard library only - runs on a stock pfSense box (pfSense 2.8 ships python3.11).

Usage:
  ./pia_pfrest.py --setup           # first run: create the tunnel, peer, interface and gateway
  ./pia_pfrest.py                   # normal/cron run: fix the tunnel if broken, keep the port bound
  ./pia_pfrest.py --force           # re-register / re-point now even if the tunnel is up
  ./pia_pfrest.py --new-key         # give the tunnel a new key and register that (also done automatically
                                    #   when the current key gets no handshake)
  ./pia_pfrest.py --dry-run         # show what it would do, change nothing
"""
import argparse
import secrets
import base64
import datetime
import http.client
import json
import logging
import os
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
PIA_SERVERLIST = "https://serverlist.piaservers.net/vpninfo/servers/v6"
PIA_TOKEN_API = "https://www.privateinternetaccess.com/api/client/v2/token"
PIA_DIP_API = "https://www.privateinternetaccess.com/api/client/v2/dedicated_ip"
UA = {"User-Agent": "pia_pfrest proof of concept"}
STALE_HANDSHAKE = 190  # seconds, same threshold the OPNsense script uses

log = logging.getLogger("pia_pfrest")


# --------------------------------------------------------------------------- PIA side

def _system_ctx():
    """Normal TLS verification. pfSense keeps its CA bundle in /usr/local/share/certs."""
    for ca in ("/usr/local/share/certs/ca-root-nss.crt", "/etc/ssl/cert.pem"):
        if os.path.exists(ca):
            return ssl.create_default_context(cafile=ca)
    return ssl.create_default_context()


def http_json(method, url, body=None, headers=None, ctx=None, timeout=15):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={**UA, **(headers or {})})
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, context=ctx or _system_ctx(), timeout=timeout) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")


class PinnedHTTPS(http.client.HTTPSConnection):
    """Connect to an IP but verify the cert against PIA's server name (e.g. toronto401) using PIA's CA."""

    def __init__(self, ip, port, server_name, ca_file, timeout=15):
        ctx = ssl.create_default_context(cafile=ca_file)
        # Python 3.13+ turns on strict X.509 checks; PIA's certs fail them.
        ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
        super().__init__(ip, port, context=ctx, timeout=timeout)
        self._server_name = server_name
        self._ctx = ctx

    def connect(self):
        http.client.HTTPConnection.connect(self)
        self.sock = self._ctx.wrap_socket(self.sock, server_hostname=self._server_name)


def pia_token(cfg):
    code, text = http_json("POST", PIA_TOKEN_API, {"username": cfg["pia_username"], "password": cfg["pia_password"]})
    if code != 200:
        raise SystemExit(f"PIA login failed ({code}) - check pia_username / pia_password")
    return json.loads(text)["token"]


def pia_regions():
    code, text = http_json("GET", PIA_SERVERLIST)
    if code != 200:
        raise SystemExit(f"Could not fetch PIA server list ({code})")
    return json.loads(text.split("\n")[0])["regions"]


def pia_candidates(cfg, token):
    """Return a list of {'cn','ip'} WireGuard servers to try, in order."""
    if cfg.get("dip_token"):
        code, text = http_json("POST", PIA_DIP_API, {"tokens": [cfg["dip_token"]]},
                               headers={"Authorization": f"Token {token}"})
        if code != 200:
            raise SystemExit(f"PIA dedicated IP lookup failed ({code}): {text[:200]}")
        dip = json.loads(text)[0]
        if dip.get("status") != "active":
            raise SystemExit(f"PIA says the dedicated IP is not active: {dip.get('status')}")
        log.info("DIP %s on server %s (%s)", dip.get("dip_ip", dip["ip"]), dip["cn"], dip["ip"])
        region = next((r for r in pia_regions() if r["id"] == dip.get("id")), {})
        return [{"cn": dip["cn"], "ip": dip["ip"], "region": dip.get("id"), "pf": region.get("port_forward")}]
    for region in pia_regions():
        if region["id"] == cfg["region_id"]:
            return [{**s, "region": region["id"], "pf": region.get("port_forward")} for s in region["servers"]["wg"]]
    raise SystemExit(f"PIA region '{cfg['region_id']}' not found in the server list")


def pia_pinned_get(ip, port, cn, path, params, headers=None):
    """GET https://ip:port/path, verifying PIA's certificate for server name cn. Returns parsed JSON."""
    conn = PinnedHTTPS(ip, port, cn, os.path.join(HERE, "ca.rsa.4096.crt"))
    try:
        conn.request("GET", path + "?" + urllib.parse.urlencode(params), headers={**UA, **(headers or {})})
        r = conn.getresponse()
        text = r.read().decode()
    finally:
        conn.close()
    if r.status != 200:
        raise RuntimeError(f"{path} on {cn} returned {r.status}: {text[:200]}")
    return json.loads(text)


def pia_add_key(cfg, server, pubkey, token):
    headers = {}
    if cfg.get("dip_token"):
        params = {"pubkey": pubkey}
        cred = f"dedicated_ip_{cfg['dip_token']}:{server['ip']}".encode()
        headers["Authorization"] = "Basic " + base64.b64encode(cred).decode()
    else:
        params = {"pt": token, "pubkey": pubkey}
    info = pia_pinned_get(server["ip"], 1337, server["cn"], "/addKey", params, headers)
    if info.get("status") != "OK":
        raise RuntimeError(f"addKey on {server['cn']} failed: {info}")
    return info  # server_key, server_ip, server_port, server_vip, peer_ip, ...


# --------------------------------------------------------------------------- pfSense side

class PfRestError(RuntimeError):
    """A pfrest call failed; main() logs it as one line instead of a traceback."""


class PfRest:
    def __init__(self, cfg, dry_run):
        self.base = cfg["pfsense_url"].rstrip("/")
        self.dry = dry_run
        self.key = cfg["pfsense_api_key"]
        if cfg.get("pfsense_verify_tls", True):
            self.ctx = _system_ctx()
        else:  # pfSense's own self-signed GUI cert, e.g. when calling https://127.0.0.1
            self.ctx = ssl.create_default_context()
            self.ctx.check_hostname = False
            self.ctx.verify_mode = ssl.CERT_NONE

    def _call(self, method, path, body=None, params=None):
        url = self.base + path + ("?" + urllib.parse.urlencode(params) if params else "")
        code, text = http_json(method, url, body, headers={"x-api-key": self.key}, ctx=self.ctx, timeout=60)
        try:
            resp = json.loads(text)
        except ValueError:
            resp = {"message": text[:300]}
        if code != 200:
            msg = str(resp.get("message") or "")
            if code == 404 and msg.lstrip().startswith("<"):
                raise PfRestError(f"{method} {path} -> 404: the pfSense REST API isn't answering. Is the pfrest package "
                                  f"installed? pfSense upgrades remove it - reinstall it (see README, Upgrading pfSense)")
            if code == 401:
                raise PfRestError(f"{method} {path} -> 401: pfrest rejected the API key - check pfsense_api_key")
            raise PfRestError(f"{method} {path} -> {code}: {msg[:300]}")
        return resp.get("data")

    def get(self, path, **params):
        return self._call("GET", path, params=params or None)

    def patch(self, path, data, what):
        if self.dry:
            log.info("[dry-run] would PATCH %s %s", path, json.dumps(data))
            return None
        log.info("PATCH %s (%s)", path, what)
        return self._call("PATCH", path, body=data)

    def post(self, path, data, what):
        if self.dry:
            log.info("[dry-run] would POST %s", path)
            return None
        log.info("POST %s (%s)", path, what)
        return self._call("POST", path, body=data)


def find_one(items, label, **match):
    hits = [i for i in items or [] if all(str(i.get(k)) == str(v) for k, v in match.items())]
    if len(hits) != 1:
        raise SystemExit(f"Expected exactly one {label} matching {match}, found {len(hits)}")
    return hits[0]


def handshake_age(pf, peer_pubkey):
    """Seconds since the peer's last handshake, or None if never/unknown.
    Reads /status/wireguard/tunnels: pfrest's /status/wireguard/peers only returns the first tunnel's peers
    when there is more than one tunnel (its peer lists are merged with PHP's array +, which drops later ones)."""
    for tun in pf.get("/api/v2/status/wireguard/tunnels") or []:
        for p in tun.get("peers") or []:
            if p.get("public_key") == peer_pubkey:
                try:
                    hs = int(p.get("latest_handshake"))
                except (TypeError, ValueError):
                    return None
                return None if hs <= 0 else int(time.time()) - hs
    return None


def gateway_status(pf, gw_name):
    """pfSense's own view of the gateway (dpinger): returns (status, loss) or (None, None)."""
    for g in pf.get("/api/v2/status/gateways") or []:
        if g.get("name") == gw_name:
            return (g.get("status") or "").lower(), g.get("loss")
    return None, None


def routed_ips_elsewhere(own_tunnel):
    """Host routes on other interfaces, read from this firewall's routing table. Only meaningful when the script
    runs on the pfSense box itself; elsewhere this returns nothing (pfrest has no routing-table endpoint)."""
    try:
        if "pfSense" not in open("/etc/platform").read():
            return set()
        out = subprocess.run(["netstat", "-rnW", "-f", "inet"], capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return set()
    ips = set()
    for line in out.splitlines():
        cols = line.split()
        # netstat -rnW columns: Destination Gateway Flags Use Mtu Netif [Expire]
        if len(cols) >= 6 and cols[0][0].isdigit() and "/" not in cols[0] and cols[5] not in (own_tunnel, "lo0"):
            ips.add(cols[0])
    return ips


def gateway_ips_in_use(pf, own_gateway_name=None, own_tunnel=None):
    """Gateway IPs another tunnel/gateway already uses - two PIA tunnels can't share one server_vip.
    Checks configured gateways and, when running on pfSense, live routes (catches leftovers).
    Our own gateway's current IP never counts: keeping it is never a clash."""
    gws = pf.get("/api/v2/routing/gateways") or []
    own_ip = next((g.get("gateway") for g in gws if g.get("name") == own_gateway_name), None)
    ips = {g.get("gateway") for g in gws if g.get("name") != own_gateway_name}
    ips |= routed_ips_elsewhere(own_tunnel)
    ips.discard(own_ip)
    ips.discard(None)
    return ips


def register_with_pia(cfg, pubkey, avoid_vips=()):
    """Get a PIA token and register pubkey on the first server that accepts it and whose gateway IP
    (server_vip) isn't already used by another gateway on this firewall."""
    token = pia_token(cfg)
    for cand in pia_candidates(cfg, token):
        try:
            log.info("addKey on %s (%s)", cand["cn"], cand["ip"])
            info = pia_add_key(cfg, cand, pubkey, token)
            log.info("PIA -> endpoint %s:%s  peer_ip %s  server_vip %s",
                     info["server_ip"], info["server_port"], info["peer_ip"], info["server_vip"])
        except Exception as e:  # try the next server in the region
            log.warning("  failed: %s", e)
            continue
        if info["server_vip"] in avoid_vips:
            if cfg.get("dip_token"):
                # A dedicated IP has exactly one server, and registering has already moved PIA's side to the new
                # settings - skipping it would leave the tunnel broken. Use it and say so.
                log.warning("  gateway IP %s is also used by another gateway here - using it anyway (dedicated IP "
                            "has only this server); check for a conflicting gateway", info["server_vip"])
                return info, cand
            log.warning("  gateway IP %s is already used by another tunnel here - trying the next server",
                        info["server_vip"])
            continue
        return info, cand
    return None, None


def load_state(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save_state(path, state):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(state, f, indent=2)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def remember_server(state, info, server):
    """Record which PIA server we're on; a different server means any forwarded port is gone."""
    new = {"cn": server["cn"], "server_ip": info["server_ip"], "vip": info["server_vip"],
           "region": server.get("region"), "pf": server.get("pf")}
    if (state.get("server") or {}).get("cn") != new["cn"]:
        state.pop("pf", None)
    state["server"] = new


def learn_current_server(cfg, state, endpoint, vip):
    """Port forwarding needs the PIA server's name. Look the current endpoint up in PIA's server list
    (or the DIP details) instead of registering again, which could move the tunnel to another server."""
    try:
        if cfg.get("dip_token"):
            cands = pia_candidates(cfg, pia_token(cfg))
        else:
            cands = [{**s, "region": r["id"], "pf": r.get("port_forward")}
                     for r in pia_regions() for s in r["servers"].get("wg", [])]
    except SystemExit as e:
        log.warning("Couldn't look up the current PIA server: %s", e)
        return False
    match = next((c for c in cands if c["ip"] == endpoint), None)
    if not match:
        return False
    remember_server(state, {"server_ip": endpoint, "server_vip": vip}, match)
    log.info("Current PIA server is %s (region %s, port forwarding %s)", match["cn"], match["region"],
             "supported" if match.get("pf") else "NOT supported")
    return True


def port_alias_name(cfg):
    base = cfg.get("setup_name") or cfg["gateway_name"].removesuffix("_GW")
    return cfg.get("port_alias") or f"{base}_PORT"


def port_forward(pf, cfg, state, state_path):
    """Keep a PIA forwarded port: get a signature (lasts ~2 months), bind it every ~10 minutes (PIA drops it after
    15 without a bind), and keep the firewall port alias in sync. Failures here never touch the tunnel."""
    if not cfg.get("port_forward"):
        return 0
    if pf.dry:
        log.info("[dry-run] skipping port forwarding")
        return 0
    srv = state.get("server") or {}
    if not srv.get("cn"):
        log.warning("Port forwarding: don't know which PIA server we're on yet - the next run will re-register")
        return 1
    if srv.get("pf") is False:
        log.warning("Port forwarding: PIA region %s doesn't support it - pick another region", srv.get("region"))
        return 1

    now = int(time.time())
    sig = state.get("pf")
    new_port = False
    try:
        if sig and sig.get("server_cn") == srv["cn"]:
            expires = datetime.datetime.strptime(sig["expires_at"][:19], "%Y-%m-%dT%H:%M:%S")
            if expires - datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None) < datetime.timedelta(days=1):
                log.info("Port forwarding: signature expires %s - getting a new one", sig["expires_at"])
                sig = None
        else:
            sig = None

        if not sig:
            token = pia_token(cfg)
            r = pia_pinned_get(srv["vip"], 19999, srv["cn"], "/getSignature", {"token": token})
            if r.get("status") != "OK":
                raise RuntimeError(f"getSignature failed: {r}")
            payload = json.loads(base64.b64decode(r["payload"]))
            sig = {"server_cn": srv["cn"], "payload": r["payload"], "signature": r["signature"],
                   "port": int(payload["port"]), "expires_at": payload["expires_at"], "bound_at": 0}
            new_port = True
            log.info("Port forwarding: PIA assigned port %s (valid until %s)", sig["port"], sig["expires_at"])

        if new_port or now - sig.get("bound_at", 0) > 599:
            r = pia_pinned_get(srv["vip"], 19999, srv["cn"], "/bindPort",
                               {"payload": sig["payload"], "signature": sig["signature"]})
            if r.get("status") != "OK":
                state.pop("pf", None)
                save_state(state_path, state)
                raise RuntimeError(f"bindPort refused ({r.get('message', r)}) - a new port will be requested next run")
            sig["bound_at"] = now
            log.info("Port forwarding: port %s bound", sig["port"])
        else:
            log.info("Port forwarding: port %s (bound %ss ago)", sig["port"], now - sig["bound_at"])
        state["pf"] = sig
        save_state(state_path, state)
    except Exception as e:
        log.error("Port forwarding: %s", e)
        return 1

    # Keep the firewall alias pointing at the current port
    alias = port_alias_name(cfg)
    want = [str(sig["port"])]
    existing = next((a for a in pf.get("/api/v2/firewall/aliases") or [] if a.get("name") == alias), None)
    changed = False
    if existing is None:
        pf.post("/api/v2/firewall/alias",
                {"name": alias, "type": "port", "address": want, "detail": ["PIA forwarded port"],
                 "descr": f"PIA forwarded port for {cfg['tunnel_name']} (pia_pfrest)", "apply": True, "async": False},
                f"create alias {alias} = {want[0]}")
        changed = True
    elif [str(a) for a in existing.get("address") or []] != want:
        pf.patch("/api/v2/firewall/alias",
                 {"id": existing["id"], "address": want, "detail": ["PIA forwarded port"], "apply": True, "async": False},
                 f"alias {alias} -> {want[0]}")
        changed = True

    if changed and cfg.get("port_hook"):
        try:
            r = subprocess.run([cfg["port_hook"], str(sig["port"]), cfg["tunnel_name"]],
                               capture_output=True, text=True, timeout=120)
            log.log(logging.INFO if r.returncode == 0 else logging.WARNING, "port_hook exited %s %s",
                    r.returncode, (r.stdout + r.stderr).strip()[:300])
        except (OSError, subprocess.SubprocessError) as e:
            log.warning("port_hook failed: %s", e)
    return 0


def wait_for_handshake(pf, server_key, timeout=30):
    """After a change, poll until the new peer handshakes so the log shows the tunnel really came up."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        time.sleep(3)
        age = handshake_age(pf, server_key)
        if age is not None and age < timeout + 10:
            log.info("Handshake OK (%ss ago) - tunnel is up", age)
            return True
    log.warning("No handshake within %ss", timeout)
    return False


def wait_for_gateway(pf, gw_name, expect_src, expect_monitor, timeout=30, retries=2):
    """Wait until pfSense's gateway monitor (dpinger) reports the gateway online. If it doesn't, restart gateway
    monitoring once (routing apply) and wait again. Logs dpinger's source/monitor IPs when it stays down."""
    for attempt in range(1, retries + 1):
        deadline = time.time() + timeout
        last = {}
        while time.time() < deadline:
            time.sleep(3)
            last = next((g for g in pf.get("/api/v2/status/gateways") or [] if g.get("name") == gw_name), {})
            if (last.get("status") or "").lower() in ("online", "none"):
                log.info("Gateway %s online (%s ms, %s%% loss)", gw_name, last.get("delay"), last.get("loss"))
                return True
        log.warning("Gateway %s still %s after %ss - dpinger is pinging %s from %s (expected %s from %s)",
                    gw_name, last.get("status") or "unknown", timeout, last.get("monitorip"), last.get("srcip"),
                    expect_monitor, expect_src)
        if attempt < retries:
            pf.post("/api/v2/routing/apply", {"async": False}, "restart gateway monitoring")
    log.warning("Gateway %s did not come online - the next run will check again", gw_name)
    return False


def wg_private_key():
    """Random Curve25519 private key (clamped). pfSense derives the public key from it."""
    k = bytearray(secrets.token_bytes(32))
    k[0] &= 248
    k[31] = (k[31] & 127) | 64
    return base64.b64encode(bytes(k)).decode()


def wait_for_device(pf, ifname, timeout=30):
    """WireGuard creates the tun_wgN device a moment after apply; pfSense can only assign it once it exists."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if any(a.get("if") == ifname for a in pf.get("/api/v2/interface/available_interfaces") or []):
            return
        time.sleep(2)
    raise SystemExit(f"{ifname} did not appear within {timeout}s - check VPN > WireGuard, then rerun --setup "
                     f"(it picks up where it left off)")


def setup(pf, cfg, config_path, state, state_path):
    """Create tunnel, peer, interface and gateway, then save their names to the config.
    Safe to rerun after a failure: anything it already created (matched by description) is reused."""
    if cfg.get("tunnel_name"):
        raise SystemExit("Config already has tunnel_name - setup has been done. Remove tunnel_name, interface_id "
                         "and gateway_name from the config (and the objects in pfSense) to run setup again.")
    name = cfg.get("setup_name", "PIA")
    gw_name = f"{name}_GW"
    tun_descr = f"{name} (pia_pfrest)"

    # WireGuard has to be enabled before a tunnel can be assigned
    settings = pf.get("/api/v2/vpn/wireguard/settings") or {}
    if not settings.get("enable"):
        pf.patch("/api/v2/vpn/wireguard/settings", {"enable": True}, "enable WireGuard")

    # Tunnel: reuse one left by an earlier, interrupted setup, else create
    tunnels = pf.get("/api/v2/vpn/wireguard/tunnels") or []
    tunnel = next((t for t in tunnels if t.get("descr") == tun_descr), None)
    if tunnel:
        log.info("Reusing tunnel %s from an earlier setup run", tunnel["name"])
    else:
        used = {str(t.get("listenport")) for t in tunnels}
        port = next(str(p) for p in range(51820, 51900) if str(p) not in used)
        tunnel = pf.post("/api/v2/vpn/wireguard/tunnel",
                         {"enabled": True, "descr": tun_descr, "listenport": port,
                          "privatekey": wg_private_key()}, "create tunnel")
        log.info("Created tunnel %s (port %s) pubkey %s", tunnel["name"], port, tunnel["publickey"])

    # Interface/gateway names must be free unless they belong to this tunnel already
    ifaces = pf.get("/api/v2/interfaces") or []
    iface = next((i for i in ifaces if i.get("if") == tunnel["name"]), None)
    if not iface and any(i.get("descr") == name for i in ifaces):
        raise SystemExit(f"An interface named {name} already exists - set a different setup_name in the config")
    gws = pf.get("/api/v2/routing/gateways") or []
    gw = next((g for g in gws if g.get("name") == gw_name), None)
    if gw and iface and gw.get("interface") != iface["id"]:
        raise SystemExit(f"A gateway named {gw_name} already exists - set a different setup_name in the config")
    if gw and not iface:
        raise SystemExit(f"A gateway named {gw_name} already exists - set a different setup_name in the config")

    info, server = register_with_pia(cfg, tunnel["publickey"], gateway_ips_in_use(pf, gw_name, tunnel["name"]))
    if not info:
        raise SystemExit(f"No PIA server accepted the key. Tunnel {tunnel['name']} is left in place; "
                         f"rerun --setup to retry (it will reuse it).")

    # Peer
    peer_data = {"enabled": True, "tun": tunnel["name"], "descr": f"{name} server",
                 "endpoint": info["server_ip"], "port": str(info["server_port"]), "publickey": info["server_key"],
                 "persistentkeepalive": 25}
    peer = next((p for p in pf.get("/api/v2/vpn/wireguard/peers") or [] if p.get("tun") == tunnel["name"]), None)
    if peer:
        pf.patch("/api/v2/vpn/wireguard/peer", {"id": peer["id"], **peer_data}, "update existing peer")
    else:
        pf.post("/api/v2/vpn/wireguard/peer",
                {**peer_data, "allowedips": [{"address": "0.0.0.0", "mask": 0, "descr": "all"}]}, "create peer")
    pf.post("/api/v2/vpn/wireguard/apply", {"async": False}, "apply WireGuard (wait for it)")

    # Interface
    if iface:
        pf.patch("/api/v2/interface", {"id": iface["id"], "ipaddr": info["peer_ip"], "apply": True, "async": False},
                 "update existing interface")
    else:
        wait_for_device(pf, tunnel["name"])
        iface = pf.post("/api/v2/interface",
                        {"if": tunnel["name"], "enable": True, "descr": name, "typev4": "static",
                         "ipaddr": info["peer_ip"], "subnet": 32, "typev6": "none", "apply": True,
                         "async": False}, "assign interface")
    log.info("%s is %s (%s) = %s/32", tunnel["name"], iface["id"], name, info["peer_ip"])

    # Gateway
    gw_data = {"gateway": info["server_vip"], "monitor": info["server_vip"], "nonlocalgateway": True,
               "apply": True, "async": False}
    if gw:
        pf.patch("/api/v2/routing/gateway", {"id": gw["id"], **gw_data}, "update existing gateway")
    else:
        pf.post("/api/v2/routing/gateway",
                {"name": gw_name, "descr": f"{name} via pia_pfrest", "interface": iface["id"],
                 "ipprotocol": "inet", **gw_data}, "create gateway")
    log.info("Gateway %s = %s", gw_name, info["server_vip"])

    # Save what we created so normal runs know what to manage
    cfg.update({"tunnel_name": tunnel["name"], "interface_id": iface["id"], "gateway_name": gw_name})
    with open(config_path, "w") as f:
        json.dump(cfg, f, indent=2)
    log.info("Saved tunnel_name / interface_id / gateway_name to %s", config_path)

    remember_server(state, info, server)
    save_state(state_path, state)

    pf.post("/api/v2/vpn/wireguard/apply", {"async": False}, "apply WireGuard")
    wait_for_handshake(pf, info["server_key"])
    if wait_for_gateway(pf, gw_name, info["peer_ip"], info["server_vip"]):
        port_forward(pf, cfg, state, state_path)
    log.info("Setup done on %s. Next: firewall rules and outbound NAT for the clients you want to send "
             "through %s, and a cron job running this script every 5 minutes.", server["cn"], gw_name)
    return 0


def rotate_tunnel_key(pf, tunnel):
    """Give the tunnel a brand-new private key (pfSense derives the public key) and return the updated tunnel."""
    pf.patch("/api/v2/vpn/wireguard/tunnel", {"id": tunnel["id"], "privatekey": wg_private_key()},
             "new tunnel key")
    t = find_one(pf.get("/api/v2/vpn/wireguard/tunnels"), "tunnel", name=tunnel["name"])
    log.info("Tunnel %s new pubkey %s", t["name"], t["publickey"])
    return t


def apply_pia_info(pf, tunnel, peer, iface, gw, info, key_changed=False):
    """Write what PIA handed back into pfSense, applying in a safe order. Returns True if anything changed."""
    # Peer: endpoint / port / server key
    peer_changes = {}
    if peer.get("endpoint") != info["server_ip"]:
        peer_changes["endpoint"] = info["server_ip"]
    if str(peer.get("port")) != str(info["server_port"]):
        peer_changes["port"] = str(info["server_port"])
    if peer.get("publickey") != info["server_key"]:
        peer_changes["publickey"] = info["server_key"]
    if peer_changes:
        pf.patch("/api/v2/vpn/wireguard/peer", {"id": peer["id"], **peer_changes}, "peer")
    else:
        log.info("Peer unchanged")

    # Tunnel IP: on the assigned interface, or on the tunnel itself if unassigned.
    # Each apply runs synchronously so the interface is fully up before the gateway monitor restarts.
    ip_changed = False
    if iface:
        if iface.get("ipaddr") != info["peer_ip"]:
            ip_changed = True
            pf.patch("/api/v2/interface",
                     {"id": iface["id"], "ipaddr": info["peer_ip"], "apply": True, "async": False},
                     f"interface IP {iface.get('ipaddr')} -> {info['peer_ip']}, brief bounce")
        else:
            log.info("Interface IP unchanged - no bounce")
    else:
        addrs = tunnel.get("addresses") or []
        if not addrs or addrs[0].get("address") != info["peer_ip"]:
            ip_changed = True
            new = [{"address": info["peer_ip"], "mask": 32, "descr": "PIA"}]
            pf.patch("/api/v2/vpn/wireguard/tunnel", {"id": tunnel["id"], "addresses": new}, "tunnel address")

    # Gateway (and monitor IP if it was tracking the old gateway). Applying routing restarts dpinger,
    # now that the interface already has its new IP.
    gw_changes = {}
    if gw["gateway"] != info["server_vip"]:
        gw_changes["gateway"] = info["server_vip"]
        if gw.get("monitor") in (None, "", gw["gateway"]):
            gw_changes["monitor"] = info["server_vip"]
    if gw_changes:
        pf.patch("/api/v2/routing/gateway", {"id": gw["id"], **gw_changes, "apply": True, "async": False}, "gateway")
    else:
        log.info("Gateway unchanged")

    # WireGuard last, so nothing above can undo it
    if peer_changes or ip_changed or key_changed:
        pf.post("/api/v2/vpn/wireguard/apply", {"async": False}, "apply WireGuard")
    return bool(peer_changes or ip_changed or gw_changes or key_changed)


# --------------------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-c", "--config", default=os.path.join(HERE, "pia_pfrest.json"))
    ap.add_argument("--setup", action="store_true", help="first run: create tunnel, peer, interface and gateway")
    ap.add_argument("--dry-run", action="store_true", help="talk to PIA and pfSense but change nothing")
    ap.add_argument("--force", action="store_true", help="re-register and re-point even if the tunnel is up")
    ap.add_argument("--new-key", action="store_true", help="generate a new tunnel key and register it (implies --force)")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")

    with open(args.config) as f:
        cfg = json.load(f)
    state_path = os.path.splitext(args.config)[0] + ".state.json"
    state = load_state(state_path)
    if args.setup:
        if args.dry_run:
            raise SystemExit("--setup can't be combined with --dry-run")
        return setup(PfRest(cfg, False), cfg, args.config, state, state_path)
    if not cfg.get("tunnel_name"):
        raise SystemExit("No tunnel_name in the config - run with --setup first")
    pf = PfRest(cfg, args.dry_run)

    # 1. Read current pfSense state
    tunnel = find_one(pf.get("/api/v2/vpn/wireguard/tunnels"), "tunnel", name=cfg["tunnel_name"])
    peer = find_one(pf.get("/api/v2/vpn/wireguard/peers"), "peer", tun=cfg["tunnel_name"])
    gw = find_one(pf.get("/api/v2/routing/gateways"), "gateway", name=cfg["gateway_name"])
    # The interface the tunnel is assigned to. interface_id may be pfSense's internal name (opt3) or the
    # description (PIA_DIP); if it's missing, find the interface by its tunnel device. None = unassigned tunnel.
    ifaces = pf.get("/api/v2/interfaces") or []
    want = cfg.get("interface_id")
    iface = next((i for i in ifaces if want and want in (i.get("id"), i.get("descr"))), None) or \
        next((i for i in ifaces if i.get("if") == cfg["tunnel_name"]), None)
    if want and not iface:
        raise SystemExit(f"No interface '{want}' found (tried internal name, description and {cfg['tunnel_name']})")
    if iface and iface.get("if") != cfg["tunnel_name"]:
        raise SystemExit(f"Interface {iface['id']} ({iface.get('descr')}) is {iface.get('if')}, not {cfg['tunnel_name']}")

    log.info("Tunnel %s pubkey %s", tunnel["name"], tunnel["publickey"])
    log.info("Peer   %s:%s  Gateway %s = %s (monitor %s)", peer.get("endpoint"), peer.get("port"),
             gw["name"], gw["gateway"], gw.get("monitor") or "-")
    if iface:
        log.info("Interface %s (%s) = %s/%s", iface["id"], iface.get("descr"), iface.get("ipaddr"), iface.get("subnet"))

    # 2. Decide whether to act
    age = handshake_age(pf, peer["publickey"])
    log.info("Last handshake: %s", f"{age}s ago" if age is not None else "never / unknown")
    gw_state, gw_loss = gateway_status(pf, gw["name"])
    log.info("Gateway status: %s%s", gw_state or "unknown", f" ({gw_loss}% loss)" if gw_loss is not None else "")
    handshake_ok = age is not None and age <= STALE_HANDSHAKE
    # A handshake only proves the keys work. If pfSense's own gateway monitor says the gateway is down,
    # traffic isn't getting through, so treat the tunnel as broken.
    gateway_down = gw_state == "down"
    if handshake_ok and gateway_down:
        log.warning("Handshake is fresh but pfSense reports %s down", gw["name"])
        if not args.force and not args.dry_run:
            # Often only the gateway monitor is confused (e.g. after a WAN failover or a blip). Restarting it is
            # harmless; registering with PIA again is not - PIA hands out a new tunnel IP and the interface bounces.
            log.info("Restarting gateway monitoring first, before touching PIA")
            pf.post("/api/v2/routing/apply", {"async": False}, "restart gateway monitoring")
            if wait_for_gateway(pf, gw["name"], iface.get("ipaddr") if iface else "?",
                                gw.get("monitor") or gw["gateway"], timeout=30, retries=1):
                log.info("Gateway is back after restarting monitoring - PIA left alone")
                return port_forward(pf, cfg, state, state_path)
            log.warning("Still down - traffic really isn't flowing, registering with PIA again")
    # Port forwarding needs to know which PIA server we're on (tunnels set up before it was enabled don't)
    known = (state.get("server") or {}).get("server_ip") == peer.get("endpoint")
    need_server_name = bool(cfg.get("port_forward")) and not known
    if need_server_name and handshake_ok and not gateway_down and not args.force:
        if learn_current_server(cfg, state, peer.get("endpoint"), gw["gateway"]):
            if not args.dry_run:
                save_state(state_path, state)
            need_server_name = False
        else:
            log.info("Current PIA server isn't in PIA's server list any more - switching to one that is")
    if args.new_key:
        args.force = True
    if handshake_ok and not gateway_down and not args.force and not need_server_name:
        log.info("Tunnel is up, nothing to do (use --force to re-register anyway)")
        return port_forward(pf, cfg, state, state_path)

    # 3-7. Register with PIA and point pfSense at the result. If the tunnel still won't handshake with its current
    #      key, PIA has stopped accepting that key (seen with dedicated IPs): generate a new one and try once more.
    rotate_first = args.new_key and not args.dry_run
    if args.new_key and args.dry_run:
        log.info("[dry-run] would generate a new tunnel key first")
    for attempt in (1, 2):
        key_changed = False
        if rotate_first or attempt == 2:
            tunnel = rotate_tunnel_key(pf, tunnel)
            key_changed = True
            peer = find_one(pf.get("/api/v2/vpn/wireguard/peers"), "peer", tun=cfg["tunnel_name"])
            gw = find_one(pf.get("/api/v2/routing/gateways"), "gateway", name=cfg["gateway_name"])
            if iface:
                iface = find_one(pf.get("/api/v2/interfaces"), "interface", id=iface["id"])
        rotate_first = False

        info, server = register_with_pia(cfg, tunnel["publickey"],
                                         gateway_ips_in_use(pf, cfg["gateway_name"], tunnel["name"]))
        if not info:
            log.error("No usable PIA server this run (see warnings); leaving pfSense untouched")
            return 1
        changed = apply_pia_info(pf, tunnel, peer, iface, gw, info, key_changed)
        if args.dry_run:
            log.info("Dry run - nothing changed. Server would be: %s", server["cn"])
            return 0
        remember_server(state, info, server)
        save_state(state_path, state)

        if not changed and not gateway_down and handshake_ok:
            log.info("PIA handed back the same settings - key re-registered, nothing applied on pfSense")
            break
        if changed:
            log.info("Changes applied. Server: %s", server["cn"])
        else:
            log.info("PIA handed back the same settings - key re-registered, checking the tunnel")
        if not wait_for_handshake(pf, info["server_key"]):
            if attempt == 1 and not key_changed:
                log.warning("No handshake with the current key - PIA isn't accepting it. "
                            "Generating a new tunnel key and registering that instead")
                continue
            log.error("Still no handshake%s - PIA isn't answering this tunnel",
                      " even with a new key" if key_changed else "")
            return 1
        if not changed:  # same settings but the monitor was down: restart it now the tunnel is up
            pf.post("/api/v2/routing/apply", {"async": False}, "restart gateway monitoring")
        monitor = gw.get("monitor") or info["server_vip"]
        if gw["gateway"] != info["server_vip"] and gw.get("monitor") in (None, "", gw["gateway"]):
            monitor = info["server_vip"]
        if not wait_for_gateway(pf, gw["name"], info["peer_ip"], monitor):
            return 1
        break
    return port_forward(pf, cfg, state, state_path)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except PfRestError as e:
        log.error("%s", e)
        sys.exit(1)
    except (urllib.error.URLError, ConnectionError, TimeoutError) as e:
        log.error("Can't reach pfSense or PIA: %s", getattr(e, "reason", e))
        sys.exit(1)
