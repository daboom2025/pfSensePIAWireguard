# pfSense PIA WireGuard

Keeps a [Private Internet Access](https://www.privateinternetaccess.com/) WireGuard tunnel on pfSense
connected, and optionally keeps a PIA forwarded port open, using the
[pfSense REST API package (pfrest)](https://github.com/pfrest/pfSense-pkg-RESTAPI).

PIA doesn't hand out static WireGuard configs. Every connection needs your key registered through
their API, tunnel IPs and server keys change, and servers restart with new keys without warning.
A tunnel you set up by hand on pfSense works until one of those things happens, then sits dead
until you notice. This script runs from cron every 5 minutes and fixes it.

It's a pfSense port of [FingerlessGlov3s/OPNsensePIAWireguard](https://github.com/FingerlessGlov3s/OPNsensePIAWireguard).
The PIA side follows that project's approach; the firewall side uses pfrest instead of the OPNsense API.

## What it does

- **Builds the tunnel for you** (`--setup`): WireGuard tunnel and key, peer, assigned interface and
  gateway, all from scratch. No placeholder values to fill in by hand.
- **Notices a dead tunnel** two ways: a stale WireGuard handshake, *or* pfSense's own gateway monitor
  reporting the gateway down. A handshake alone isn't proof traffic flows.
- **Repairs it**: registers with PIA again and writes back only what changed (peer endpoint and server
  key, tunnel IP, gateway IP), applying each change in an order that keeps pfSense's gateway monitor
  pointed at the right addresses.
- **Replaces the tunnel key** when PIA stops accepting it, which happens after a PIA server restart.
  This is done automatically if registering the current key doesn't bring the tunnel up, or on demand
  with `--new-key`.
- **Confirms the fix**: waits for a fresh handshake *and* the gateway to come online before it reports
  success.
- **Port forwarding** (optional): gets a port from PIA, re-binds it every ~10 minutes so PIA doesn't
  drop it, and keeps a firewall port alias set to it, so NAT rules never need editing. Optionally runs
  your own script with the new port whenever it changes.
- **Dedicated IP or regular regions**, and more than one PIA tunnel on the same firewall. It skips
  PIA servers whose gateway IP is already used by another tunnel.

## Requirements

- pfSense with the WireGuard package. Tested on pfSense CE **2.8.1**.
- [pfrest](https://github.com/pfrest/pfSense-pkg-RESTAPI) (REST API v2) with an API key.
  Tested on pfrest **Current Versionv2.11.1**.
- Nothing else: the script uses only Python's standard library and the `python3.11` that pfSense
  2.8 already ships.

## Install

On the firewall, as root:

```
mkdir -p /root/pia
cd /root/pia
# copy pia_pfrest.py, ca.rsa.4096.crt and pia_pfrest.json.example here
cp pia_pfrest.json.example pia_pfrest.json
chmod 600 pia_pfrest.json
```

`pia_pfrest.json` holds your PIA password and API key, so keep it readable by root only.
`ca.rsa.4096.crt` is PIA's CA certificate; the script uses it to verify PIA's servers.

### pfrest API key

1. System → REST API → Keys: create a key for an admin user.
2. System → REST API → Settings → **Allowed Interfaces**: if you've restricted this list, the
   interface the script connects to must be in it. Either add `Localhost (lo0)` and use
   `https://127.0.0.1`, or point `pfsense_url` at your LAN address. A `403 ... not allowed by admin
   policy` error means this setting (or the Access List) is blocking the script.

## Configure

```json
{
  "pfsense_url": "https://192.168.1.1",
  "pfsense_api_key": "YOUR_PFREST_API_KEY",
  "pfsense_verify_tls": false,

  "pia_username": "p1234567",
  "pia_password": "YOUR_PIA_PASSWORD",

  "region_id": "ca_toronto",
  "setup_name": "PIA",
  "port_forward": false
}
```

| Setting | Meaning |
|---|---|
| `pfsense_url` | Where pfrest answers. The firewall's own LAN IP, or `https://127.0.0.1` (see above). |
| `pfsense_api_key` | Your pfrest API key. |
| `pfsense_verify_tls` | `false` for pfSense's default self-signed GUI certificate. |
| `pia_username` / `pia_password` | Your PIA login. |
| `region_id` | PIA region, e.g. `ca_toronto`, `us_chicago`. The full list is the `id` fields in PIA's [server list](https://serverlist.piaservers.net/vpninfo/servers/v6). |
| `dip_token` | Optional. Your PIA Dedicated IP token. When set, `region_id` is ignored. |
| `setup_name` | Name for what `--setup` creates: interface `PIA`, gateway `PIA_GW`, port alias `PIA_PORT`. |
| `port_forward` | `true` to keep a PIA forwarded port. Write `true`/`false` without quotes. |
| `port_alias` | Optional. Alias name for the port (default `<setup_name>_PORT`). |
| `port_hook` | Optional. A script run as `<port_hook> <port> <tunnel>` whenever the forwarded port changes. Use it to tell a torrent client about its new port. |
| `tunnel_name`, `interface_id`, `gateway_name` | Written by `--setup`. Only fill these in by hand to manage a tunnel you already have (see below). |

The config is JSON: no comma after the last entry, and `true`/`false` without quotes.

## First run

```
/usr/local/bin/python3.11 pia_pfrest.py --setup -v
```

This creates the tunnel, peer, interface and gateway, registers with PIA, saves the names it created
into your config, and waits for the handshake and gateway to come up. If it stops partway, run it
again: it picks up what it already created instead of making duplicates.

Then check what a normal run does:

```
/usr/local/bin/python3.11 pia_pfrest.py -v
```

It should say `Tunnel is up, nothing to do`.

### Using a tunnel you already have

Skip `--setup`. Put the existing names in the config instead:

```json
  "tunnel_name": "tun_wg0",
  "interface_id": "PIA",
  "gateway_name": "PIA_GW"
```

`interface_id` can be the interface's description (as shown in the GUI), its internal name
(`opt3`), or left out; the script finds the interface from the tunnel. Then do a dry run, which
talks to PIA and reads pfSense but changes nothing:

```
/usr/local/bin/python3.11 pia_pfrest.py --dry-run -v
```

## Cron

Install the Cron package and add (Services → Cron):

| Minute | Hour | Day | Month | Weekday | User | Command |
|---|---|---|---|---|---|---|
| `*/5` | `*` | `*` | `*` | `*` | `root` | `/usr/local/bin/python3.11 /root/pia/pia_pfrest.py >> /root/pia/pia_pfrest.log 2>&1` |

Use the full paths. Edit cron jobs through the Cron package rather than `/etc/crontab`, which pfSense
regenerates.

Check how it's doing:

```
tail /root/pia/pia_pfrest.log
grep -E "WARNING|ERROR|Changes applied" /root/pia/pia_pfrest.log
```

## Options

| Option | Does |
|---|---|
| *(none)* | Normal run: fix the tunnel if it's broken, keep the forwarded port bound. |
| `--setup` | Create the tunnel, peer, interface and gateway. |
| `--dry-run` | Talk to PIA and read pfSense, but change nothing; log what would change. |
| `--force` | Register with PIA and apply its answer even if the tunnel is up. |
| `--new-key` | Give the tunnel a new key and register that. |
| `-c FILE` | Use a different config file (default `pia_pfrest.json` next to the script). |
| `-v` | Verbose. |

## Routing traffic through the tunnel

The script manages the tunnel, not your policy. Send clients through it the usual way: a firewall
rule on their interface with the gateway set to the PIA gateway (or a gateway group with PIA in it),
plus an outbound NAT rule on the PIA interface for their subnet if you use manual or hybrid outbound
NAT.

## Port forwarding

With `"port_forward": true`, the script keeps a firewall **port alias** (e.g. `PIA_PORT`) set to
your current PIA port. Create your NAT rule once using that alias; when PIA's port changes, only the
alias changes. Port forwarding has to run on the firewall itself, because PIA only accepts the port
requests through the tunnel. Not every PIA region supports it; the log says so if yours doesn't.

For incoming connections to work, pfSense must send replies back through the tunnel. On pfSense
2.8.1, rules on an assigned WireGuard interface only get `reply-to` if that interface has an
upstream gateway, so:

1. **System → Routing → Gateways:** set *Default gateway IPv4* to your WAN gateway (not
   *Automatic*). Do this first, so the next step can't make PIA your default route.
2. **Interfaces → PIA:** set *IPv4 Upstream Gateway* to the PIA gateway, save, and **Apply Changes**.
3. **Firewall → NAT → Port Forward:** Interface `PIA`, protocol TCP/UDP, destination port
   `PIA_PORT`, redirect target your LAN host, redirect port `PIA_PORT`.

Check that the rule got `reply-to`:

```
pfctl -sr | grep reply-to
```

If a port checker can reach the tunnel (you'll see SYNs with `tcpdump -ni tun_wg0`) but the connection
never completes, `reply-to` is missing and replies are leaving through WAN.

## Files

| File | |
|---|---|
| `pia_pfrest.py` | The script. Safe to overwrite with a new version. |
| `ca.rsa.4096.crt` | PIA's CA certificate. |
| `pia_pfrest.json` | **Your** config. Keep it when updating. |
| `pia_pfrest.state.json` | **Your** state: which PIA server you're on and the forwarded port. Created by the script; keep it when updating. |
| `pia_pfrest.log` | Log, if you set up cron as above. Trim it now and then. |

## Troubleshooting

| You see | Means |
|---|---|
| `403: The requested action is not allowed by admin policy` | pfrest's Allowed Interfaces or Access List blocks the address in `pfsense_url`. |
| `Expecting property name enclosed in double quotes` | Your config has a trailing comma, usually after the last entry. |
| `Expected exactly one ... found 0` | A name in the config doesn't match what's on the firewall. |
| `Gateway ... still down ... dpinger is pinging X from Y` | The gateway monitor's addresses, next to what they should be. |
| `Still no handshake even with a new key` | PIA isn't answering this tunnel at all. Check that WireGuard traffic leaves the WAN you expect (`pfctl -ss \| grep <server ip>`), then PIA's status page or support. |

## Known pfrest issue

`/api/v2/status/wireguard/peers` only returns the first tunnel's peers when you have more than one
WireGuard tunnel, so the script reads handshakes from `/api/v2/status/wireguard/tunnels` instead.
Reported upstream: Reported upstream: [pfrest#989](https://github.com/pfrest/pfSense-pkg-RESTAPI/issues/989).

## Credits

- [FingerlessGlov3s/OPNsensePIAWireguard](https://github.com/FingerlessGlov3s/OPNsensePIAWireguard)
  (BSD 3-Clause), for the PIA API flow this follows.
- [pia-foss/manual-connections](https://github.com/pia-foss/manual-connections), PIA's own
  documentation of the API.
- [pfrest](https://github.com/pfrest/pfSense-pkg-RESTAPI), which makes this possible on pfSense.

Not affiliated with Private Internet Access or Netgate.

## License

MIT. See [LICENSE](LICENSE).
