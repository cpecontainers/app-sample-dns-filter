# app-sample-dns-filter

A DNS filter for the home that runs on its gateway. A Controller sets
its block lists and per-device rules over USP, and it reports each
blocked name back as an event. It also writes rules into the gateway's
own firewall to stop devices going around it with DNS over HTTPS or
DNS over TLS.

It is a sample: it shows how an app on a gateway takes its settings
over USP, reports through USP, and works with what the gateway's
firmware already does. It is not a complete security product. The
lists it ships are short, and it filters only names.

## What it does

- Answers DNS queries. A name on a list that a rule applies to gets
  NXDOMAIN; everything else is forwarded to the gateway's own
  resolvers.
- Refuses the hostnames of public DNS over HTTPS resolvers, and the
  canary names that make Firefox and iCloud Private Relay turn their
  own encrypted DNS off.
- Writes drop rules to the gateway's firewall for the published
  addresses of those resolvers and for DNS over TLS (TCP 853), so a
  device with a resolver's address built in gets nothing either.
- Tells devices apart, so a rule can apply to one device: "no games on
  the tablet after nine".
- Keeps the settings a Controller wrote across restarts.
- Gives back what it set on the gateway when it is stopped.

## Its data model

The app registers `Device.X_CPECONTAINERS-IO_DNSFilter.` with the
gateway's USP Broker, and a Controller reaches it through the gateway's
agent like any other part of the data model.

| Path | |
|---|---|
| `Enable`, `Upstream`, `BlockDoH` | On or off, a resolver to use instead of the gateway's, and whether DoH is blocked |
| `List.{i}.` | `Alias`, `Enable`, `Domains`: a named list of domains, comma separated |
| `Rule.{i}.` | `Alias`, `Enable`, `List` (a list's Alias), `MACAddress` (empty for every device), `Days`, `StartTime`, `EndTime` |
| `Client.{i}.` | Each device seen: `IPAddress`, `MACAddress`, `Queries`, `Blocked` |
| `Queries`, `Blocked`, `Failed`, `ActiveUpstream` | Counters, and the resolver in use |
| `Blocked!` | An event for each refused name: `Name`, `Client`, `MACAddress`, `Reason` |
| `FirewallChain`, `FirewallSourceInterface`, `FirewallDestinationInterface`, `FirewallOrder` | Where its firewall rules go |
| `PacketInterception` | On prplOS: identify devices through the gateway's packet interception |
| `DHCPServerPool` | Where the app has an address on the LAN: the pool whose DNS server it keeps set to itself |
| `FirewallStatus`, `PacketInterceptionStatus`, `DHCPServerPoolStatus` | What became of each |

A rule naming a list that does not exist is refused, and so is deleting
a list a rule uses.

## How it gets the home's DNS, and tells devices apart

This is where the three firmwares differ most.

| | prplOS 5.2.1 | OpenWrt 24.10 with the iopsys stack | RDK-B 2026Q1 |
|---|---|---|---|
| The app's network | Its own subnet behind the gateway; no port 53 | An address on the LAN | Dobby's own subnet behind the gateway |
| How queries reach it | A port forward of the gateway's port 53, set at install | The DHCP pool hands out the app's address (`DHCPServerPool`) | XDNS: the gateway's dnsmasq forwards to the app, with the device's MAC in each query |
| How it knows the device | The gateway's PacketInterception shows it each query on its way in, before the port forward hides the sender | The query comes from the device itself | The MAC dnsmasq adds |
| Where firewall rules go | A `Device.Firewall.Chain` the operator points traffic through | `Device.Firewall.Chain.1.`, LAN to WAN | `Device.X_Comcast_com_ParentalControl.`, RDK-B's own blocked sites and services; it has no TR-181 chains |

What each needed from the gateway's side is in
[compatibility.yaml](compatibility.yaml), with the problems found on
the way.

## Firewall writes

A gateway applies each USP message as one change, and the iopsys stack
reloads its whole firewall for each, for about eight seconds. The app
sends its whole rule list in one message, all or none. Rows a firmware
refuses are sent again one by one in a second message, so the rest
still go in and the refused ones are named in `FirewallStatus`. Rules
are kept by their alias (`cpec-dns-*`), and rows anyone else made are
never touched.

## Settings for the installer

| Variable | Sets | Default |
|---|---|---|
| `DNS_FILTER_LISTEN` | The address and port to answer on | `0.0.0.0:53` |
| `DNS_FILTER_UPSTREAM` | A resolver, instead of the gateway's | none |
| `DNS_FILTER_STATE` | Where the settings are kept | `/var/lib/dns-filter/settings` |
| `DNS_FILTER_SERVICE_SOCKET`, `DNS_FILTER_CLIENT_SOCKET` | The USP Broker's sockets | `/var/run/usp/...`, then `/run/usp/...` |
| `DNS_FILTER_KEEP_FIREWALL_ON_STOP` | Leave the firewall rules in place when stopped | unset |

On a runtime that replaces the container on an update, point
`DNS_FILTER_STATE` at storage that outlives it.

## Build it

```bash
cargo test
docker buildx build --platform linux/arm64,linux/amd64,linux/arm/v7,linux/mips64 -t dns-filter .
rdkb/bundle.sh target/aarch64-unknown-linux-musl/release/dns-filter arm64 dns-filter.tar
```

The RDK-B package is an OCI bundle for Dobby, not an image.

## Limitations

- It filters names. A device that connects to an address it already
  knows is not stopped, apart from the resolvers on the list.
- The DoH resolver lists are short and fixed in the code.
- RDK-B's blocked sites take no IPv6 address, so its IPv6 resolvers go
  in as their hostnames, which the firewall resolves at each rebuild.
- On OpenWrt, devices keep the app's address until their lease renews,
  so a device can be left asking an app that has stopped.
- Per-device rules were tested with IPv4 clients only.
