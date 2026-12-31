# NAT64, DNS64, NPTv6 and CGNAT (v0.36)

English | [日本語](nat64.ja.md)

v0.36 adds stateful NAT64 with DNS64 prefix configuration, NPTv6 prefix
translation and deterministic CGNAT port-block allocation with exhaustion
handling.

## Stateful NAT64 and DNS64

```
set security zones security-zone inside
set security zones security-zone outside
set interfaces host-eth1 unit 0 zone inside
set interfaces host-eth2 unit 0 zone outside

set security nat64 prefix 64:ff9b::/96
set security nat64 pool 203.0.113.10-203.0.113.12
set security nat64 inside-interface host-eth1
set security nat64 outside-interface host-eth2
set security nat64 static-bib web ipv6 2001:db8:64::10 ipv6-port 80 \
    ipv4 192.0.2.10 ipv4-port 8080 protocol tcp
set security nat64 dns64
```

- `prefix` is the NAT64 IPv6 prefix (default `64:ff9b::/96`; supported
  lengths are 32, 40, 48, 56, 64 and 96). `dns64` records that DNS64 synthesis
  uses the same prefix. The resolver itself is external: configure a DNS64
  resolver to synthesize AAAA records with this prefix (for example
  `192.0.2.10` becomes `64:ff9b::c000:20a` for `/96`). The daemon validates
  the prefix and exposes RFC 6052 synthesis/extraction helpers
  (`NAT64SynthesizeIPv6`, `NAT64ExtractIPv4`).
- `pool` adds an IPv4 address or inclusive `start-end` range (repeatable).
  `inside-interface` (IPv6) and `outside-interface` (IPv4) must be distinct
  zone-assigned interfaces. `static-bib` creates a static BIB entry for
  IPv4-initiated traffic (`tcp`, `udp` or `icmp`); `ipv6-port`/`ipv4-port`
  are the inside/outside ports.
- On commit the daemon reconciles the VPP NAT64 plugin with
  `nat64 add prefix`, `nat64 add pool address`, `nat64 add static bib` and
  `set interface nat64 in <inside> out <outside>`; removed or changed entries
  are deleted first. The VPP `nat64` plugin must be enabled in the VPP
  startup configuration. Zone policies still apply to traffic on the
  inside/outside interfaces; add routes so IPv6 clients use the NAT64 prefix
  and IPv4 traffic reaches the outside interface.
- `show security nat64` displays prefix, DNS64 state, interfaces, pools and
  static BIB entries. Prometheus exports `arca_firewall_nat64_enabled`.

## NPTv6

```
set security zones security-zone site
set interfaces host-eth3 unit 0 zone site
set security nptv6 binding site interface host-eth3 \
    internal fd00:1::/48 external 2001:db8:1::/48
```

- `binding <name> interface <iface> internal <prefix> external <prefix>`
  configures one NPTv6 binding per interface. Both prefixes must be IPv6 with
  length 1..64 and must differ. The interface must already be assigned to a
  zone.
- On commit the daemon applies `set npt66 binding interface <iface> internal
  <prefix> external <prefix>` to VPP and deletes removed bindings. The VPP
  `npt66` plugin is disabled by default and must be enabled in the VPP startup
  configuration; VPP performs the stateless prefix translation.
- `show security nptv6` lists bindings. Prometheus exports
  `arca_firewall_nptv6_bindings`.

## CGNAT

```
set security cgnat rule cgn1 inside-prefix 10.0.0.0/30 \
    outside-pool 203.0.113.10-203.0.113.11 block-size 64 \
    from-zone inside to-zone outside
```

- `rule <name> inside-prefix <ipv4-cidr> outside-pool <start>[-<end>]
  block-size <n> [from-zone <zone>] [to-zone <zone>]` maps inside IPv4 hosts
  to deterministic outside IPv4/port blocks. `block-size` is 1..64512; the
  usable port range is 1024..65535 (64512 ports), so each outside address has
  `floor(64512 / block-size)` blocks.
- Inside hosts are indexed from the start of `inside-prefix`. Allocation is
  round-robin across outside addresses: host index `i` uses outside address
  `outside_start + (i mod outside_count)` and port block `i div
  outside_count`, starting at port 1024. With block-size 64 and two outside
  addresses, `10.0.0.0` uses `203.0.113.10:1024-1087`, `10.0.0.1` uses
  `203.0.113.11:1024-1087`, `10.0.0.2` uses `203.0.113.10:1088-1151`, and so
  on.
- If the total block capacity (`outside_count * blocks_per_ip`) is smaller
  than the number of inside hosts, hosts beyond capacity are exhausted: new
  flows are dropped and `nat_failures` (the plugin's NAT failure counter) is
  incremented; existing sessions remain. Per-flow port allocation inside a
  host's block uses the existing NAT port-claim table and also increments the
  failure counter when the block's ports are all in use.
- The daemon renders `CGNAT <name> <from> <to> <inside-start> <inside-end>
  <outside-start> <outside-end> <block-size>` to the VPP plugin, which applies
  CGNAT before SNAT rules in outbound policy processing. The plugin keeps up
  to 128 CGNAT rules.
- `show security cgnat` lists rules, block size, blocks per IP and total
  capacity. Prometheus exports `arca_firewall_cgnat_rules`.

## Display, NETCONF and JSON

- `show configuration | display set` round-trips all NAT64/NPTv6/CGNAT
  hierarchies; JSON and NETCONF XML include `nat64`, `nptv6_bindings` and
  `cgnat_rules`.
- `delete security nat64 [prefix|pool ...|inside-interface|outside-interface|
  static-bib <name>|dns64]`, `delete security nptv6 binding <name>` and
  `delete security cgnat rule <name>` remove selected entries; deleting
  `security nat64` clears the whole section.

## Limitations

- DNS64 synthesis is performed by an external resolver; the daemon does not
  serve DNS. NAT64 stateful translation relies on the VPP `nat64` plugin and
  NPTv6 on the VPP `npt66` plugin (enable both in VPP startup config; `npt66`
  is disabled by default).
- CGNAT is a deterministic static port-block mapping per inside host; it does
  not dynamically reassign blocks after an inside host goes idle, and HA
  session synchronization does not carry separate CGNAT block leases (blocks
  are recomputed deterministically on both nodes).
- IPv6 NAT/NAPT (other than NAT64/NPTv6) is still not implemented; classic NAT
  rules remain IPv4-only.
