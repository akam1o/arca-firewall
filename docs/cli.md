# CLI

English | [日本語](cli.ja.md)

`arcafwctl` is the command-line interface of arca-firewall. Its workflow
follows Junos SRX: you edit a candidate configuration with `set` and `delete`
in a hierarchy, apply it with `commit`, and inspect the running system with
`show` commands. [Differences from Junos SRX](#differences-from-junos-srx)
lists where the behaviour is not the same, and the
[CLI comparison](cli-comparison.md) maps common tasks to Junos SRX commands.

## Running the CLI

`arcafwctl` talks to the daemon over the Unix socket
`/run/arca-firewall/arcafw.sock`. In the packaged installation only root can
open it.

```sh
sudo arcafwctl
sudo arcafwctl show security policies
sudo arcafwctl 'show security policies | match allow'
sudo arcafwctl -c 'configure; set system host-name fw1; commit'
sudo arcafwctl save /root/config.set
```

- Without arguments, `arcafwctl` opens an interactive session. `arcafwctl
  configure` opens it in configuration mode, and so do `arcafwctl configure
  private` and `arcafwctl configure exclusive`.
- With arguments, it joins them into one command, runs it and exits. Quote the
  command when it contains a `|`, otherwise the shell interprets the pipe.
- `-c` runs several commands, separated by semicolons, in one session. It does
  not stop at the first error: the remaining commands still run, and the exit
  status is 1 if any command failed. In a script, run `commit check` before
  `commit`, or check each step separately. The exception is a `configure`
  that is refused: the commands after it are not run, because they would not
  be in the mode they were written for.
- `save <file>` writes the configuration in operation as set commands with
  secrets masked, in a file with mode `0600`. `save -` writes to standard
  output. In configuration mode it saves the candidate instead. `backup` and
  `restore` are described in [operations](operations.md#backup-and-restore).
- `--user <name>` sets the name used for RBAC and the audit log; the default is
  `$USER`. `--socket <path>` selects another socket. `--version` prints the
  client version.

## Interactive mode

`arcafwctl` starts in operational mode (`arca-fw>`). Enter configuration mode
with `configure` (`arca-fw#`) and move through the hierarchy. `configure
private` and `configure exclusive` enter it with a candidate of the session
or with changes that are discarded on exit; see
[Private and exclusive configuration mode](#private-and-exclusive-configuration-mode).

```
arca-fw# edit security zones
[edit security zones]
arca-fw# edit security-zone trust
[edit security zones security-zone trust]
arca-fw# set interfaces eth1
[edit security zones security-zone trust]
arca-fw# up
[edit security zones]
arca-fw# top
[edit]
arca-fw# exit
```

- The current `[edit ...]` context is printed on the line above the prompt.
- `edit <path>` enters a hierarchy path. A relative path is appended to the
  current context; a path from the top is also accepted.
- `up` leaves one logical level including its name: from
  `security zones security-zone trust` it returns to `security zones`, and from
  `security policies from-zone trust to-zone untrust policy allow-web` to the
  zone pair. `top` returns to the top.
- Inside a context, `set`, `delete`, `activate`, `deactivate`, `insert` and
  `rename` are relative to it. In
  `edit security policies from-zone trust to-zone untrust policy allow-web`,
  `set match protocol tcp` is the same as the full command from the top.
- Tab completes commands, keywords and configured names such as zones,
  interfaces, addresses, applications and policies. `?` lists the candidates
  for the current position with a short description.
- Keywords can be abbreviated as long as the abbreviation is unambiguous. An
  ambiguous abbreviation is rejected.
- Up and Down recall history. Left, Right, Home, End, Backspace, Delete and
  Ctrl-A, Ctrl-E, Ctrl-K, Ctrl-U and Ctrl-W edit the line.
- `run <show command>` runs an operational command from configuration mode.
- `help` prints the list of commands.
- `exit` leaves configuration mode and releases the configuration lock. In
  operational mode, `exit` or `quit` ends the session.

## Configuration hierarchy

```
set security zones security-zone <name> [interfaces <iface>]
delete security zones security-zone <name> [interfaces <iface>]

set security address-book <name> address <ip-or-cidr>
delete security address-book <name> [address <ip-or-cidr>]
set security address-book global address <name> <ip-or-cidr>
set security address-book global address <name> dns-name <fqdn>
set security address-book global address-set <name> address <member>
delete security address-book global address <name> [address <cidr> | dns-name <fqdn>]
delete security address-book global address-set <name> [address <member>]

set security schedules <name> daily start-time <HH:MM> end-time <HH:MM> [days <day>...]
delete security schedules <name>

set applications application <name> [term <term>] protocol <proto> [destination-port <port>]
delete applications application <name>
set applications application-set <name> application <application-name>
delete applications application-set <name> [application <application-name>]

set security policies from-zone <src> to-zone <dst> policy <name> match <criteria>
set security policies from-zone <src> to-zone <dst> policy <name> description <text>
set security policies from-zone <src> to-zone <dst> policy <name> scheduler-name <schedule>
set security policies from-zone <src> to-zone <dst> policy <name> then <permit|deny> [inspect]
set security policies from-zone <src> to-zone <dst> policy <name> then inspect
set security policies from-zone <src> to-zone <dst> policy <name> then log <session-init|session-close>
delete security policies from-zone <src> to-zone <dst> policy <name> [match [field...] | then [inspect | log ...] | description | scheduler-name]
activate|deactivate security policies from-zone <src> to-zone <dst> policy <name>
insert security policies from-zone <src> to-zone <dst> policy <name> before|after [policy] <other>
rename security policies from-zone <src> to-zone <dst> policy <old> to [policy] <new>

set security nat <snat|dnat|static> <name> ...
set security nat source|destination|static rule-set <name> [from zone <zone>] [to zone <zone>] rule <rule> match ... then ...
set security nat64 prefix <ipv6-prefix> | pool <ip4-start>[-<ip4-end>] | inside-interface <iface> | outside-interface <iface> | static-bib <name> ipv6 <addr> ipv6-port <port> ipv4 <addr> ipv4-port <port> protocol <tcp|udp|icmp> | dns64
delete security nat64 [prefix|pool <range>|inside-interface|outside-interface|static-bib <name>|dns64]
set security nptv6 binding <name> interface <iface> internal <ipv6-prefix> external <ipv6-prefix>
delete security nptv6 binding <name>
set security cgnat rule <name> inside-prefix <ipv4-cidr> outside-pool <ip4-start>[-<ip4-end>] block-size <n> [from-zone <zone>] [to-zone <zone>]
delete security cgnat rule <name>
set security screen ids-option <name> <tcp|icmp|udp|ip> <option> ...
set security zones security-zone <zone> screen <profile>
set security zones security-zone <zone> host-inbound-traffic system-services <service>... | protocols <protocol>...
set security ike proposal <name> encryption-algorithm <alg> hash-algorithm <alg> dh-group <group> [lifetime-seconds 28800]
set security ike policy <name> proposals <proposal> (pre-shared-key <key> | auth-method rsa-sig certificate <file>)
set security ike gateway <name> ike-policy <policy> local-interface <iface> remote-address <ip> [local-address <ip>] [local-id <id>] [remote-id <id>] [nat-traversal false] [udp-encapsulation] [initiator]
set security ipsec proposal <name> protocol esp encryption-algorithm <alg> authentication-algorithm <alg> [lifetime-seconds <n>]
set security ipsec policy <name> proposals <proposal>
set security ipsec vpn <name> bind-interface st0.0 ike gateway <gateway> ike ipsec-policy <policy> traffic-selector local <cidr> remote <cidr> [zone <zone>] [protocol <p>] [port-range <a-b>] [initiate]
set security ike remote-access <name> gateway <gateway> ipsec-policy <policy> remote-address <ip> [client-id <id>] client-address <cidr> local-subnet <cidr> zone <zone> [pre-shared-key <secret>] [revoked] [disabled]
set security wireguard interface <name> listen-port <port> private-key <key> source-address <ip> address <cidr> zone <zone> [mtu <n>] [disabled]
set security wireguard peer <iface> <peer> public-key <key> endpoint <ip> port <port> allowed-ip <cidr>... [preshared-key <key>] [keepalive <n>] [revoked] [disabled]
delete security wireguard interface|peer <name> [...]
delete security ike remote-access <name>
set security ipsec profile <name> ...
set security flow session-limit <n>
set security flow timeout <tcp-established|tcp-unreplied|udp|icmp> <seconds>
set security threat-feed <name> url <url> [interval <seconds>]

set system host-name <name>
set system rbac enabled <true|false> | default-role <role> | user <name> role <role>
set system auth radius|tacacs server <host> [port <n>] secret <secret> [timeout <n>]
set system auth radius|tacacs user-role|group-role <name> role <role>
set system auth oidc provider <name> issuer <url> client-id <id> [client-secret <secret>] [jwks-url <url>] [username-claim <claim>] [groups-claim <claim>]
set system auth oidc provider <name> user-role|group-role <name> role <role>
set system auth mtls ca <file> [crl <file>] | user-role|group-role <name> role <role>
set system auth api-token <name> token <secret> role <role> [scope <scope>]... [expires-at <RFC3339>] [revoked]
set system snmp enabled <true|false> | listen <host:port> | engine-id <hex>
set system snmp v3 user <name> auth-protocol <SHA|SHA-256|NONE> auth-password <secret> priv-protocol <AES|NONE> priv-password <secret> [security-level <level>]
set bridge-domain <name> domain-id <id> interface <iface>...
delete bridge-domain <name> [interface <iface>]
set management allowed-source <ip-or-cidr>
set telemetry ipfix collector <host> port <port> [protocol <udp|tcp>] [source-id <id>] [interval <seconds>]
set telemetry syslog host <host> port <port> [protocol <udp|tcp>] [facility <name>]
set interfaces <iface> zone <zone> | vrf <name> | mtu <68..65535> | description <text>
set interfaces <iface> unit <n> [vlan-id <id>] [family inet|inet6 address <cidr>] [zone <zone>] [vrf <name>]
set interfaces <iface> ether-options 802.3ad <ae>
set interfaces <ae> aggregated-ether-options lacp <active|passive|on>
set interfaces <st> tunnel source <ip> destination <ip> [protocol ipip]
set interfaces <iface> vlan <id> [unit <name>] [zone <zone>] | lacp mode <active|passive|on> members <iface>...
set vrf <name> table <id>
set routing frr <enabled|config-file|reload-command|sync-routes> <value>
set routing bgp local-as <asn> | router-id <ipv4> | neighbor <ip> remote-as <asn> ... | network <cidr> [route-map <name>]
set routing ospf router-id <ipv4> | interface <iface> area <area> [passive] [bfd] [cost <n>]
set routing bfd enabled <true|false> | min-rx <ms> | min-tx <ms> | multiplier <n> | timers <min-rx> <min-tx> <multiplier>
set routing-options autonomous-system <asn> | router-id <ipv4> | static route <prefix> next-hop <ip> | next-table <table> [distance <n>] [bfd]
set routing-options wan-link <name> interface <iface> gateway <ip> [probe <ip>] [interval <s>] [timeout <s>] [failure-threshold <n>] [success-threshold <n>] [priority <n>] [table <id>] [disabled]
set routing-options policy-based-route <name> [from-zone <zone>] [source-address <cidr|book>] [destination-address <cidr|book>] [protocol <proto>] [destination-port <port>] then wan-link <name> [disabled]
delete routing-options wan-link|policy-based-route <name>
set protocols bgp router-id <ipv4> | network <cidr> [route-map <name>] | group <name> type <internal|external> | import <policy> | export <policy> | neighbor <ip> peer-as <asn> ... | network <cidr>
set protocols ospf|ospf3 router-id <ipv4> | area <area> interface <iface> [passive] [metric <n>] [priority <n>] [bfd]
set protocols bfd profile <name> receive-interval <ms> transmit-interval <ms> detect-multiplier <n>
set policy-options prefix-list <name> <prefix>...
set policy-options policy-statement <name> term <term> from prefix-list|protocol|neighbor|validation-state|as-path ... then accept|reject|local-preference|community ...
set routing-instances <name> instance-type vrf | route-distinguisher <rd> | vrf-target [import|export] <target> | vrf-import|vrf-export <policy> | interface <iface> | table <id>
set routing-instances <name> routing-options static route <prefix> next-hop <ip> | next-table <table> [distance <n>] [bfd]
set suricata enabled <true|false> | eve-log <path> | block-alerts <true|false> | block-timeout <seconds> | mode <ids|ips|inline> | failure-policy <pass|drop> | inspection-timeout <ms> | verdict-socket <path> | verdict-command <path>
```

Every hierarchy supports `edit`, `up` and `top`, relative `set` and `delete`,
scoped `show` and `show | display set`, completion and abbreviations:

```
arca-fw# edit protocols bgp group EBGP neighbor 192.0.2.2
[edit protocols bgp group EBGP neighbor 192.0.2.2]
arca-fw# set description upstream
arca-fw# delete
arca-fw# up
[edit protocols bgp group EBGP]
arca-fw# edit security nat pool p1
[edit security nat pool p1]
arca-fw# set address 198.51.100.11
arca-fw# show | display set
set address 198.51.100.11
arca-fw# top
```

Notes on policies:

- `match` accepts `protocol`, `destination-port`, `application`,
  `application-set`, `source-address`, `source-address-book`,
  `destination-address` and `destination-address-book`. `source-address` and
  `destination-address` accept an IP address or prefix, a global named
  address, an address set, an address book, `any`, or a bracketed list such as
  `[ office-a office-b ]`.
- `match application any` matches every protocol and port. It means what a
  policy without `application`, `protocol` and `destination-port` means, and
  the data plane receives the same rules. `any` is not an application
  definition, so `show security applications` does not list it. Giving it
  with `protocol` or `destination-port` in one command is an error. A later
  command that sets `protocol` replaces `application any`, as it replaces any
  other application.
- `application`, `application-set`, `protocol` and `destination-port` take one
  value. Define an application set to match several applications.
- One `set` can give `match` followed by `then`, for example
  `... policy allow-web match protocol tcp destination-port 443 then permit`.
  It produces the same candidate as the two separate commands. A `set` with
  an error changes nothing. A policy without an action cannot be committed.
- `match` and `then` are edited independently. Deleting one `match` field
  clears only that field, deleting `match` clears all criteria, and deleting
  `then` clears the action and the log flags.
- A policy that matches `protocol tcp` or `protocol udp` must also give a
  `destination-port`.
- References are checked by `commit check` and `commit`, not when a command is
  entered. A policy can be entered before its zones, addresses or applications
  exist, and the commit is refused until they do.
- Policies are evaluated in configuration order within each zone pair.
  `insert` moves a policy relative to another policy of the same pair. A
  deactivated policy stays in the configuration and is skipped.
- The built-in applications are `arca-https`, `arca-http`, `arca-ssh`,
  `arca-dns` and `arca-icmp`.

A zone assignment made with `set interfaces <iface> zone <zone>` is shown by
`show configuration | display set` as
`set security zones security-zone <zone> interfaces <iface>`. Inside
`edit interfaces <iface>`, the scoped output shows the relative
`set zone <zone>` so that it can be applied again at that level.

As on SRX, a statement under `security-zone <name>` (`interfaces`, `screen`,
`protection` or `host-inbound-traffic`) creates the zone. The shorter
`set interfaces <iface> zone <zone>` does not; the zone has to exist at
`commit`.

The parser accepts some statements that `commit` refuses because the data
plane cannot apply them: `perfect-forward-secrecy keys <group>` in an IPsec
policy, a second proposal in an IKE or IPsec policy, an IKE proposal
`lifetime-seconds` other than 28800, and every screen option except
`tcp land`, `tcp syn-flood attack-threshold <n>`, `udp flood threshold <n>`
and `icmp ip-sweep threshold <n>`. A stored configuration that contains such
a statement still loads; delete the statement before the next commit. See
[IPsec](ipsec.md) and [screens and zone protection](dos.md).

The feature guides describe what the statements do:
[policies](policies.md), [NAT](nat.md), [NAT64, NPTv6 and CGNAT](nat64.md),
[interfaces, VLANs, bonds and bridges](network.md), [routing](routing.md),
[screens and zone protection](dos.md), [IPsec](ipsec.md),
[WireGuard](wireguard.md), [Suricata](suricata.md),
[threat feeds](threat-feeds.md), [management access](management.md),
[RBAC and authentication](history-rbac.md) and [telemetry](telemetry.md).

### PKI

```
set security pki ca <name> certificate <file> [crl <file>] [warn-days <n>]
set security pki local <name> certificate <file> private-key <file> [ca <name>] [crl <file>] [warn-days <n>] [service <web|rest|vpn|management|auth>]
delete security pki ca|local <name>
show security pki
```

See [PKI](pki.md).

### QoS

```
set class-of-service line-rate <kbps>
set class-of-service default-forwarding-class <name>
set class-of-service forwarding-class <name> [queue <0-7>] [priority <0-7>] [dscp <0-63>] [rate <kbps>] [burst <bytes>] [police-rate <kbps>] [police-burst <bytes>] [queue-limit <bytes>]
set class-of-service classifier <name> [protocol <any|tcp|udp|icmp|icmpv6>] [destination-port <port>] [source-address <cidr>] [destination-address <cidr>] [dscp <0-63>] forwarding-class <name>
delete class-of-service ...
show class-of-service
show security qos
```

See [QoS](qos.md).

### DHCP and IPv6 services

```
set system services dhcp server <name> interface <iface> pool <start>-<end> gateway <ip> [dns <ip>] [netmask <ip>] [lease-time <s>] [server-id <ip>]
set system services dhcp relay <name> interface <iface> server <ip> [address <ip>] [option82 <on|off>]
set system services dhcp client <name> interface <iface> [hostname <name>] [renew-time <s>]
set system services dhcpv6-pd client <name> interface <iface> [prefix-length <n>] [renew-time <s>]
set system services router-advertisement <iface> [pd-client <name>] [prefix-length <n>] [lifetime <s>] [valid-lifetime <s>] [preferred-lifetime <s>] [managed] [other-config]
delete system services ...
show system dhcp
show system router-advertisement
```

These statements are stored and validated, but the daemon does not serve DHCP
or send router advertisements; see [DHCP](dhcp.md).

## Display, compare and load

```
arca-fw# show configuration | display set
arca-fw# show | compare
arca-fw# run show security policies
arca-fw> show configuration security zones
arca-fw> show configuration security policies | display set | match permit
```

- `show configuration` shows the committed configuration in operational mode
  and the candidate in configuration mode. `| display set` renders it as `set`
  and `deactivate` lines, `| display json` and `| display xml` as structured
  data. Secret values are masked in all of these forms.
- `show configuration <path>` shows one part of it. The path is written as
  the path of `edit` is, with the same abbreviations, completion and `?`. A
  path that names a level shows what is inside that level. A path that ends
  at a statement, or at the keyword of named items such as `security zones
  security-zone`, shows the statements that start with it. `| display set`
  prints the complete commands of that part in operational mode, and commands
  relative to the `[edit ...]` level in configuration mode, where the path is
  taken below that level. `| match`, `| except` and `| count` can follow. A
  path that the configuration syntax does not have is an error; a path that
  is valid and holds nothing prints nothing.

  ```
  arca-fw> show configuration security zones
  security-zone trust {
      interfaces eth1;
  }
  security-zone untrust {
      interfaces eth2;
  }
  arca-fw> show configuration security zones security-zone trust | display set
  set security zones security-zone trust
  set security zones security-zone trust interfaces eth1
  arca-fw> show configuration security bogus
  error: invalid configuration path "security bogus": unknown keyword "bogus"
  ```

  When the level that is shown is itself deactivated, the output starts with
  a comment that says so, as on Junos:

  ```
  arca-fw> show configuration security policies from-zone trust to-zone untrust policy old-rule
  ##
  ## inactive: security policies from-zone trust to-zone untrust policy old-rule
  ##
  match {
      protocol any;
  }
  then {
      deny;
  }
  ```
- In configuration mode, `show` and `show | display set` cover only the
  current `[edit ...]` subtree. `show | display set` prints relative commands;
  applying them again at the same level changes nothing.
- `show | compare` shows the difference between the candidate and the
  running configuration. `show | compare rollback <n>` compares with an
  earlier revision.
- In configuration mode, `show security policies` shows the candidate policies
  with their `STATUS`; `run show security policies` shows the policies in
  operation.
- `show security policies diagnostics` reports each policy as `inactive`,
  `shadowed`, `unused` or `used`, with the policy that shadows it; see
  [policies](policies.md#policy-diagnostics).
- `show security policy-match from-zone <src> to-zone <dst> protocol <p>
  source <ip> destination <ip> destination-port <port>` shows which policy a
  flow would match and why.
- `show security match-policies from-zone <src> to-zone <dst> source-ip <ip>
  destination-ip <ip> source-port <port> destination-port <port>
  protocol <p>` makes the same decision with the argument names of Junos. The
  protocol is `tcp`, `udp`, `icmp` or `icmp6`, or its number (`6`, `17`, `1`
  or `58`). The output is that of `show security policy-match`. Both
  commands take `dynamic-application <application>` for the decision once the
  flow is identified; see
  [application identification](application-identification.md#show-commands).
- `show version` shows the host name, the product name, the version of
  `arca-firewalld`, the version of `arcafwctl`, the commit and the Go version
  the daemon was built with, the version of the running VPP and the version of
  the firewall plugin. When VPP does not answer, the two VPP lines say
  `unavailable` and the rest is shown.

```text
arca-fw> show version
Hostname: fw1
Product: arca-firewall
arca-firewalld version: 1.2.0
arcafwctl version: 1.2.0
Git commit: 0123456789ab
Build: go1.26.0 linux/amd64
VPP version: 26.10-release
VPP plugin version: 26.10-release
```

`arcafwctl version` is the version of the `arcafwctl` that ran the command;
`(commit <id>)` follows it when that `arcafwctl` was built from another commit
than the daemon. `VPP plugin version` is the VPP version the plugin was built
for. `Git commit` is `unknown` for a build outside a git work tree.
`arcafwctl --version` prints the version of `arcafwctl` only, without
connecting to the daemon.

`show configuration` and `show` in configuration mode print the curly-brace
format, which nests the levels of the `set` hierarchy as they are.

```
arca-fw# edit security policies
[edit security policies]
arca-fw# show
from-zone trust to-zone untrust {
    policy allow-web {
        match {
            protocol tcp destination-port 443;
        }
        then {
            permit;
        }
    }
    inactive: policy old-rule {
        match {
            protocol udp destination-port 53;
        }
        then {
            deny;
        }
    }
}
```

- Every statement is one line of `| display set`: the names of the levels
  that enclose a statement, followed by the statement, are that `set` line.
  Items that one `set` takes together are shown as one statement.
- `show` inside `[edit ...]` shows only what is below that level and does not
  repeat the name of the level.
- A deactivated statement carries `inactive:`.
- A value that contains `;`, `{`, `}`, `#`, `"` or `\` is enclosed in double
  quotes, with `\` in front of each `"` and `\` in it. A description of more
  than one word is one quoted value.
- The statements of a level are in the order of the configuration schema.
  Statements whose order has a meaning, such as policies, keep the configured
  order.

Output of `show` and `run show` can be filtered with pipes:

```
show security policies | match allow | except allow-http\s | count
```

`match <regex>` keeps matching lines, `except <regex>` removes them and
`count` replaces the output with `Count: <n>`. A pattern cannot contain
spaces. `| display json` and `| display xml` select the output format
wherever they stand on the line, and the filters apply to the lines of that
output. A list without entries is `[]` in JSON. `| no-more` is accepted; the
CLI does not page output.

`load` reads a configuration from a file or from the terminal on the host
where `arcafwctl` runs:

- `load merge <file>` applies the file on top of the candidate. Other settings
  and the policy order are kept, and new policies are appended.
- `load override <file>` replaces the whole candidate with the file, also
  inside an edit level.
- `load set <file>` applies set commands on top of the candidate, as
  `load merge` does.
- `terminal` in place of the file reads lines until a line that contains only
  `EOF` or `.`, or until end of input.

`load merge` and `load override` read either the curly-brace format that
`show configuration` prints or set commands, and tell the two apart from the
text. `load set` reads set commands only, and the curly-brace format is an
error there. One input holds one of the two formats.

```text
arca-fw# load merge terminal
Enter the configuration. End with a line that holds EOF or a period, or with Ctrl-D.
security {
    zones {
        security-zone dmz {
            interfaces eth3;
        }
    }
    policies {
        from-zone dmz to-zone untrust {
            inactive: policy dmz-out {
                match {
                    source-address any;
                    destination-address any;
                    application any;
                }
                then {
                    permit;
                }
            }
        }
    }
}
EOF
load complete
```

In the curly-brace format a statement ends with `;`, and a level is opened
with `{` and closed with `}`. A value in double quotes can hold `;`, `{`, `}`
and `#`, and `\"` and `\\` in it stand for the quote and the backslash. Quoted
text with spaces is read for a description, which is free text. In any other
statement and in the name of a level it is an error, because a `set` command
takes such a value as one word. A list is written `[ a b ]` where the `set`
command takes one. `#` to the end of the line and `/* ... */` are comments,
and empty lines are skipped. `inactive:` before a policy deactivates it; the
other statements cannot be deactivated, and `inactive:` before them is an
error. The statements are applied in the order of the text, so policies keep
their order. Levels can be nested 32 deep, and the text can be 8 MiB long.

A load is applied as a whole. Every statement goes through the checks of the
`set` command, and if one of them has an error, the candidate is left
unchanged. The error names the line of the input and the statement:

```text
arca-fw# load merge /tmp/dmz.conf
error: line 4: set security zones security-zone dmz interfaces: set: interfaces requires a value
```

Inside an edit level, the text is taken as relative to that level, in both
formats. `relative` after the file name is accepted and changes nothing. A set
command that starts with the path of the level itself is taken as complete.

The output of `show configuration` and of `show configuration | display set`
can be loaded back with `load override`; values, policy order, the order in
which NAT rules are evaluated and inactive state are preserved, and
`show | compare` then shows no change. The text lists the zones by name, the
policies by zone pair and the NAT rule-sets by kind, so a load can store
these in another order than they were entered in; that is not a change. Both
outputs
show secrets as `********`. When a loaded statement holds that mask, the value
is taken from the same statement of the candidate or, when the candidate does
not have it, of the committed configuration. The statement must be the same
in everything but the secret. When there is no such statement, the load fails
and applies nothing, so the mask is never stored as a key or a password.
Loading the saved output on the device it was saved on therefore keeps the
secrets, but a configuration is moved to another device with
`arcafwctl backup` and `restore`. A `set` command and an edit in the Web UI
treat the mask in the same way. The errors of a load do not show secret
values.

## Commit, rollback and locks

All CLI sessions and the other management interfaces share one candidate
configuration. A session that entered `configure private` edits a candidate
of its own instead.

- `configure` takes the configuration lock for the session. While it is held,
  another session that enters `configure` or edits the candidate gets
  `configuration is locked by <owner>`. `exit`, `commit and-quit` and a
  disconnect release the lock. Changes left in the candidate stay there for
  the next session.
- `commit check` validates the candidate without applying it.
- `commit` validates and applies the candidate and records a new revision.
  `commit comment <text>` stores a comment with the revision. `commit and-quit`
  leaves configuration mode only when the commit succeeded.
- `commit confirmed [minutes]` applies the candidate and returns to the
  last confirmed configuration unless a `commit` follows in time. The default
  is 10 minutes. The deadline survives a disconnect and a daemon restart.
  `rollback` without a number cancels a pending confirmation at once. See
  [Editing while a confirmation is pending](#editing-while-a-confirmation-is-pending).
- `rollback 0`, or `rollback` alone when no confirmation is pending, discards
  the uncommitted changes: the candidate is the running configuration again.
  `rollback <n>` loads revision `n` into the candidate, and `rollback rescue`
  loads the rescue configuration. `rollback load <n>` is the same as
  `rollback <n>`. None of them changes the running configuration until
  `commit`.
- `show system commit` lists the revisions; revision 0 is the running
  configuration.
- If applying a commit fails, the daemon puts the previous configuration back.
  If that fails too, the data plane stops forwarding; see
  [operations](operations.md#routine-checks).

`commit check detail` validates the candidate and prints what the change would
do, without applying anything:

- policies that were added, removed, modified or reordered;
- test flows derived from the committed and candidate policies, with the
  action and matching rule before and after;
- active sessions that the candidate would deny or match with a different
  rule;
- whether management access may be lost, derived from the `to-zone local`
  permit policies and `management allowed-source`. A possible loss is flagged
  as `Management access: WARNING potential loss of management access`.

Policy regression tests are named flows with an expected decision. `commit
check detail` evaluates them against the candidate:

```
arca-fw# set security regression-test https-ok from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 443 expect permit description allow web
arca-fw# set security regression-test http-denied from-zone trust to-zone untrust protocol tcp source 192.0.2.10 destination 198.51.100.10 destination-port 80 expect deny
arca-fw# commit check detail
```

The report lists each test with the expected and the actual decision and the
matching rule. A mismatch makes `commit check detail` fail. `commit` and plain
`commit check` do not run the regression tests, so a failing test does not
block a commit.

The rescue configuration (`request system configuration rescue save`,
`rollback rescue`) is described in
[operations](operations.md#rescue-configuration).

### Private and exclusive configuration mode

| Command | Candidate | Configuration lock | Uncommitted changes on exit |
|---|---|---|---|
| `configure` | Shared | Taken | Stay in the shared candidate |
| `configure exclusive` | Shared | Taken | Discarded |
| `configure private` | Of the session | Not taken | Discarded |

`configure exclusive` locks the configuration as `configure` does. When the
session ends with `exit` or a disconnect, the shared candidate is the running
configuration again. Entering prints `warning: uncommitted changes will be
discarded on exit`, and an exit that discards changes prints `warning:
discarding uncommitted changes`. `show system status` shows the lock as
`Configuration lock: <owner> (exclusive)`.

`configure private` gives the session a candidate that starts as the running
configuration:

- `set`, `delete`, `insert`, `rename`, `activate`, `deactivate`, `load`,
  `show`, `show | compare` and `commit check` work on the private candidate.
  Other sessions and the management APIs do not see it, and it does not show
  their uncommitted changes.
- `configure private` is refused while the shared candidate has uncommitted
  changes, with `the shared candidate has uncommitted changes`. So is a
  commit from a private session. Commit the shared candidate or roll it back
  first.
- `commit` merges the changes of the session into the running configuration,
  which other commits can have changed since the session read it, checks the
  merged configuration and applies it. The commits of others are kept. When
  the two sets of changes conflict, the commit is refused with the place of
  each conflict; nothing is applied and the private candidate stays as it is.
- `update` brings the private candidate up to date with the commits made
  since. Where it conflicts with them, the change of the session is kept and
  the place is listed. Review the result with `show | compare` and commit.
- `show | compare` shows the changes of the session. When other commits were
  made since, the first line says so.
- `rollback` and `rollback 0` discard the changes of the session. `rollback
  <n>` and `rollback rescue` load a configuration into the private candidate.
  `rollback` does not cancel a pending `commit confirmed` from a private
  session; to return to the last confirmed configuration, run `rollback 1`
  and `commit`.
- `commit confirmed` works as in the other modes, and a `commit` from a
  private session confirms a pending confirmation. When the deadline puts the
  last confirmed configuration back, that counts as a commit made since: the
  session keeps the edits it made after its own commit, and what it committed
  has to be entered again.
- `exit`, `commit and-quit` and a disconnect end the private session and
  discard what was not committed. Private candidates are kept in memory only,
  so a restart of the daemon ends them too.
- Editing a private candidate does not need the configuration lock. A commit
  from a private session is refused with `configuration is locked by <owner>`
  while another session holds it through `configure`, `configure exclusive`
  or a management interface. The private candidate is kept, and the commit
  can be repeated once the lock is released.
- `show system status` prints `Private configuration sessions: <n>`. There
  can be 32 at a time.
- A private candidate belongs to a CLI connection. `arcafwctl configure
  private` starts the shell in that mode, and
  `arcafwctl -c 'configure private; set ...; commit'` runs its commands on one
  connection. The gRPC `Execute` request has no connection to keep the
  candidate for: `configure private` is refused there with `configure private
  requires a CLI session`.

The merge compares three configurations statement by statement: the one the
session started from or last updated to, the private candidate, and the
running configuration.

| Changes of the session and of another commit | Result |
|---|---|
| Different statements, or different entries such as two zones | Both are kept |
| The same change on both sides | Kept once |
| The same statement set to different values | Conflict |
| One side deletes an entry such as a zone or a policy, the other changes it | Conflict at the entry |
| One side deletes an entry, the other leaves it unchanged | Deleted |
| One side reorders or inserts into an ordered list, such as the policies of a zone pair; the other changes entries without moving them | Both are kept |
| Both sides reorder the same list | Conflict |
| Both sides add an entry at the same position of an ordered list, for example at its end | Conflict. `update` places the entries of the session after the committed ones |
| One side reorders a list where the other adds an entry, and no position fits both | Conflict |
| The merged configuration fails the commit check, for example a policy that uses a zone the other commit deleted | The commit fails with the error of the check |

```
arca-fw> configure private
warning: uncommitted changes will be discarded on exit
Entering configuration mode
arca-fw# set system host-name fw-a
arca-fw# set security zones security-zone dmz
arca-fw# commit
error: the private changes conflict with the configuration committed since:
  system host-name: changed here and by another commit
nothing was committed; use update to bring the private candidate up to date, review it and commit again
arca-fw# update
update complete; the private change was kept where another commit changed the same:
  system host-name: changed here and by another commit
arca-fw# commit
commit complete
```

NAT rules that no packet can match together have no order of their own, so
the merge keeps the rule-sets of both sides whatever order they are stored
in; see [NAT](nat.md#how-a-packet-is-translated). Two rule-sets that both
sides add for the same traffic are a conflict, because one of them has to be
evaluated first. A configuration in which the rules of two rule-sets that
match the same traffic alternate can be written only through a management
API. It cannot be merged statement by statement, because the statements do
not keep that order, and a commit from a private session is refused with
`cannot be merged statement by statement`. Commit such a change from
`configure` or `configure exclusive`.

### Editing while a confirmation is pending

After `commit confirmed`, the candidate can be edited as before. The edits are
in the candidate only and are not in operation until the next commit.

- `commit` validates and applies the candidate, with the edits made since the
  confirmed commit, and confirms it. Without an edit it confirms what is
  running.
- Another `commit confirmed [minutes]` applies the candidate and starts the
  time again. The deadline still returns to the last confirmed configuration,
  not to what the first `commit confirmed` applied.
- When a commit fails in the check or in the apply, the running configuration
  and the deadline stay as they are, and the candidate keeps the edits.
- When the deadline passes, or `rollback` without a number cancels the
  confirmation, the last confirmed configuration is put back and the candidate
  becomes that configuration. The uncommitted edits are discarded and are not
  applied.
- `show | compare` lists the edits made since the confirmed commit, under the
  heading `--- running, confirmation pending`. `show | compare rollback 1`
  compares the candidate with the last confirmed configuration.
- Revision 0 is the configuration that `commit confirmed` applied, and the
  confirmed revisions are numbered from 1. `show system commit` shows revision
  0 as `commit confirmed, rollback to revision 1 in <time>`. `rollback 0`
  returns the candidate to the running configuration, and `rollback 1` loads
  the last confirmed one.
- `restore`, and writes through REST and gNMI, replace the committed
  configuration without the candidate. They are refused with `confirmed commit
  pending; confirm or roll back first`.

```
arca-fw# commit confirmed 5
commit confirmed applied; will roll back in 5 minute(s) unless confirmed
arca-fw# set security zones security-zone dmz
arca-fw# show | compare
--- running, confirmation pending
+++ candidate
...
+        security-zone dmz;
...
arca-fw# commit
commit complete
```

The states of a confirmed commit, and where the daemon keeps them:

| State | Meaning | In `state.json` | Shown by |
| --- | --- | --- | --- |
| Last confirmed configuration | The result of the last `commit`. The deadline returns to it | `committed`, and `pending.previous` while a confirmation is pending | `rollback 1` and `show \| compare rollback 1` while a confirmation is pending |
| Running configuration | The configuration in operation. While a confirmation is pending it is what `commit confirmed` applied | `pending.applied` while a confirmation is pending, otherwise `committed` | `show configuration` in operational mode |
| Candidate | The configuration being edited. Not in operation | `candidate` | `show` in configuration mode |
| Deadline | The time at which the last confirmed configuration is put back | `pending.deadline` | `Rollback deadline:` in `show system status` |
| Configuration revision | A number that goes up by one with each confirmed commit; REST returns it as `revision`. It is not the relative number that `rollback <n>` takes. A confirmed commit does not change it until it is confirmed | `index` of the last entry in `revisions` | `Configuration revision:` in `show system status` |

| Event | Running | Last confirmed | Candidate | Deadline | Revision |
| --- | --- | --- | --- | --- | --- |
| `commit confirmed` | Becomes the candidate | Unchanged | Unchanged | Set | Unchanged |
| Edit, `load`, `rollback <n>` | Unchanged | Unchanged | Changes | Unchanged | Unchanged |
| `commit` | Becomes the candidate | Becomes the candidate | Unchanged | Cleared | Next number |
| `commit confirmed` again | Becomes the candidate | Unchanged | Unchanged | Set again | Unchanged |
| A commit that fails | Unchanged | Unchanged | Unchanged | Unchanged | Unchanged |
| Deadline, or `rollback` without a number | Last confirmed | Unchanged | Last confirmed | Cleared | Unchanged |
| Daemon restart before the deadline | Applied again | Unchanged | As stored | Unchanged | Unchanged |
| Daemon restart after the deadline | Last confirmed | Unchanged | Last confirmed | Cleared | Unchanged |

The daemon writes `state.json` with a commit, a confirmed commit and a
rollback, not with each edit. Edits made after that can be lost when the
daemon restarts, with or without a pending confirmation. `show system status`
prints `Candidate: uncommitted changes` when the candidate differs from the
running configuration.

## Legacy shorthand

The following short forms are accepted and produce the same configuration as
the hierarchy above: `set zone <zone>`, `set interface <iface> zone <zone>`,
`set address-book`, `set application`, `set application-set`, `set nat`,
`set ipsec`, `set flow` and
`set policy <from-zone> <to-zone> <name> match ... then <permit|deny>`, with
their `delete` forms. Unlike the hierarchy form, the short `set policy` takes
`match` and `then` in one command. `show configuration | display set` prints
the hierarchy form whichever form was entered. The
[CLI comparison](cli-comparison.md#canonical-syntax-and-legacy-shorthand)
maps the short forms to the hierarchy.

The host name is set with `set system host-name <name>`. The earlier spelling
`set system hostname <name>` is accepted and sets the same item. The display
and `| display set` print `host-name`. The field in saved configuration files
and in the management APIs remains `hostname`.

## Differences from Junos SRX

This list contains the differences that were checked against the
implementation. It is not a complete comparison with Junos.

Configuration:

- Policy actions are `permit` and `deny`. `reject` and `count` do not exist.
- `match` takes `protocol` and `destination-port` directly; an application is
  not required.
- `match application` takes one name. A list such as
  `[ junos-http junos-https ]` is not accepted: define an application set.
- The built-in applications are named `arca-*`, not `junos-*`.
- There are no global policies and no `default-policy` statement. Traffic that
  matches no policy is always denied.
- There are no address books inside a zone. Named addresses and address sets
  live under `security address-book global`.
- `source-nat interface` translates to the numerically lowest IPv4 address of
  the output interface, which is the default primary address of Junos. There
  are no `primary` and `preferred` address statements, and `source-nat off`
  is not supported. See [NAT](nat.md#source-nat-to-the-interface-address).
- `activate` and `deactivate` work for security policies only.
- `groups`, `apply-groups`, `annotate`, `copy` and `wildcard` do not exist.

Commit and candidate:

- `configure` locks the configuration for the session: another session
  cannot edit the shared candidate or commit until the lock is released. On
  Junos, `configure` takes no lock. The uncommitted changes stay in the shared
  candidate on exit, as on Junos.
- `configure exclusive` discards the uncommitted changes on exit without the
  question that Junos asks. While it is held, other sessions cannot edit the
  shared candidate at all; on Junos they can edit and cannot commit.
- When a commit from `configure private` finds a conflict, the private
  candidate is left as it is and `update` brings it up to date. Junos updates
  the private candidate as it refuses the commit.
- `update` keeps the change of the session where it conflicts with a commit
  made since, and lists those places.
- Two private sessions that add an entry at the same position of an ordered
  list, such as the end of the policies of one zone pair, conflict.
- A commit from `configure private` is accepted at any edit level. Junos
  accepts it at the top level only.
- `rollback` without a number in a private session discards the changes of
  the session and does not cancel a pending `commit confirmed`.
- `configure private` needs an interactive CLI connection and is refused
  elsewhere.
- Only `commit` confirms a pending `commit confirmed`. On Junos `commit check`
  confirms it too; here `commit check` validates the candidate and leaves the
  confirmation and its deadline as they are.
- When the deadline of a `commit confirmed` passes, the uncommitted edits in
  the candidate are discarded with it.
- `commit at` does not exist.
- Inside an edit level, `load merge` and `load set` always read the text
  relative to that level. Junos reads it from the top level unless `relative`
  is given; here `relative` is accepted and is the default. To load a
  configuration that starts at the top level, run `top` first.
- `load replace`, `load update` and `load patch` do not exist, and the
  `replace:` tag in the curly-brace format is an error. `inactive:` is
  accepted before security policies only.
- `load` reads a file on the host where `arcafwctl` runs. There are no URLs
  and no files on the device as in Junos.
- A load of a configuration whose secrets are masked keeps the values of
  unchanged statements and fails on the others. Junos shows secrets in an
  encrypted form that can be loaded on another device; here that is done
  with `arcafwctl backup` and `restore`.

Operational commands:

- In configuration mode, `show <path>` is not the candidate at that path:
  `show security policies` and the like are the operational commands there
  too. Use `show configuration <path>`, or `show` inside `edit <path>`.
- `show configuration <path>` takes `| display set` only. `| display json`
  and `| display xml` show the whole configuration and are errors with a
  path. `| display inheritance`, `| display detail` and `| display omit` do
  not exist.
- `show security match-policies` accepts `from-zone`, `to-zone`, `source-ip`,
  `destination-ip`, `source-port`, `destination-port`, `protocol` and
  `dynamic-application` only;
  `global`, `result-count`, `source-identity` and the like are errors.
  `source-port` can be left out and does not change the result, because
  policies do not match on the source port. Only TCP, UDP, ICMP and ICMPv6 are
  evaluated; any other protocol name or number is an error. The output has the
  format of `show security policy-match` and lists every matching policy; it
  is not the policy detail format of SRX.
- `show version` prints the items of arca-firewall; it has no `Model` and
  `Junos` lines as on SRX, and `show version detail` and `brief` do not exist.
- `clear`, `ping`, `show log`, `show chassis` and `request system reboot` do
  not exist. Use the Linux tools on the host.

Logical systems:

- `logical-systems`, `system login class ... logical-system` and
  `system security-profile` were added in release 1.2.0 and are
  Experimental. Their differences from Junos are listed in
  [logical systems](logical-systems.md#differences-from-junos-srx).
- `set system se` is ambiguous between `services` and `security-profile`.
  Release 1.1.0 and earlier completed it to `services`.

Application identification:

- `match dynamic-application`, the `dynamic-application` argument of
  `show security flow session`, `show security match-policies` and
  `show security policy-match`, and
  `show services application-identification statistics applications` and
  `counter` were added after release 1.2.0. They are Experimental and are not
  in a release. Their differences from Junos are listed in
  [application identification](application-identification.md#differences-from-junos-srx).
- `junos-defaults` is reserved. A configuration with an application or an
  application set of this name is refused.

## Verification

The levels are defined in the [feature matrix](feature-matrix.md). The
commands in this table were added in release 1.1.0. From that release on the
gate entry `junos-cli` runs `scripts/junos-cli-live.py` with the packaged
daemon and plugin on Debian 12 and 13, with two workers. In the gate of
release 1.1.0, on the release commit `63c1882`, every step passed on both,
and again in the gate of release 1.2.0, on the release commit `a51e14c`;
the logs are in the `lab-logs.tar.gz` attached to each release. The run
recorded below was made before the entry existed.

| Check | Level | Covers |
| --- | --- | --- |
| `hierarchy_test.go`, `render_path_test.go`, `secret_restore_test.go`, `natorder_test.go`, `hostname_test.go`, `application_any_test.go`, `merge_test.go` (`internal/config`); `container_test.go`, `hostname_test.go` (`internal/schema`) | L1 | The curly-brace format and its round trip, the part of the configuration at a path, masked secrets, the order of NAT rules, `host-name`, `application any`, and the three-way merge of a private candidate |
| `load_hierarchy_test.go`, `show_configuration_path_test.go`, `show_version_test.go`, `match_policies_test.go`, `private_test.go`, `confirmed_edit_test.go` (`internal/daemon`); `complete_test.go` (`internal/cli`); `main_test.go` (`cmd/arcafwctl`) | L1, L2 | The same commands through the daemon with a stand-in data plane: sessions, locks, commit, rollback, the confirmation timer and completion |
| `scripts/junos-cli-live.py`, steps 1 to 4 | L3 | The daemon and a real VPP, in the lab run below and in the gate entry `junos-cli` |

### Lab run of the Junos-style commands

Commit `d19b239`, run on 2027-01-01, level L3. The run is not part of the
release gate. Steps 5 to 7 of the same run are in
[NAT](nat.md#lab-run-of-source-nat-interface).

| Item | Value |
| --- | --- |
| Firewall | One VM, Debian 13.8 (trixie), kernel 6.12.122+deb13-amd64, four vCPUs |
| VPP | v26.10.0-58~g939f95e2d. `scripts/vpp-api-traffic.sh` starts an instance of its own in separate namespaces. Run once with the main thread only and once with two workers |
| Build | On the firewall, from `git archive d19b239`: the plugin with `scripts/build-plugin.sh`, `arca-firewalld` with Go 1.27.5. `show version` reported `Git commit: d19b239e6b92` and the version of VPP and of the loaded plugin |
| Interfaces | AF_PACKET host interfaces `host-edge1` (zone `trust`) and `host-edge2` (zone `untrust`), each on a veth pair to a network namespace |
| Driver | `scripts/junos-cli-live.py` sends the commands over the CLI socket of the daemon, in up to three sessions at a time; the text of a `load` goes in the request. Each UDP check sends one datagram per flow, without retransmission, and counts the datagrams that arrive in the other namespace and the answers |

```bash
sudo env VPP_TEST_JUNOS_CLI=1 VPP_TEST_WORKERS=2 \
  bash scripts/vpp-api-traffic.sh build/arca_fw_plugin.so build/arca-firewalld
```

The results were the same with 0 and with 2 workers.

| Step | Commands | Expected | Measured |
| --- | --- | --- | --- |
| 1 | `show version` | The versions of the daemon, VPP and the plugin | Host name, `arca-firewalld version: 1.0.0`, the commit, and `26.10.0-58~g939f95e2d` for VPP and for the plugin |
| 1 | `show configuration`, `show configuration \| display set`, `show configuration security nat source rule-set out rule r1 then`, `show security match-policies` | The token is masked; the path shows its part only; the flow matches the policy | The token was shown as `********`. The path printed the three lines of `source-nat { interface; }`. The flow matched `trust/untrust/allow` with `permit` |
| 1 | `load override` with the output of `show configuration`; then with the host name changed; `commit` | No change; then one change; the masked token is kept | `show \| compare` printed `No changes.`, then two changed lines, both for `host-name`. After the commit the saved configuration file still held the token |
| 1 | `load merge` with `system { host-name ...; }`, `rollback 0` | The host name changes in the candidate, and the rollback discards the change | `show \| compare` listed `+    host-name junos-merged;`, and `No changes.` after `rollback 0`. The data plane was in sync |
| 2 | Two sessions in `configure private`; each adds a zone and commits | A session does not see the change of the other before it commits, and both zones are committed | `show system status` printed `Private configuration sessions: 2`. The second session did not show the zone of the first. Both zones were in the running configuration. The data plane was in sync |
| 3 | Both sessions set `system host-name`, and both commit | The second commit is refused and changes nothing; `update` and `commit` apply it | `conflict`, `system host-name: changed here and by another commit`, `nothing was committed`. The running host name was that of the first session. `update` printed `update complete; the private change was kept`, and the commit applied the second name |
| 3b | A private `commit` while another session is in `configure`; then `configure exclusive`, one edit, `exit` | The commit is refused under the lock; the exclusive session discards its edit | `configuration is locked by ...`; the commit passed after the other session left. `show system status` showed `(exclusive)`. `exit` printed `discarding uncommitted changes`, and the shared candidate had `No changes.` |
| 4 | `set ... policy allow then deny`, `commit confirmed 1`, then `set system host-name` and a new zone, without a commit | The deny is in force and the two edits are not. At the deadline the permit returns and the edits are discarded | Before: 4 datagrams sent, 4 received, 4 answered. Pending: 4 sent, 0 received; `show \| compare` listed the two edits under `--- running, confirmation pending`; the running configuration had neither. The rollback came 61 seconds after the commit. After it: 4 sent, 4 received, 4 answered; the policy was `permit`; the candidate had `No changes.`; the data plane was in sync |

`NOT_RUN` for these commands:

- The `arcafwctl` binary and an interactive terminal: the script speaks the
  protocol of the CLI socket itself. `arcafwctl` is covered by unit tests
  (L1).
- `show version` while VPP is stopped, and a restart of the daemon while a
  confirmation is pending: unit tests only.
- The same statements through NETCONF, REST, gRPC and the Web UI.
- The installed package with its systemd services, Debian 12, and the
  release gate.
