# Application identification

English | [日本語](application-identification.ja.md)

arca-firewall identifies the application of a flow from its first bytes, and
a security policy can match on it with `match dynamic-application`. The
syntax follows the unified policies of Junos SRX.

Application identification is Experimental. It was added in release 1.3.0.
In the gate of that release the `application-identification` lab entry
passed on Debian 12 and 13, and parts of the verification are still open. What was run and what is open is
listed under [Verification](#verification), and the support status is in the
[feature support matrix](feature-matrix.md).

## Applications

The firewall knows seven applications. The names are those of Junos.

| Application | Identified as | Default ports |
| --- | --- | --- |
| `junos:HTTP` | TCP. The client starts with a request of the method `GET`, `POST`, `HEAD`, `PUT`, `DELETE`, `OPTIONS`, `PATCH`, `CONNECT` or `TRACE` | tcp 80, 3128, 8000, 8080 |
| `junos:SSL` | TCP. The client starts with a TLS ClientHello | tcp 443 |
| `junos:SSH` | TCP. The client or the server starts with `SSH-1.` or `SSH-2.` | tcp 22 |
| `junos:DNS` | UDP: the first datagram is a standard query with one question. TCP: the client starts with such a query behind its length | udp 53, tcp 53 |
| `junos:QUIC` | UDP. The first datagram has 1,200 bytes or more and the long header of QUIC version 1 or 2 | udp 443 |
| `junos:NTP` | UDP. The first datagram is an NTP packet of version 1 to 4 in client or symmetric active mode | udp 123 |
| `junos:UNKNOWN` | Everything else, and every protocol other than TCP and UDP | None |

- The port takes no part in the identification: an HTTP request to port 8081
  is `junos:HTTP`. The default ports are what `application junos-defaults`
  matches (below).
- The firewall reads the bytes as they are. HTTP inside TLS is `junos:SSL`,
  and nothing is decrypted.
- There are no application groups, no custom signatures and no signature
  package to download.

## Policies

```
set security policies from-zone trust to-zone untrust policy web match dynamic-application [ junos:HTTP junos:SSL ]
set security policies from-zone trust to-zone untrust policy web then permit
set security policies from-zone trust to-zone untrust policy nossh match application any
set security policies from-zone trust to-zone untrust policy nossh match dynamic-application junos:SSH
set security policies from-zone trust to-zone untrust policy nossh then deny
set security policies from-zone trust to-zone untrust policy names match dynamic-application [ junos:DNS junos:NTP ]
set security policies from-zone trust to-zone untrust policy names then permit
```

`edit security policies from-zone trust to-zone untrust policy web` and
`set match dynamic-application [ junos:HTTP junos:SSL ]` give the same
candidate configuration. `show`, `show | display set`, `load`, `delete`,
`deactivate`, `insert` and `rename` work as for every other policy, and so do
the candidate, the configuration lock, `commit`, `commit confirmed` and
`rollback`. The configuration is shown as it was entered:

```
policy web {
    match {
        dynamic-application [junos:HTTP junos:SSL];
    }
    then {
        permit;
    }
}
policy nossh {
    match {
        application any dynamic-application junos:SSH;
    }
    then {
        deny;
    }
}
```

```
set security policies from-zone trust to-zone untrust policy web match dynamic-application [junos:HTTP junos:SSL]
set security policies from-zone trust to-zone untrust policy nossh match application any dynamic-application junos:SSH
```

`match dynamic-application` takes one of the following. Setting it again
replaces the value, and `delete ... match dynamic-application` removes it.

| Value | The policy matches |
| --- | --- |
| One application, or a list in brackets | A flow identified as one of them |
| `any` | Every flow, whatever it is identified as. The flow is still identified, and its session shows the application |
| `none` | The policy does not depend on the application. This is the same as leaving the statement out |

A policy that names applications and has no `match application` gets one by
itself, as on Junos. It is not written into the configuration.

| `dynamic-application` | Implied `application` |
| --- | --- |
| One or more applications | `junos-defaults`: the default ports of the named applications, in the table above |
| `any` | `any` |

- `web` above matches HTTP on the TCP ports 80, 3128, 8000 and 8080 and TLS
  on port 443. HTTP on port 8081 and TLS on port 8443 do not match it.
- `match application any` makes the policy match the application on every
  port, as `nossh` does. `match application <name>` or an application set
  limits it to those protocols and ports.
- `match application junos-defaults` can be entered, and is then shown. It
  needs `dynamic-application`. `junos-defaults` cannot be the name of an
  application or an application set.
- Source and destination addresses are matched as in every policy.

The following are refused at `commit check` and `commit`:

| Configuration | Message |
| --- | --- |
| An application the firewall does not know | `unsupported dynamic-application "junos:FACEBOOK" (want any, none or one of junos:DNS, junos:HTTP, junos:NTP, junos:QUIC, junos:SSH, junos:SSL, junos:UNKNOWN; application groups and custom signatures are not supported)` |
| `any` in a list | `dynamic-application any cannot be combined with another application` |
| An application twice in a list | `dynamic-application junos:HTTP is listed twice` |
| `match protocol` or `match destination-port` in the same policy | `dynamic-application cannot be combined with protocol/destination-port; use match application` |
| `then permit inspect` in the same policy | `dynamic-application cannot be combined with then permit inspect: the application is known only after the first packets have been forwarded` |
| `then permit inspect` in a later policy of the zone pair | `then permit inspect cannot follow policy "web", which matches on dynamic-application; move the inspecting policy before it` |
| `junos:UNKNOWN` without `match application` | `junos:UNKNOWN has no default ports, so application junos-defaults matches nothing; add match application any` |
| A policy to zone `local` | `dynamic-application is not supported towards local: traffic to the firewall itself is not identified` |
| `application junos-defaults` without `dynamic-application` | `application junos-defaults requires dynamic-application` |

## How a flow is identified

Identification runs only for a flow that a policy with `dynamic-application`
could match. A zone pair without such a policy, and a flow that an earlier
policy without `dynamic-application` matches, are handled as before, and the
session has no application.

For the first packet of a flow the firewall collects the candidates: the
policies of the zone pair, in order, that match its addresses, protocol and
port and name an application the protocol can be identified as. The list ends
at the first matching policy that names no application.

| First packet | What happens |
| --- | --- |
| A policy that names no application matches before any candidate | That policy decides, and the flow is not identified |
| UDP | The datagram is identified at once. The first policy in order that accepts the application decides; without one, the datagram is dropped by the default policy |
| A protocol other than TCP and UDP | It is `junos:UNKNOWN`, and is decided like UDP |
| TCP, and no candidate permits | The SYN is dropped and counted for the first candidate |
| TCP, and at least one candidate permits | The flow is forwarded while it is identified, under `pre-id-default-policy` |

A TCP flow that is being identified is forwarded in both directions, so that
the handshake completes and the first data arrives. The firewall reads up to
16 bytes of each direction, placed by their TCP sequence numbers, and decides
as soon as only one answer is left. When the application is known, the first
policy in order that accepts it decides:

- **Permit**: the session takes that policy from then on. The policy counts
  one hit, and the session start is logged with the policy and the
  application.
- **Deny, or no policy**: the packet that identified the flow is dropped and
  the session is removed. The packets that follow find no session and are
  dropped. No reset is sent; the hosts see a connection that opened and then
  stops. `show services application-identification counter` counts these
  sessions.

While a TCP flow is being identified:

- It must have started with a SYN without ACK, FIN or RST. A TCP packet
  that has no session and is not such a SYN is dropped
  (`tcp-packets-without-syn-dropped`). A flow that is under way when the
  policy is committed is therefore not picked up.
- Data that does not follow what the firewall holds is dropped: data beyond
  a gap, a second copy of bytes that differs from the first, and a new SYN
  after data (`out-of-order-data-dropped`). A retransmission with the same
  bytes passes. A new SYN may replace an attempt that has carried no data.
- IP fragments are dropped (`fragments-dropped`). This also holds for the
  first datagram of a UDP flow.
- A reset passes.
- The session counts against the session limit and uses the timeouts of
  `security flow timeout`. A connection that opens and sends nothing stays in
  this state until it times out.

A commit changes what is decided later, and does not decide again for what
is already decided:

- A flow that is identified after a commit is decided by the policies of
  that commit.
- A session that was identified keeps its policy while the policy stays in
  the configuration. A deny inserted above it does not close the session.
- Removing a policy closes its sessions, as for every policy.

## Show commands

`show security flow session` has the column `APPLICATION` when a session has
an application. A session that is being identified is listed under
`pre-id-default-policy` with `junos:UNKNOWN`, and a session that was not
identified has `-`.

```
SOURCE               DESTINATION        TRANSLATED SOURCE    TRANSLATED DESTINATION  PROTOCOL  RULE                   APPLICATION    EXPIRES  PACKETS  BYTES  REASON
192.0.1.2:50030      192.0.2.2:80       192.0.1.2:50030      192.0.2.2:80            tcp       trust/untrust/web      junos:HTTP     3600s    9        688    first-match (2 rules matched: trust/untrust/web, trust/untrust/all)
2001:db8:1::2:35462  2001:db8:2::2:443  2001:db8:1::2:35462  2001:db8:2::2:443       tcp       pre-id-default-policy  junos:UNKNOWN  3600s    3        246    application not identified yet
```

`show security flow session dynamic-application <application>` lists the
sessions of one application. `junos:UNKNOWN` also lists the sessions that
are being identified.

`show services application-identification statistics applications` counts
the sessions identified as each application since VPP started:

```
APPLICATION    SESSIONS
junos:UNKNOWN  9
junos:HTTP     26
junos:SSL      11
junos:SSH      6
junos:DNS      9
junos:QUIC     2
junos:NTP      6
```

`show services application-identification counter`:

```
Application identification counters:
  sessions-being-identified: 1
  sessions-closed-by-policy-after-identification: 14
  tcp-packets-without-syn-dropped: 85
  out-of-order-data-dropped: 6
  fragments-dropped: 6
```

| Counter | Counts |
| --- | --- |
| `sessions-being-identified` | TCP sessions forwarded under `pre-id-default-policy` now |
| `sessions-closed-by-policy-after-identification` | Sessions removed because the policy of their application denies, or no policy accepts it |
| `tcp-packets-without-syn-dropped` | TCP packets without a session that were not a plain SYN, where a policy with `dynamic-application` could match |
| `out-of-order-data-dropped` | Packets of a session being identified whose data did not follow what was held |
| `fragments-dropped` | Fragments of a flow that was not identified yet |

`show security policy-match` and `show security match-policies` take
`dynamic-application <application>` as an argument. With it they answer for
a flow that was identified as that application:

```
arca-fw> show security match-policies from-zone trust to-zone untrust source-ip 192.0.1.2 destination-ip 192.0.2.2 source-port 40000 destination-port 443 protocol tcp dynamic-application junos:SSL
Flow: from-zone trust to-zone untrust protocol tcp source 192.0.1.2 destination 192.0.2.2 destination-port 443 dynamic-application junos:SSL
Action: permit
Applied rule: trust/untrust/web
Reason: first-match: rule #1 in trust->untrust matched first; source any; destination any; application junos-defaults (tcp/443); dynamic-application junos:SSL
Matching rules:
 * 1. trust/untrust/web (permit): source any; destination any; application junos-defaults (tcp/443); dynamic-application junos:SSL
```

Without it they answer for the first packet, and say how each application
would be decided:

```
arca-fw> show security match-policies from-zone trust to-zone untrust source-ip 192.0.1.2 destination-ip 192.0.2.2 source-port 40000 destination-port 443 protocol tcp
Flow: from-zone trust to-zone untrust protocol tcp source 192.0.1.2 destination 192.0.2.2 destination-port 443
Action: permit
Applied rule: pre-id-default-policy
Reason: pre-id-default-policy: forwarded until the application is identified, then junos:UNKNOWN, junos:HTTP, junos:DNS: deny by default; junos:SSL: permit by trust/untrust/web; junos:SSH: deny by trust/untrust/nossh
Note: this is the decision before the application is known. Add dynamic-application <application> for the decision once the flow is identified.
Matching rules:
 * 1. trust/untrust/web (permit): source any; destination any; application junos-defaults (tcp/443); dynamic-application junos:SSL
   2. trust/untrust/nossh (deny): source any; destination any; application any (any); dynamic-application junos:SSH
```

For UDP the action without the argument is `undecided`, because the first
datagram decides, and `Reason` has the decision for each application:
`decided by the application of the first packet: junos:UNKNOWN, junos:QUIC, junos:NTP: deny by default; junos:DNS: permit by trust/untrust/names`.
A TCP flow whose candidates all deny shows `deny` with
`no policy that may apply permits (trust/untrust/nossh), so the flow is dropped without identifying it`.

The other places that show a session or a policy:

- `show system events` has the column `APPLICATION` when an event has one.
- The daemon log ends a `session start` and a `session close` line with
  `application=<name>` for a session under a policy with
  `dynamic-application`:
  `session close rule=trust/untrust/web proto=tcp source=192.0.1.2:50030 destination=192.0.2.2:80 reason=tcp-close application=junos:HTTP`.
  The start line is written when the flow is identified. A flow that is
  refused at identification has no start line.
- `show security policies detail` shows the statement with the implied
  application, for example
  `Match: application junos-defaults dynamic-application [junos:HTTP junos:SSL]`.
  The hits of a policy are the sum over the rules the plugin holds for it: a
  policy with `junos-defaults` is one rule for each default protocol and
  port.
- `show security policies diagnostics` takes the applications into account:
  an earlier policy shadows a later one only when it also covers its
  applications.

The counters of `show services application-identification` are those of the
firewall. In a [logical system](logical-systems.md), `dynamic-application`
can be used in the policies, and a user of the logical system sees the
application in the sessions of the system; the two `show services` commands
are refused for that user, because the counters are not kept for each system.

## Regression tests and the management interfaces

A policy regression test can name the application:

```
set security regression-test web-tls from-zone trust to-zone untrust protocol tcp source 192.0.1.2 destination 192.0.2.2 destination-port 443 dynamic-application junos:SSL expect permit
```

With `dynamic-application` the test stands for a flow identified as that
application. Without it the test stands for the flow before it is
identified. An application that the protocol cannot be is refused, for
example `a udp flow is not identified as junos:SSH`. The commit impact
analysis uses the same evaluation.

| Interface | Field |
| --- | --- |
| Saved configuration, REST | `dynamic_applications` of a policy, a list; `dynamic_application` of a regression test |
| NETCONF | `<dynamic-application>` elements of a policy; the attribute `dynamic-application` of a policy test |
| Terraform provider | `dynamic_applications` of `arca_firewall_policy`, a list |
| Web UI | The sessions show the application |
| Plugin Binary API | `application` in the session messages: the number of the application, 0 for none, 255 while the session is being identified. The API version is 2.5.0 |

The daemon and the plugin have to be of the same build.

## HA

- A node that does not hold the lease forwards nothing and identifies
  nothing.
- A session is synchronized to the standby once it is identified, with its
  application and its policy. A session that is being identified is not
  synchronized.
- After a switchover the new active node forwards the synchronized sessions
  under their policies. A connection that was being identified on the old
  active node has no session there: its next packet is not a SYN and is
  dropped, and the client has to connect again.

## Limitations

- Seven applications, identified from the first 16 bytes of each direction.
  An application that needs more, or that speaks inside TLS, is
  `junos:UNKNOWN` or `junos:SSL`.
- A TCP flow is forwarded until it is identified, so the handshake and the
  first data of a connection that is then denied reach the server. A policy
  with `dynamic-application` does not keep a port closed; a deny policy
  without it, placed before, does.
- A TCP flow whose server speaks first with anything but SSH is
  `junos:UNKNOWN`. A TCP connection that sends no data is never identified.
- `dynamic-application` cannot be combined with `then permit inspect`
  (Suricata), in the same policy or in a later one of the zone pair.
- Traffic to the firewall itself (zone `local`) is not identified.
- A session closed after identification gets no reset.
- The statistics and the counters are those of the firewall, not of a
  logical system, and start at 0 when VPP starts.
- Release 1.2.0 and earlier do not know `dynamic-application` and ignore it
  in a stored configuration: a policy without `match application` then
  matches every protocol and port. Delete the policies that use
  `dynamic-application` before a downgrade; see
  [Upgrading from 1.2.0](operations.md#upgrading-from-120).

### Differences from Junos SRX

- Junos identifies several thousand applications from a signature package,
  with application groups, custom signatures and nested applications.
  arca-firewall has the seven applications above and no
  `services application-identification` configuration.
- Junos reads as many packets as a signature needs and can change the
  application of a session later. arca-firewall decides once, from 16 bytes
  of each direction.
- There is no application system cache: every flow is identified by itself.
- `pre-id-default-policy` cannot be configured (`set security policies
  pre-id-default-policy` does not exist). It is a name in the output.
- A flow that a policy denies after identification is dropped without a
  reset and without `then reject` profiles or a redirect.
- `dynamic-application` cannot be combined with `then permit inspect`;
  Junos can combine it with IDP and other services.
- A TCP flow has to start with a SYN to be identified.
- `show services application-identification` has the two commands above.
  `statistics applications` shows sessions only, without bytes, and the
  names of the counters are those of arca-firewall. `application-system-cache`,
  `status` and `version` do not exist.
- `show security match-policies` without `dynamic-application` answers for
  the first packet and lists the decision for each application.

## Verification

| Check | Level | Covers |
| --- | --- | --- |
| `TestDynamicApplicationTableAgreesWithTheSchema`, `TestDynamicApplicationIsShownAndReadBack`, `TestDynamicApplicationImpliesTheApplication`, `TestDynamicApplicationDecidesOnceTheFlowIsIdentified`, `TestUnidentifiedTCPIsForwardedWhileACandidatePermits`, `TestUnidentifiedTCPIsDroppedWhenNoCandidatePermits`, `TestFirstPacketOfOtherProtocolsIsDecidedByItsApplication`, `TestDynamicApplicationRejections`, `TestDynamicApplicationSetReplacesAndDeleteClears`, `TestDynamicApplicationShadowing`, `TestDynamicApplicationInRegressionTestsAndImpact`, `TestDynamicApplicationInALogicalSystem` (`internal/config`) | L1 | The statement in both display forms and its read-back, the implied application, the decision before and after identification in the model of the configuration, what is refused, shadowing, regression tests and impact |
| `TestDynamicApplicationCompletion` (`internal/cli`), `TestConfigXMLDynamicApplicationRoundTrip` (`internal/netconf`), `TestWebUISessionShowsTheApplication` (`internal/webui`), the schema tests (`internal/schema`), the provider tests (`integrations/terraform-provider-arca-firewall`) | L1 | Completion and `?`, the NETCONF XML, the session in the Web UI, the shared schema, the Terraform field |
| `TestDynamicApplicationRendersTheTenthRuleField`, `TestParseVPPSessionsWithApplication`, `TestParseVPPEventsWithApplication`, `TestSessionDeltaCarriesTheApplication`, `TestBinarySessionApplication`, `TestPolicyHitsAddUpOverItsRules`, `TestParseVPPShowAppID` (`internal/dataplane`) | L2 | The lines written for the plugin, and its sessions, events, deltas and counters as the daemon reads them |
| `TestDynamicApplicationIsCommittedAndApplied`, `TestDynamicApplicationRelativeInputCommitAndRollback`, `TestMatchPoliciesWithDynamicApplication`, `TestSessionsShowTheApplication`, `TestSessionsWithoutAnApplicationKeepTheirTable`, `TestShowServicesApplicationIdentification`, `TestSessionLogCarriesTheApplication`, `TestLogicalSystemAndApplicationIdentification`, `TestWebSnapshotShowsTheApplication`, `TestPacketTraceBeforeIdentification`, `TestRESTPolicyWithDynamicApplication` (`internal/daemon`) | L2 | The commands through the daemon with a stand-in data plane: candidate, commit, rollback, the show commands, the log, a user of a logical system, REST |
| `scripts/application-identification-live.py`, parts A and B, run by `scripts/vpp-api-traffic.sh` with `VPP_TEST_APPID=1`; `TestVPPApplicationLive` (`internal/dataplane`) in step A8; in the release gate as `application-identification` from release 1.3.0 | L3, L4 | The plugin, the daemon, its CLI and packets, in the [lab run](#lab-run) below |
| `scripts/application-identification-live.py`, part H, and `TestVPPApplicationDeltaLive` (`internal/dataplane`), run by `scripts/vpp-api-traffic.sh` with `VPP_TEST_PAIR=1 VPP_TEST_APPID=1`; in the release gate as part of `application-identification` from release 1.3.0 | L3, L4 | The plugins of two VPP instances, the HA managers and packets, in the [run on an HA pair](#run-on-an-ha-pair) below |

- The unit tests of the daemon use a stand-in data plane; the identification
  itself is measured only in the lab run.
- The gate entry `application-identification` of `scripts/release-lab.sh`
  runs the three commands of the lab run. It is in the release gate from
  release 1.3.0; the result is under
  [Run in the gate of release 1.3.0](#run-in-the-gate-of-release-130).

### Lab run

Commit `6991ce6`, run on 2027-01-02, levels L3 and L4. The run is not a
run of the release gate: the plugin and the daemon were built for the run,
not taken from a package.

| Item | Value |
| --- | --- |
| Firewall | One VM, Debian 13.8 (trixie), kernel 6.12.122+deb13-amd64, 4 vCPUs |
| VPP | v26.10.0-58~g939f95e2d. `scripts/vpp-api-traffic.sh` starts an instance of its own in separate namespaces. Run routed and bridged, each with the main thread only and with 1 and 2 workers |
| Build | The files of the commit (`git archive`). The plugin on the firewall with `scripts/build-plugin.sh` against the headers of VPP 26.10; `arca-firewalld`, `arcafwctl` and the test binary of `internal/dataplane` cross-compiled with Go 1.26.0. `show version` reported `arca-firewalld version: dev` |
| Interfaces | AF_PACKET host interfaces `host-edge1` (zone `trust`, 192.0.1.1/24, 2001:db8:1::1/64) and `host-edge2` (zone `untrust`, 192.0.2.1/24, 2001:db8:2::1/64), each on a veth pair to a network namespace. Bridged, the two interfaces are in one bridge domain |
| Driver | `scripts/application-identification-live.py`. Part A loads directives into the plugin and sends frames built by hand between addresses that no host owns, so nothing answers or retransmits them. Part B configures the policies through the CLI of the daemon and runs clients and servers on the TCP stacks of the two namespaces: the HTTP client and server of Python with and without TLS, `sshd` and `ssh-keyscan`, the resolver of the C library against a name server, an SNTP exchange, and a service without a signature. Part B runs routed only |
| Packets | Part A sends one flow at a time and compares, for each step, the frames sent, the frames that arrived on the other link and the counters of the plugin that moved, over IPv4 and over IPv6. In part B the kernels repeat what the firewall drops, so part B checks whether each exchange was answered, which policy and application its session shows, and which counters moved; the number of packets dropped is measured in part A |

```bash
sudo env VPP_TEST_APPID=1 VPP_TEST_WORKERS=2 \
  VPP_TEST_FIREWALLD=bin/arca-firewalld VPP_TEST_ARCAFWCTL=bin/arcafwctl \
  bash scripts/vpp-api-traffic.sh build/arca_fw_plugin.so bin/dataplane.test
sudo env VPP_TEST_APPID=1 VPP_TEST_WORKERS=2 VPP_TEST_BRIDGE=1 VPP_TEST_DAEMON=bin/daemon.test \
  bash scripts/vpp-api-traffic.sh build/arca_fw_plugin.so bin/dataplane.test
```

The results were the same with 0, 1 and 2 workers. Part A sent 290 frames,
routed and bridged: 246 were delivered and 44 were dropped, and in every
step the frames delivered and the counters agreed with the expected value.
Part B made 53 exchanges, routed: 32 were answered, 20 were refused, and one
connection was left open without data. With 4 workers VPP did not start on
the VM of 4 vCPUs (`vlib_thread_init: no available cpus to be used for the
'workers' thread #3`), so that case is `NOT_RUN`.

The counts of the A steps are for IPv4; IPv6 gave the same. "Identified"
means that the plugin listed the session with that application and counted
one hit for the policy.

| Step | Change | Expected | Measured |
| --- | --- | --- | --- |
| A1 | TCP flows: HTTP, TLS on port 443 and on another port, SSH with the client and with the server speaking first, DNS over TCP; SSH where a policy denies it; a protocol without a signature and without a policy | The handshake is forwarded while the session is being identified. The packet with the first data decides: the permitted flows go on, the other two are closed | Each handshake: 3 sent, 3 delivered, session `pending`. The six permitted flows: 4 of 4 delivered, identified as `junos:HTTP`, `junos:SSL`, `junos:SSL`, `junos:SSH`, `junos:SSH` and `junos:DNS`. The two others: 0 of 3 delivered, closed after identification +1 each, session removed |
| A2 | A request in pieces; a second copy of bytes that differs; data beyond a gap; another SYN after data and before data; a reset before identification | Pieces in order and the reset pass. What does not follow the bytes held is dropped and does not change the result | In pieces: 6 of 6, then 2 of 2, `junos:HTTP`. Differing copy: 6 of 7, `junos:HTTP`. Beyond a gap: 5 of 6, `junos:SSL`. SYN after data: 4 of 5. SYN before data: 6 of 6, `junos:HTTP`. Reset: 5 of 5. Out-of-order drops: 3 |
| A3 | 4 TCP segments without a session that are not a plain SYN | Dropped and counted | 0 of 4 delivered, 4 counted as without SYN |
| A4 | Fragments before identification: of a SYN, of the request, of a UDP datagram | Dropped and counted; the whole request is identified | 0 of 3 fragments delivered, 3 counted. The request: 4 delivered, `junos:HTTP` |
| A5 | UDP: DNS, NTP on port 123 and on another port, QUIC, a datagram without a signature under a policy without an application; QUIC outside the port of its policy; a datagram without a signature and without a policy | The first datagram is identified and delivered; the two without a policy are dropped by the default policy | 3 of 3 for each of the five flows, identified as `junos:DNS`, `junos:NTP`, `junos:NTP`, `junos:QUIC` and `junos:UNKNOWN`. The two others: 0 of 1 each, 2 default drops |
| A6 | A SYN whose candidates all deny; HTTP where a policy without an application comes first | The SYN is dropped at once; the other flow is permitted without being identified | SYN: 0 of 1, 1 hit of the deny policy, no session. HTTP: 5 of 5, session with application `-` |
| A7 | One session identified and two being identified; a deny for the application is inserted above; then the policy is removed | The identified session keeps its policy. A flow identified after the change takes the deny. Removing the policy closes the sessions | Before: 10 of 10. After the insert: 1 of 2, closed after identification +1, 1 hit of the deny. After the removal: 0 of 2, 2 counted as without SYN |
| A8 | Five sessions of every kind; the Binary API is asked for them | The Binary API and the CLI of the plugin agree | 12 of 12 delivered. `TestVPPApplicationLive`: 5 sessions, 1 being identified, 1 `junos:DNS`, 1 `junos:HTTP`, 1 `junos:UNKNOWN`, 1 without an application. The events named all 7 applications |
| B1 | `edit ... policy web`, `set match dynamic-application [ junos:HTTP junos:SSL ]`, `set then permit`, `up`, `insert policy web before policy nossh`, `commit` | The policies run in the order `web`, `nossh`, `names`; the configuration loads back; unsupported statements are refused | The plugin held 5 rules for `web`, 1 for `nossh` and 3 for `names`, in this order. The output of `show configuration` and of `show configuration \| display set` loaded back without a change. 5 combinations refused at `commit check` with the messages in the table above. `show security match-policies` answered for the identified and the unidentified flow. Data plane in sync |
| B2 | HTTP on ports 80 and 8080, HTTPS on port 443, a name lookup on port 53, SNTP on port 123; IPv4 and IPv6 | Answered, each under the policy of its application | All 10 answered: `web` as `junos:HTTP` and `junos:SSL`, `names` as `junos:DNS` and `junos:NTP`. Each moved 1 hit and 1 session of its application |
| B3 | `ssh-keyscan` to ports 22 and 8000; TLS on port 3128; HTTP on port 8081; a service without a signature on port 7000; a DNS query to port 5353; ping; IPv4 and IPv6 | No answer | None of the 14 answered. TLS on port 3128 opened and was closed after identification (+1 each). HTTP on port 8081 and the service on port 7000 did not open |
| B4 | A private candidate adds `shell` (SSH to 192.0.2.2, inserted before `nossh`) and `all` (`dynamic-application any`) while another session holds the lock and an HTTP connection is open | The commit waits for the lock. Afterwards `all` permits what was refused, and SSH to the one address is permitted | Under the lock: `configuration is locked by cli-5`, and the running policies unchanged. After the commit: ports 8081, 3128, 7000 and 5353 and ping answered under `all`, over IPv4 and IPv6, ping as `junos:UNKNOWN`. SSH to ports 22 and 8000 answered under `shell` over IPv4, and got no answer over IPv6. The open connection was answered after the commit |
| B4 rollback | `rollback 1` and `commit`, twice | The two policies leave and return; the open connection stays | After the first: port 7000 did not open, IPv4 and IPv6. After the second: answered under `all`. The open connection was answered after both |
| B5 | `commit confirmed 1` of a deny for `junos:HTTP` inserted before `web`, with one connection identified and one open without data; no confirmation | The identified connection goes on. The connection being identified and a new one are closed at their request. At the deadline the deny is gone | The idle connection was listed under `pre-id-default-policy` as `junos:UNKNOWN`; its request got no answer, closed after identification +1. A new HTTP connection: no answer, +1. The identified connection and HTTPS were answered. Rolled back 60 s after the commit; HTTP answered again over IPv4 and IPv6 |
| B6 | The show commands, with one connection identified and one being identified | The CLI shows what the plugin holds | `show security flow session` listed both, and `dynamic-application junos:HTTP` and `junos:UNKNOWN` each listed one. The statistics, the counters and the policy hits shown were those of the plugin. The log had a start line with policy and application for 32 sessions, and none for 6 refused flows |

The gate entry `application-identification` ran once on the same VM with the
binaries of this run, as `scripts/release-lab.sh` runs it: the routed run and
the bridged run with 2 workers and the run on an HA pair, into one log. The
log passed the checks of the entry (`scripts/validation_profiles.py`): the 15
steps of the plugin in both runs, the 7 steps of the daemon and the 5 steps of
the pair; 580 frames sent, 492 delivered and 88 dropped in the two runs of
part A, with the expected frames delivered and dropped for every send; the 53
exchanges of part B by policy and application; the sessions that the Binary
API reported; and the time of the switchover.

The other lab entries of the gate ran once in the same way, with the plugin
of this run and binaries built for the run: `routed`, `bridged`, `writes`,
`ips`, `dhcp`, `ipsec`, `alarms`, `junos-cli` and `logical-systems` with 2
workers, and `ha` without workers. Every log passed the checks of its gate
entry, and none had `SKIP`, `FAIL` or `NOT RUN`. `routed` and `writes` request
the Binary API of the plugin over the API socket with the generated bindings
and compare the answers (L3). These are not gate results.
`plugin-deb-install-api`, `freeze` and `trex-128000` need the package or the
generator VM and were not run (`NOT_RUN`).

`NOT_RUN`:

- The release gate. At the time of this run the entry
  `application-identification` had not run with packages built by CI, and
  not on Debian 12. The later run is under
  [Run in the gate of release 1.3.0](#run-in-the-gate-of-release-130).
- 4 workers. The VM has 4 vCPUs, and VPP does not start with 4 workers on
  it.
- The daemon on a bridged path. Part B runs routed; bridged, the plugin is
  loaded with directives.
- `dynamic-application` together with NAT, with a logical system, with
  screens or with a schedule, with packets. A logical system with
  `dynamic-application` has unit tests only (L1, L2).
- REST, NETCONF, the Web UI and the Terraform provider with
  `dynamic-application`: unit tests only (L1, L2). gNMI was not tested.
- A downgrade to release 1.2.0 with `dynamic-application` in the
  configuration, and an upgrade of an installed package.
- Flows of several workers that are identified at the same moment. Part A
  sends one flow at a time.
- The installed package and its services, physical NICs (L5) and long runs
  (L6).

#### Measurement before and after the change

The plugin changed on the path of every new session, with or without
`dynamic-application`. The plugin of commit `d3f3fa7`, the commit before the
change, and the plugin of this run were measured on the same VM, in the
instance layout of the lab run, routed, over IPv4, with the directives loaded
into the plugin directly, with `scripts/tcp-baseline.go`: one TCP stream for
5 s, then eight loops that open and close connections for 5 s. The cases ran
in turn, five rounds, with 0, 1 and 2 workers, so each value is the median of
five runs with the lowest and highest in parentheses.

- **before**: the plugin of `d3f3fa7`, with one policy that permits TCP port
  5201.
- **plain**: this plugin, with the same policy.
- **above**: this plugin, with the same policy above three policies with
  `dynamic-application`. The traffic is not identified.
- **appid**: this plugin, with a deny for `junos:SSH` above a permit for
  `junos:HTTP`, `junos:SSL` and `junos:UNKNOWN` on TCP port 5201. The traffic
  is identified.

| Workers | Case | Stream, Mbps | Connections per second | Connect time p99, ms |
| --- | --- | --- | --- | --- |
| 0 | before | 2,177 (2,124 to 2,250) | 4,217 (4,200 to 4,231) | 10.30 (9.86 to 10.41) |
| 0 | plain | 2,011 (1,907 to 2,313) | 4,216 (4,204 to 4,235) | 10.11 (9.52 to 10.56) |
| 0 | above | 2,146 (2,086 to 2,417) | 4,240 (4,209 to 4,255) | 10.41 (9.52 to 10.61) |
| 0 | appid | 2,180 (2,089 to 2,389) | 4,220 (4,209 to 4,251) | 9.90 (9.11 to 10.25) |
| 1 | before | 2,151 (2,038 to 2,488) | 4,217 (4,207 to 4,274) | 9.66 (9.58 to 9.74) |
| 1 | plain | 2,167 (2,116 to 2,337) | 4,232 (4,200 to 4,257) | 9.92 (9.60 to 10.70) |
| 1 | above | 2,190 (2,020 to 2,390) | 4,239 (4,223 to 4,268) | 10.00 (9.77 to 10.64) |
| 1 | appid | 2,232 (2,075 to 2,388) | 4,246 (4,222 to 4,269) | 9.59 (9.29 to 9.91) |
| 2 | before | 3,032 (2,956 to 3,617) | 4,171 (4,145 to 4,183) | 10.01 (9.88 to 10.27) |
| 2 | plain | 3,648 (3,469 to 3,776) | 4,157 (4,134 to 4,189) | 10.07 (9.54 to 10.69) |
| 2 | above | 3,598 (2,994 to 3,819) | 4,167 (4,143 to 4,193) | 10.14 (9.65 to 10.61) |
| 2 | appid | 3,920 (3,524 to 4,003) | 4,170 (4,151 to 4,184) | 9.84 (9.84 to 10.56) |

All 60 runs completed, and each run made between 20,678 and 21,384
connections. Compared with the plugin of `d3f3fa7` at the same number of
workers, the median connection rate of the new plugin is between 0.3% lower
and 0.7% higher, and the median p99 connect time between 3.9% lower and 3.5%
higher. The stream rate varies more from run to run than between the cases.
With 2 workers it was between 2,956 and 4,003 Mbps, and with the old plugin
between 2,956 and 3,617 Mbps. Without workers the median of the plain case is
7.6% below that of the old plugin, while the other two cases of the same
plugin are 1.4% below and 0.1% above it, and the ranges overlap. The
measurement shows no cost of the change in the connection rate and in the
connect time, and five runs cannot show a difference in the stream rate that
is smaller than this spread.

In the appid case the stream was identified as `junos:UNKNOWN` at its first
data and counted one hit of the permitting policy. The connections of the
loops carry no data, so they opened and closed while they were being
identified: for them the case measures the sessions under
`pre-id-default-policy`, and not the decision after identification. Between
13 and 44 TCP packets of such a run were dropped as packets without a SYN. In
the other cases the counters of application identification stayed at zero.

Some runs counted packets dropped by the default policy, with both plugins: 0
to 7 in a run of the old plugin and 0 to 15 in a run of the new one. The
counts were highest with 2 workers, where the median of a run was 4 with the
old plugin and 8, 5 and 5 in the three cases of the new one. Which packets
these were was not examined.

The values compare the cases with each other; the VM and the instance layout
differ from those of the gate, so they are not comparable with the thresholds
of the gate. 4 workers, packets per worker, lock wait time, loss under load,
connections that are identified at a high rate, and the effect on commits,
session listing, HA synchronization and IPS verdicts were not measured
(`NOT_RUN`).

### Run on an HA pair

Commit `6991ce6`, run on 2027-01-02 on the VM of the lab run, with the same
plugin, levels L3 and L4. The run is not a run of the release gate.

| Item | Value |
| --- | --- |
| Layout | `scripts/vpp-api-traffic.sh` starts two VPP instances in private namespaces, node a and node b, without workers. Both attach to the same AF_PACKET interfaces `host-edge1` and `host-edge2` and have the same addresses. A node without the lease forwards no packet |
| Configuration | The same directives, loaded into both plugins directly. The daemon is not used |
| Driver | Part H of `scripts/application-identification-live.py`. H1 to H4 export and import the sessions and give the lease through the CLI of the plugin. H3 also sends a delta with `TestVPPApplicationDeltaLive`, which requests the Binary API over the API socket with the generated bindings. H5 starts the witness and two HA managers (`TestPairManagerLive`) |
| Packets | Frames built by hand, IPv4, one flow at a time. The run compares the frames sent and delivered, and which node counted them |

```bash
sudo env VPP_TEST_PAIR=1 VPP_TEST_APPID=1 VPP_TEST_WORKERS=0 \
  VPP_TEST_HA=bin/ha.test VPP_TEST_WITNESS=bin/arcafw-witness \
  bash scripts/vpp-api-traffic.sh build/arca_fw_plugin.so bin/dataplane.test
```

The run sent 56 frames: 52 were delivered and 4 were dropped, as expected.

| Step | Action | Expected | Measured |
| --- | --- | --- | --- |
| H1 | Node a holds the lease. Five flows: HTTP, DNS and a datagram without a signature, a TCP connection without data, and a flow under a policy without an application | Node a forwards them; node b forwards and counts nothing | 12 of 12 delivered through a: 3 identified, 1 being identified, 1 without an application. Counters of b unchanged |
| H2 | Node a exports its sessions and node b imports them, twice | The export has the sessions that are past identification, with their applications, and b holds them once | 4 sessions exported: `junos:HTTP`, `junos:DNS`, `junos:UNKNOWN` and one without an application; the session being identified was not exported. b: 4 sessions after the first and after the second import, and the Binary API reported the same 4 |
| H3 | One more flow on a. A delta for b: add, the same add again, remove; as text and through the Binary API. Meanwhile the connection without data sends its request | b follows each delta, and gets the session that was identified meanwhile | Text: 5, 5 and 4 sessions on b. The connection was identified as `junos:SSL` on a. Binary API: a delta of 2 sessions gave 6 on b, the same add again 6, the remove 5, the add 6. b: 2 `junos:SSL`, 1 `junos:HTTP`, 1 `junos:DNS`, 1 `junos:UNKNOWN`, 1 without an application |
| H4 | One more flow on a that is not synchronized. Both leases end, then node b gets the lease | Nothing is delivered without a lease. Node b forwards the 6 sessions it was given under their applications, drops the data of the connection it was not given, and identifies new flows | No lease: 0 of 1. Established: 7 of 8 delivered through b, 1 counted as without SYN. New flows: 8 of 9; HTTP identified as `junos:HTTP`, SSH closed after identification (+1). Counters of a unchanged |
| H5 | The witness and two HA managers start. Three flows through a, one of them a connection without data that sends its request later; then the manager of a is killed | The managers synchronize the identified sessions, and the third one once it is identified. Node a loses the lease and b is elected. Node b forwards the 3 sessions and identifies a new flow | b after the synchronization: 2 sessions, `junos:HTTP` and `junos:DNS`. After the request: 3, with `junos:SSL`. After the kill: 0 of 1 while both were fenced. Established: 3 of 3 through b. New flow: 4 of 4, `junos:SSL`. From the kill to the election: 4,627 ms |

`NOT_RUN`:

- The release gate, and Debian 12, at the time of this run. The later run
  is under [Run in the gate of release 1.3.0](#run-in-the-gate-of-release-130).
- Two VMs. The two VPP instances share the links inside one VM.
- Several workers. The pair test runs without workers.
- `arca-firewalld` synchronizing the configuration and the sessions. The
  directives are loaded into the plugins directly, and the HA managers are
  those of the test binary.
- IPv6 sessions, sessions with NAT, and a switchover under load.

### Run in the gate of release 1.3.0

Commit `6441ef7`, run on 2027-01-02, levels L3 and L4. `scripts/release-lab.sh`
ran the three commands above one after the other as the gate entry
`application-identification`. The daemon, `arcafwctl` and the plugin are those
of the packages that CI built for this commit and that release 1.3.0
publishes.

| Item | Debian 12 | Debian 13 |
| --- | --- | --- |
| Firewall | One VM, kernel 6.1.0-59-amd64, 4 vCPUs | One VM, kernel 6.12.122+deb13-amd64, 4 vCPUs |
| VPP | v26.10.0-58~g939f95e2d | v26.10.0-58~g939f95e2d |
| Part A, routed, 2 workers | The 15 steps A1 to A7, for IPv4 and for IPv6, and A8 passed. 290 frames sent, 246 delivered, 44 dropped | The 15 steps A1 to A7, for IPv4 and for IPv6, and A8 passed. 290 frames sent, 246 delivered, 44 dropped |
| Part B, routed, 2 workers, the packaged daemon | The 7 steps B1 to B6 and the rollback of B4 passed. Of 53 exchanges 32 were answered, 20 refused and 1 left unidentified | The 7 steps B1 to B6 and the rollback of B4 passed. Of 53 exchanges 32 were answered, 20 refused and 1 left unidentified |
| Part A, bridged, 2 workers | The 15 steps passed. 290 frames sent, 246 delivered, 44 dropped | The 15 steps passed. 290 frames sent, 246 delivered, 44 dropped |
| Part H, HA pair, no workers | The 5 steps H1 to H5 passed. 56 frames sent, 52 delivered, 4 dropped | The 5 steps H1 to H5 passed. 56 frames sent, 52 delivered, 4 dropped |
| H5, from the kill to the election | 4,375 ms | 4,627 ms |

The numbers delivered and dropped are the expected ones. Both logs passed the
checks of the gate entry (`scripts/validation_profiles.py`), which are the
ones listed for the two runs above. The logs are in the `lab-logs.tar.gz`
attached to release 1.3.0.

`NOT_RUN`. This run adds Debian 12 and the installed package to the two runs
above. The other items that they list are still open, among them:

- 4 workers, and flows of several workers that are identified at the same
  moment.
- The daemon on a bridged path.
- `dynamic-application` together with NAT, with a logical system, with
  screens or with a schedule, with packets.
- REST, NETCONF, the Web UI and the Terraform provider with
  `dynamic-application`, with real processes. gNMI was not tested.
- `arca-firewalld` synchronizing the configuration and the sessions to the
  peer, two VMs, several workers on the HA pair, IPv6 sessions, sessions with
  NAT, and a switchover under load.
- An upgrade and a downgrade with `dynamic-application` in the
  configuration. The configuration of the gate entry `freeze` has no
  `dynamic-application`.
- Physical NICs (L5) and long runs (L6). Neither is a release requirement.
