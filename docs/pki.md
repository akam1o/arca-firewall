# PKI and certificate management (v0.48)

English | [日本語](pki.ja.md)

arca-firewall configures trusted CA bundles, CRLs and local certificate/key
pairs under `security pki`, validates certificate chains/revocation/expiration,
emits expiration alerts, and reloads management TLS services or reconnects VPNs
after certificate renewal.

## Configuration

```
set security pki ca root certificate /etc/arca/root-ca.pem crl /etc/arca/root.crl warn-days 30
set security pki local web certificate /etc/arca/web.pem private-key /etc/arca/web.key ca root warn-days 30 service web
set security pki local rest certificate /etc/arca/rest.pem private-key /etc/arca/rest.key ca root service rest
set security pki local vpn certificate /etc/arca/vpn.pem private-key /etc/arca/vpn.key ca root service vpn
```

- `ca <name> certificate <file> [crl <file>] [warn-days <n>]` configures a
  trusted CA bundle (PEM certificates; DER fallback) and optional CRL file.
  CRL signatures are verified against the issuing CA and expired CRLs are
  rejected.
- `local <name> certificate <file> private-key <file> [ca <name>] [crl <file>]
  [warn-days <n>] [service <web|rest|vpn|management|auth>]` configures a local
  certificate/key pair. The key must match the certificate. When `ca` is set,
  the leaf certificate chain, validity, CRL signature/expiry and serial
  revocation are validated. `warn-days` defaults to 30.
- `service` binds renewal handling: `web` reloads the Web UI TLS listener,
  `rest` reloads the REST API TLS listener, `management`/`auth` reload all
  management TLS listeners (including mTLS client CA pools), and `vpn`
  reconnects IPsec/VPN profiles.

Use `delete security pki ca|local <name>` to remove entries. `commit check` and
`commit` validate configured PKI files: missing files, mismatched keys,
expired certificates, expired/bad-signature CRLs, revoked certificates and
broken chains fail validation. Configuration round-trips through set/human
rendering, JSON and NETCONF XML.

## Validation and alerts

- Certificate chains are verified with `x509.Verify` against configured roots
  (and intermediates supplied in bundles), rejecting unknown authorities,
  expired/not-yet-valid certificates and invalid usages.
- CRLs are parsed from PEM/DER, signature-checked against the CA, checked for
  `thisUpdate`/`nextUpdate` validity and checked for the leaf serial. Revoked
  certificates are rejected. The mTLS client authentication path uses the same
  validation.
- Expiration checks produce `expiring` alerts within `warn-days` and `expired`
  alerts after `notAfter`; expired certificates are invalid and fail commit
  checks.
- Renewal detection compares file content fingerprints. Replacing a local
  certificate/key or CA/CRL emits a `renewed` alert/event.

## Runtime behavior and status

The daemon polls PKI state (`PollPKI`, every 5 seconds in `arca-firewalld`),
logs alerts and renewal events, and:

- reloads Web UI/REST API TLS certificates and mTLS client CA pools for new
  connections via `ReloadTLS` (existing connections are not dropped);
- reconnects IPsec/VPN profiles after a VPN certificate renewal by reapplying
  IPsec profile configuration (`VPPDataPlane.ReconnectVPN`).

```
arca-fw> show security pki
```

The output lists CAs (subject, expiry, CRL count/next update, validity/errors),
local certificates (subject, issuer, serial, expiry, services, CA, validity,
expired/expiring-soon), alerts, errors and last-check renewal/reload/VPN
reconnect counters.

## Test coverage

- `internal/pki` tests validate CA chains with intermediates, unknown CA
  rejection, expired certificate rejection, revoked serial rejection, expired
  CRL rejection, tampered/wrong-issuer CRL rejection, key-pair mismatch,
  expiration alerts and fingerprint-based renewal.
- `internal/daemon` tests verify `commit check` rejects expired/revoked
  certificates, `show security pki` output, expiring alerts, management TLS
  reload callbacks and VPN reconnect callbacks after renewal.
- `internal/webui` and `internal/restapi` tests verify `ReloadTLS` serves the
  renewed certificate on new connections and keeps the old certificate if
  reload fails.
- `internal/config` and `internal/netconf` tests verify parsing, validation,
  rendering/round-trip and NETCONF XML.

## Limitations

- IPsec/VPP peer certificate chain validation is delegated to the VPP IPsec
  implementation; arca-firewall validates configured local certificate/key
  pairs, CA bundles and CRLs in the control plane.
- Web UI/REST TLS reload affects new TLS handshakes; existing keep-alive
  connections continue until they reconnect.
