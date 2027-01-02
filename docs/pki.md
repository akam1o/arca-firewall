# PKI and certificate management

English | [日本語](pki.ja.md)

`security pki` names CA files, CRL files and local certificate and key files so
that arca-firewall can validate them at commit time, warn before they expire,
and react when a file is replaced. It does not install a certificate into a
service: each service keeps reading the files named in its own configuration.
For a renewal action to have an effect, the PKI entry must name the same files
that the service uses.

This feature is Experimental (L2): TLS reload and VPN re-creation have not been
tested with real peers. See the [feature matrix](feature-matrix.md).

## Configuration

```
set security pki ca root certificate /etc/arca-firewall/pki/root-ca.pem crl /etc/arca-firewall/pki/root.crl warn-days 30
set security pki local web certificate /etc/arca-firewall/web-tls.crt private-key /etc/arca-firewall/web-tls.key ca root warn-days 30 service web service rest
set security pki local vpn certificate /etc/arca-firewall/pki/vpn.pem private-key /etc/arca-firewall/ipsec/local.key ca root service vpn
```

`ca <name>`:

| Keyword | Default | Meaning |
| --- | --- | --- |
| `certificate` | (required) | File with one or more CA certificates (PEM, or a single DER certificate) |
| `crl` | none | CRL file (PEM or DER) |
| `warn-days` | `30` | Days before expiry at which an `expiring` alert starts (0–3650; `0` means the default) |

`local <name>`:

| Keyword | Default | Meaning |
| --- | --- | --- |
| `certificate` | (required) | Certificate file; the first certificate is the leaf |
| `private-key` (alias `key`) | (required) | Private key file matching the certificate |
| `ca` | none | Name of a configured `ca` to verify the certificate against |
| `crl` | none | CRL file used for this certificate instead of the CA's CRL |
| `warn-days` | `30` | As above |
| `service` | `management` | Renewal action: `web`, `rest`, `vpn`, `management` or `auth`; may be repeated |

File paths must be absolute and must not contain whitespace. Remove an entry
with `delete security pki ca <name>` or `delete security pki local <name>`. The
configuration is also available in JSON and NETCONF XML.

## Validation

`commit check` and `commit` read every configured file and fail with
`pki validation failed: ...` when:

- a CA, certificate, key or CRL file is missing or cannot be parsed;
- a local private key does not match its certificate;
- a local certificate has expired or is not yet valid;
- a local certificate with `ca` set does not chain to that CA, or its serial
  number is listed in the CRL;
- a CRL has a bad signature, a `thisUpdate` in the future or a `nextUpdate` in
  the past.

Details that matter when preparing the files:

- Every certificate in a CA file is a trust anchor. Intermediate certificates
  in the local certificate file are not used to build the chain, so an
  intermediate CA must be placed in the CA file.
- A CA's `crl` must be signed by the first certificate in the CA file.
- Without `ca`, a local certificate is checked for a matching key and for its
  validity period only. A local `crl` is ignored unless `ca` is set.
- The CRL check covers the serial number of the local certificate only.
- An expired CA certificate raises an `expired` alert but does not fail the
  commit on its own. A local certificate that chains to it fails.

## Expiry alerts

Every 5 seconds the daemon re-reads the files of the committed configuration
and writes one log line per alert, `pki <kind>: <name>: <message>`:

| Kind | Meaning |
| --- | --- |
| `expiring` | The certificate expires within `warn-days` |
| `expired` | The certificate is past `notAfter` or before `notBefore` |
| `invalid` | Any other validation error listed above |
| `renewed` | A local certificate or key file changed and the new pair is valid |

An alert is logged again on every check for as long as its condition holds.
For a CA, the expiry shown and checked is that of the first certificate in the
file.

## Renewal handling

A renewal is detected when the content of a local certificate or key file, or
of a CA certificate or CRL file, differs from the previous check and the entry
is valid. Nothing happens while the new files are invalid. The first check
after the daemon starts only records the files.

| Changed entry | Action |
| --- | --- |
| `local` with `service web` | Reload the Web UI TLS configuration |
| `local` with `service rest` | Reload the REST API TLS configuration |
| `local` with `service management` or `auth`, or no `service` | Reload both Web UI and REST API |
| `local` with `service vpn` | Re-create all IKEv2/IPsec profiles |
| `ca` (certificate or CRL) | Reload both Web UI and REST API |

- **Web UI and REST API.** The listeners read the certificate and key given to
  the daemon with `--web-tls-cert`, `--web-tls-key`, `--rest-tls-cert` and
  `--rest-tls-key`. The packaged service sets all of them to
  `/etc/arca-firewall/web-tls.crt` and `/etc/arca-firewall/web-tls.key`; override
  them with `ARCA_WEB_TLS_CERT`, `ARCA_WEB_TLS_KEY`, `ARCA_REST_TLS_CERT` and
  `ARCA_REST_TLS_KEY` in `/etc/arca-firewall/web.env`. A reload reads these
  files again, together with the mTLS client CA file. New TLS handshakes use
  the new certificate and existing connections continue. If the reload fails,
  the listener keeps the previous certificate.
- **mTLS client authentication** is configured with
  `set system auth mtls ca <file> [crl <file>]`, not with `security pki ca`.
  Each client certificate is verified against those files as they are at that
  moment, with the same chain and CRL rules as above. The list of acceptable
  CAs offered in the TLS handshake is refreshed only by a reload, so add a
  `security pki ca` entry for the same file if it can change.
- **VPN.** Every configured IKEv2/IPsec profile is deleted and created again in
  VPP, which reads the local key and peer certificate files named in the IPsec
  configuration again. Established tunnels drop and renegotiate. Profiles that
  use a pre-shared key are re-created as well. WireGuard is not affected. See
  [ipsec.md](ipsec.md).
- gRPC, gNMI and NETCONF are not reloaded.

## Status

```
arca-fw> show security pki
```

The command validates the files again and prints `PKI: disabled` when nothing
is configured. Otherwise it prints:

- one line per CA: subject, expiry, days remaining, number of CRLs, the
  earliest CRL `nextUpdate`, `valid=` and any error;
- one line per local certificate: subject, issuer, serial, expiry, days
  remaining, services, CA, `valid=`, `expired=true` or `expiring-soon=true`,
  and any error;
- the current alerts and errors;
- `last-check:` with the time of the last periodic check, the number of
  entries renewed in that check, and the total reloads and VPN re-creations
  since the daemon started;
- `reload-error:` and `vpn-error:` with the most recent failure. These lines
  stay until the daemon restarts.

`renewed` alerts appear in the log only, not in this output.

## Limitations

- `security pki` validates and watches files. It does not generate keys, issue
  or request certificates, or distribute them to services.
- There is no OCSP and no automatic CRL download.
- The peer certificate chain of an IKEv2 peer is not validated by
  arca-firewall. IPsec certificate authentication uses one local private key
  and one configured peer certificate per profile.
- A change is noticed within about 5 seconds. Replace certificate and key
  together; while they do not match, the entry is invalid and no action runs.
- A VPN renewal interrupts every IPsec tunnel, not only those that use the
  renewed files.
