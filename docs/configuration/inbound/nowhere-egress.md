---
icon: material/new-box
---

`nowhere-egress` inbound is the Nowhere 3 exit bridge. It never listens: it
dials a [Nowhere 3 Portal](/configuration/inbound/nowhere/#nowhere-3-nw3) over
QUIC or TLS, registers as one of that Portal's exits, and serves the flows the
Portal opens through the local SingBox router.

A Portal in egress mode (`"egress": true`) keeps one FIFO of registrations. A
QUIC registration returns to the tail after each flow and keeps serving; a TLS
registration carries exactly one flow, so the TLS side keeps a standby pool in
step with demand. A Portal whose pending set is full answers BUSY, and this
inbound retries on a three-second cooldown — it never preempts the exits
already registered. If a registration drops, the next dial picks up a restarted
Portal without operator action.

The QUIC carrier requires the build tag `with_quic`. The TLS carrier (`"net":
"tcp"`) does not.

### Structure

```json
{
  "type": "nowhere-egress",
  "tag": "nw3-egress",

  "server": "portal.example.com",
  "server_port": 2080,
  "password": "0f1e2d3c4b5a69788796a5b4c3d2e1f0",
  "net": "udp",
  "morph": true,
  "cipher": "chacha",
  "grade": "full",
  "insecure": true,

  ... // Dial Fields
  ... // QUIC Fields
}
```

### Fields

#### server

==Required==

The Portal address.

#### server_port

==Required==

The Portal port.

#### password

==Required==

Shared key of the Portal. Nowhere 3 key rule: exactly 32 lowercase hexadecimal
characters (`[0-9a-f]{32}`).

#### net

The carrier used towards the Portal.

| Value | Carrier |
| ----- | ------- |
| omitted | QUIC, the Nowhere 3 egress default |
| `udp` | QUIC |
| `tcp` | TLS over TCP |

It must match a carrier the Portal has enabled. An omitted value stays QUIC, so
existing configurations keep dialing over UDP.

#### morph

Enable the Nowhere 3 Morph keyed transform, sealing the socket below the
carrier (below QUIC, or below TLS). Default: `true` (the Nowhere 3 default; an
explicit value wins).

There is no in-band negotiation: `morph` must match the Portal's setting. The
Nowhere 3 Morph transform uses a different derivation than Nowhere 2, so both
ends must run the same version. When `morph` is enabled, `NOW_MORPH_TCP_PRELUDE`
(for `net: "tcp"`) or `NOW_MORPH_UDP_PRELUDE` (for `net: "udp"`, default
`fade`) is validated for the active carrier at startup.

#### cipher

Nowhere 3.5 Morph cipher: `chacha` (ChaCha20-IETF, the default) or `aes`
(AES-128-CTR). It is validated even when `morph` is off, and it must match the
Portal.

#### grade

Nowhere 3.5 Morph masking grade: `full` (the default) or `core`. It is
validated even when `morph` is off, and it must match the Portal.

#### pin

SHA-256 hex fingerprint of the Portal's leaf certificate. When set it
overrides chain and hostname verification.

#### insecure

Skip Portal certificate verification. Nowhere 3 otherwise verifies against
system roots and the endpoint host name.

#### server_name

DNS name used to verify the Portal's TLS certificate. Defaults to the
endpoint host.

#### quic_congestion_control

QUIC congestion controller used by the Egress sender. Default: `bbr`.

Available values: `bbr`, `bbr_standard`, `bbr2`, `bbr2_variant`, `cubic`, and
`reno`. An unknown value is rejected while constructing the inbound. This
setting does not implement a bandwidth rate limit.

### Dial Fields

See [Dial Fields](/configuration/shared/dial/) for details.

The shared `inet4_bind_address` / `inet6_bind_address` fields bind the source
address per address family for the exit dials toward targets. The Portal
connection itself always uses the system-selected source address.

### QUIC Fields

See [QUIC](/configuration/shared/quic/) for shared QUIC options when present.
The same window, idle timeout, keepalive, stream-limit, packet-size, and PMTU
settings are applied by both the Portal and the Egress.
