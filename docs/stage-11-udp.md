# Stage 11G–11I — Embedded UDP Relay

Schema 18 is unchanged. UDP Relay is independently opt-in through the trusted
Core process environment or command line, e.g. `CONFLUX_UDP_BINDS=192.168.1.20:19001`.
No default UDP socket, root permission, firewall change, Nginx change, updater
change, or independent worker/ingress execution is introduced.

* **11G:** exact deployment-approved UDP listener, fixed registered UDP endpoint,
  explicit source CIDRs and destination host/port/CIDRs. All DNS answers are
  checked and only numeric, connected UDP sockets are dialed; no caller-selected
  destination, broadcast, multicast, UDP TLS/DTLS, or wildcard listener.
* **11H:** each listener-generation/client-address/client-port owns a separate
  upstream socket and four-packet ingress queue. Datagram boundaries are
  preserved; empty or oversized packets are dropped. Configured session count
  (1–64), duration, idle timeout and cumulative bidirectional byte limit are
  enforced. Each Core has at most 256 simultaneous UDP sessions.
* **11I:** source filtering before allocation, aggregate listener ingress rate
  capped at 10,000 packets/second, configured per-session packet rate per
  direction, and at most 64 new sessions per listener per second (or its lower
  session limit). Fixed one-second accounting windows permit boundary bursts.
  Responses are limited to one packet per successfully forwarded request and
  four times cumulative request bytes. Unsolicited, excessive, or oversized
  responses are dropped. These conservative limits may exclude protocols
  requiring multiple responses or larger amplification ratios.
  The exact desired revision and resource generation are verified on new
  sessions and periodically (two-second check interval, up to three seconds
  for the registry check); generation changes retire the socket and cancel
  all sessions. Diagnostics report aggregate packet/byte/drop/session counts,
  never payloads or individual client addresses.

Use only trusted routed source networks. Source CIDRs are not cryptographic
identity and UDP source spoofing is possible; enforce ingress anti-spoofing at
the host/network boundary. Public open UDP relay operation is not recommended.
Further network abuse prevention and detailed diagnostics follow 11S–11U.
Forward Proxy and CONNECT follow 11J–11L; typed editors and native deployment
acceptance follow 11V–11X.
