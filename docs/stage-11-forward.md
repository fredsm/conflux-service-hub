# Stage 11J–11L — HTTP Forward Proxy and CONNECT

Schema 18 remains unchanged. Core startup must explicitly approve exact,
nonprivileged listener addresses through `CONFLUX_FORWARD_PROXY_BINDS` or
`--forward-proxy-binds`. Default is none. Forward Proxy remains embedded;
there is no root execution, updater, Nginx or firewall change.

* **11J**: HTTPS proxy listener, mandatory enrolled client certificate with
  private client trust, source CIDR allowlist, separate forward Flux and
  exact destination host/port/CIDR allowlist. Ordinary HTTP uses absolute-form
  HTTP/1.1 requests (GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS).
  A client requires scope `flux:<id>/invoke` and an explicit matching policy
  for the HTTP method. No origin-style routing or anonymous access. Proxy
  credentials and hop-by-hop/forwarding headers are not sent to the origin.
* **11K**: CONNECT requires `allow_connect: true`, scope
  `flux:<id>/connect` and policy method `PROXY_CONNECT`. This selector
  is distinct from `TCP_CONNECT` and is not a valid HTTP method.
  Authority-form host:port is required. The proxy opens a numeric TCP
  connection only after checking every DNS answer and protected addresses.
  Success follows authorization and successful upstream connection.
  Bytes inside the tunnel are opaque; destination TLS identity is verified
  by the client, not by CONFLUX. CONNECT can carry any TCP protocol on an
  explicitly approved destination; it does not inspect or enforce TLS.
* **11L**: one request or tunnel per authenticated connection (HTTP/1.1 only),
  bounded headers (32 KiB), body/stream byte budget, connect, idle and
  duration limits, per-Flux session cap (1–64), shared TCP-family Core cap
  (256 active TCP Proxy/Forward Proxy connections). Body streaming does not
  follow redirects, retry requests, use environment proxies or reuse
  upstream sockets. CONNECT uses the Stage 11 TCP half-close relay.
  Live client, policy, pinned revision and actual peer are checked before
  forwarding and every two seconds during an active session; revocation,
  generation retirement and shutdown cancel sockets. Diagnostics are
  aggregate byte totals, connection/admission counts and generic failures.

Ordinary HTTP destinations are plaintext between Core and origin; use
CONNECT for end-to-end HTTPS. No HTTP/2, TLS interception, WebSocket upgrade,
SOCKS, proxy authentication headers or client-selected unrestricted routes.
Use a TLS-capable explicit proxy client that supports client certificates
for the proxy connection. This intentionally does not offer anonymous
browser proxy compatibility via username/password. Native acceptance and
typed network editors follow 11V–11X.
