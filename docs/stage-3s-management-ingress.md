# Stage 3S — management ingress and console rendering

This is a configuration-only change; no database migration. The Stage 3 deployment branch remains at schema 7. The dev integration retains Stage 4's schema and protected listener inventory. A same-origin CSS policy fix allows the embedded stylesheet, while scripts remain limited to self.

## Modes

The root-owned /etc/conflux/conflux.env selects the mode (or -management-mode, -trusted-proxies, -proxy-host CLI flags). Restart after editing.

- local (default): loopback only; plain HTTP health/setup remains possible but authentication requires actual HTTPS.
- direct-https: explicit concrete IP, certificate and key required. Restrict access with firewall.
- trusted-proxy: explicit private/loopback listen IP, individual private/loopback peer addresses (comma separated, /32 or /128 also accepted), and a fixed public DNS hostname on standard HTTPS port 443. TLS at Conflux is optional; if certificate and key are supplied, the proxy must connect using HTTPS and validate the upstream certificate.

Every request in trusted-proxy mode must come from the immediate allowlisted TCP peer and contain exactly one X-Forwarded-Proto: https plus the configured Host. X-Forwarded-Host, if present, must match. Client-supplied forwarding chains are not trusted; rate limiting is shared per proxy peer, not the apparent forwarded IP. Direct connections are forbidden even if they supply forwarded headers. Real backend TLS is not fabricated: an ingress-only request context marks verified external HTTPS for existing authentication, CSRF and HSTS checks. The updater probe remains real loopback-only HTTP on 8444 and has no proxy admission or protected API.

## Nginx Proxy Manager on a separate LXC

Example addresses only: Conflux 192.168.1.50, NPM 192.168.1.51, domain conflux.example.net. Replace all three values.

Before enabling this mode, configure Proxmox/container firewall to allow TCP 8443 only from the actual NPM egress IP, block other sources, and do not expose 8444. Use an isolated/trusted network or upstream authenticated TLS: HTTP between containers carries session cookies, credentials and Vault data in plaintext. IP allowlisting alone is not cryptographic peer authentication against a hostile LAN. Do not expose the management console publicly without an independent access boundary (e.g. VPN or private LAN).

Set the root-owned environment file:

    CONFLUX_MANAGEMENT_MODE=trusted-proxy
    CONFLUX_LISTEN=192.168.1.50:8443
    CONFLUX_TRUSTED_PROXIES=192.168.1.51
    CONFLUX_PROXY_HOST=conflux.example.net

Comment out CONFLUX_TLS_CERT and CONFLUX_TLS_KEY only if deliberately using HTTP for the private upstream hop.

In NPM create a Proxy Host for conflux.example.net, Scheme http, Forward Hostname/IP 192.168.1.50, Forward Port 8443; select a trusted certificate and Force SSL. Restrict access. Ensure the generated nginx configuration overwrites (not appends) X-Forwarded-Proto with the external scheme and sets Host to the public hostname. If X-Forwarded-Host is forwarded, overwrite it with the same public host or remove it. Do not add duplicate proxy_set_header directives if NPM already generates them. Never pass client-provided X-Forwarded-Proto through. For upstream TLS use Scheme https and certificate verification with a trusted CA and matching upstream name.

    systemctl restart conflux
    systemctl status conflux --no-pager
    curl --fail http://127.0.0.1:8444/internal/ready

On NPM, verify the private connection with known values:
    curl -i -H 'Host: conflux.example.net' -H 'X-Forwarded-Proto: https' http://192.168.1.50:8443/healthz

A request without the header must fail; from an untrusted peer it must fail even with forged headers (or be blocked by firewall). Browse https://conflux.example.net; the certificate must validate. On the Overview page verify the rendered sidebar and login/logout; check an unauthenticated API returns 401. The backend is deliberately not a public listener or open proxy.

## Existing Stage 3 deployment

Do not rerun the initial installer against an installed system. Prefer the signed independent updater after provisioning a trusted release-signing key and compatible bundle. For an initial lab installation built from a trusted checkout, the local maintenance path is to build both binaries, stop the daemon with the updater idle and lock held, take coordinated backups of the SQLite state and Vault keys plus environment, install the new binary into a fresh root-owned versioned /opt/conflux/releases directory, atomically switch current, and start. Retain the previous release and configuration for same-schema recovery; never replace the running executable in place. The updater binary is unchanged by 3S. Do not use the Stage 4 dev binary when testing the schema-7 deployment branch.

Tests: unit coverage for ingress configuration, forged/missing headers, fixed host, authenticated cookie/CSRF, stylesheet policy, and real native service mode switch; browser smoke applies the production CSP and verifies computed layout. The actual NPM and Proxmox network remain an operator acceptance test.
