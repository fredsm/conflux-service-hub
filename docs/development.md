# Bootstrap development

Go 1.23 or newer is required for the scaffold. Review and pin a supported Go toolchain before production releases.

Run:
```sh
go test ./...
go vet ./...
go run ./cmd/conflux
```
Open http://127.0.0.1:8443/ locally. This port is plain HTTP in bootstrap mode, despite its number. For remote LXC development, use an authorized SSH local port forward; do not expose the bootstrap via a reverse proxy. The sample systemd unit is not an installer: create the non-root conflux account and install the binary at the documented location first. No data-plane listener is opened. The core initializes a local SQLite database at data/conflux.db by default; use -database to select a trusted local path. The systemd unit uses /var/lib/conflux/conflux.db. Initial schema includes migration history and platform settings. Run go mod tidy once to resolve the new SQLite module graph; CI currently publishes the resolved go.mod and go.sum for committing in the next checkpoint.

The stable branch is main; code development is dev. Release packaging and authenticated remote management are subsequent milestones.

Stage 1D–1G: schema 2 adds the Flux registry. GET /management/v1/fluxes returns desired and observed state once authentication and permission enforcement are enabled. The production bootstrap registers no executable capabilities yet; lifecycle tests inject a fake factory. No management mutations are exposed before authentication.

Stage 3A–3C: management is locked pending authentication, with optional loopback HTTPS, a separate readiness endpoint on 8444, schema 4 and local administrator provisioning. See [management foundation](stage-3-management.md).

Stage 3D–3F: HTTPS-only human sessions, user administration, role permissions, persistent audit and schema 5. See [human security](stage-3-human-security.md). The HTTP listener provides health only and a setup page.
