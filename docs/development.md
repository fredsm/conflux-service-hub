# Bootstrap development

Go 1.23 or newer is required for the initial dependency-free scaffold. Review and pin a supported Go toolchain before production releases.

Run:
```sh
go test ./...
go vet ./...
go run ./cmd/conflux
```
Open http://127.0.0.1:8443/ locally. This port is plain HTTP in bootstrap mode, despite its number. For remote LXC development, use an authorized SSH local port forward; do not expose the bootstrap via a reverse proxy. The sample systemd unit is not an installer: create the non-root conflux account and install the binary at the documented location first. No data-plane listener is opened. No database is initialized yet.

The stable branch is main; code development is dev. Release packaging and authenticated remote management are subsequent milestones.
