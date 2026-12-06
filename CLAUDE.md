# Xray-core — Build & Development Guide

## Build System

Pure-Go build (`CGO_ENABLED=0`) managed via `Taskfile.yaml` (`mise` + `go-task`):

| Task | Description |
|------|-------------|
| `task` / `task build` | Pure-Go build for `linux/amd64` (opt-in `GOAMD64=v3` default, override via `GOAMD64=v1`, `-pgo=auto`, outputs `xray`) |
| `task arm64` | Pure-Go build for `linux/arm64` (outputs `xray`) |
| `task build-pure-go` | Alias for `task build` |
| `task pgo` | Generate CPU profile at `main/default.pgo` for `-pgo=auto` builds |
| `task update` / `task update-go` | Update Go module dependencies |

Optional deploy/ops overrides live in untracked `Taskfile.local.yml` (invoke explicitly with `task -t Taskfile.local.yml <task>`; not auto-included by `Taskfile.yaml`).

## Architecture Notes

- **Build mode:** Pure Go (`CGO_ENABLED=0`), static binaries for `linux/amd64` and `linux/arm64`, built with `-pgo=auto` and `-gcflags="all=-l=4"`.
- **Kernel offload:** Linux kTLS (`transport/internet/tls/ktls_linux.go`) via TLS 1.3 `KeyLogWriter` secret capture and minimal sequence reflection.
- **Socket lifecycle:** Bounded TCP handshake concurrency semaphore (`transport/internet/tcp/hub.go`), inbound session caps (`app/proxyman/inbound`), `SIGHUP` stop-and-reload with rollback and 15s close timeout, and `SIGINT`/`SIGTERM` shutdown with 15s drain (`main/run.go`).

## Testing

```bash
CGO_ENABLED=0 go vet ./...
CGO_ENABLED=0 go test ./common/... ./core/... ./proxy/... ./transport/...
```
