# kTLS & eBPF Architectural Synthesis, Tradeoff Rationales, and Multi-Generation Agent Post-Mortem

**Date:** 2026-12-04  
**Codebase Baselines Audited:**
- Execution branch: `perf` (`7cc797ac`, merged with `upstream/main` `919d0ae8`, Go 1.27, `github.com/xtls/reality@v0.0.0-20261108101329-4bb46b2afd8b`)
- Prior pre-merge audit anchor: `perf` (`a57be53d`) vs `main` (`f781c687`)
- Historical archive anchor: `archive/native-reality-layer1-semantic/FailureModeAnalysis` (`0a45f867`)

**Related Archive Documents (Superseded or Corrected Where Noted):**
- [native-reality-failure-genealogy-2026-03-19.md](native-reality-failure-genealogy-2026-03-19.md)
- [acceleration-pipeline-roi-audit-2026-03-19.md](acceleration-pipeline-roi-audit-2026-03-19.md)
- [gpt-agent-failure-mode-analysis-2026-03-16.md](gpt-agent-failure-mode-analysis-2026-03-16.md)
- [loopback-native-reality-best-practice-2026-03-24.md](loopback-native-reality-best-practice-2026-03-24.md)
- [post-detach-sockmap-latency-plan-2026-03-26.md](post-detach-sockmap-latency-plan-2026-03-26.md)
- [acceleration-status-report-gpt-5.4-xhigh-agent-behavior-analysis-2026-04-01.md](acceleration-status-report-gpt-5.4-xhigh-agent-behavior-analysis-2026-04-01.md)

---

## 1. Purpose & Executive Summary

Over ten months of iteration (`2026-02` through `2026-12`), the `perf` branch accumulated ~19,000 lines of Rust (`rust/xray-rust/` + `rust/xray-ebpf/`) and ~6,000+ lines of Go control/telemetry scaffolding (`DeferredRustConn`, `RustConn`, `kTLSListener`, `kREALITYListener`, `native_policy.go` circuit breakers, `common/pipeline` state machines, eBPF `SK_SKB`/`SK_MSG`/`XDP` loaders, and lock-free `SPSC` rings). Despite that engineering weight, **almost none of that custom native/eBPF stack delivered safe, net-positive acceleration on the actual production deployment**—and several parts introduced subtle censorship-camouflage regressions, protocol bugs, and severe `upstream/main` merge friction (31 file conflicts in `7cc797ac` alone).

This document consolidates the definitive architectural review and interactive design alignment conducted on `2026-12-04`. It establishes:

1. **The True Canonical Production Topology & Governing Priority Order:**
   - **Priority 1 — Camouflage Idempotency (Non-Negotiable Gate):** Zero active-probe or passive wire-level behavioral divergence from `upstream/main` (`XTLS/Xray-core`).
   - **Priority 2 — Maintainability & Merge Hygiene:** Minimal diff surface against `upstream/main`; zero multi-compiler (`Rust nightly` + `bpf-linker` + `Zig` + `CGO`) operational tax unless justified by order-of-magnitude data-plane gains.
   - **Priority 3 — Performance as a Culture:** Maximize genuine Linux kernel data-plane offload (`kTLS` `TCP_ULP="tls"` + `splice(2)` / `MSG_SPLICE_PAGES`) and syscall/record coalescing (`WriteMultiBuffer`) within the bounds of (1) and (2).
2. **The Locked Target Architecture:**
   - **100% Pure-Go (`CGO_ENABLED=0` static binary + PGO `main/default.pgo`) + Linux Kernel (`kTLS` + `splice(2)`).**
   - **Complete retirement of `rust/xray-ebpf/`, `transport/internet/ebpf/`, `rust/xray-rust/`, and `common/native/`** (including `rustls` `RustConn`/`DeferredRustConn`, `kTLSListener`, `kREALITYListener`, `aead.rs`, `mph.rs`, `geodata.rs`, `geoip.rs`, `blake3_ffi.rs`, `vision.rs`, `vmess.rs`, `pipe_spsc`, and `gso_linux.go`).
   - **Single, hardened Go `KeyLogWriter` + `HKDF-Expand-Label` kTLS engine** unifying Go REALITY (`github.com/xtls/reality`, zero-fork `go.mod`) and Go `crypto/tls`, with `KeyLogWriter`-activated `recordCapConn` framing (`rawInput.Len() == 0` guaranteed on pipelined 1-RTT flows), strictly **all-or-nothing (`TLS_RX` + `TLS_TX`)** promotion, `-EIO`/`-EKEYEXPIRED` RFC 8446 §5.1 control-record handling over Go's netpoller, and per-connection `txMu` serialization.
   - **Cross-container `UDS → kTLS TX` zero-copy downlink `splice(2)`** via Go 1.27's `(*net.TCPConn).ReadFrom(&io.LimitedReader{R: *net.UnixConn})` (`spliceFrom` → `poll.Splice` → `tls_sw_sendpage`) for the two-container `VLESS Fallback → XHTTP (h2c)` path.
   - **`WriteMultiBuffer` (`buf.Compact`) coalescing fix under `*stat.CounterConnection`** in `common/buf/io.go` + `(*reality.Conn).WriteMultiBuffer`, collapsing 4-frame (8-buffer) `proxy/vless/multiplex` batches from 8 TLS records + 8 syscalls into 1.
3. **A Forensic Multi-Generation Agent Post-Mortem:** Why seemingly plausible frameworks (`rustls` FFI, eBPF sockmap/XDP, CGO micro-offloads, Layer 2 semantic compensation, partial `TLS_TX`-only kTLS, and in-process `http.Server` handoffs) passed three generations of AI architects and developers (`Claude` / `GPT-5.4-xhigh` / `Gemini 4 Neon` swarm) before being caught.

---

## 2. True Canonical Production Topology (Ground Truth vs. Prior Assumptions)

Earlier archive reports (`2026-03-19` and `2026-04-01`) modeled XHTTP as terminating its own TLS/REALITY on a standalone port and assumed VLESS fallback lived inside a single Xray process or targeted static web content. The **actual production topology** is:

```
Internet (Port 443)
  │
  ▼
[nginx Front Edge]
  ├──► REALITY SNIs (ngx_stream_ssl_preread_module)
  │      └──► Loopback TCP (127.0.0.1 + PROXY protocol v1/v2; NEVER UDS here)
  │             ▼
  │      [Docker Container 1: Xray Ingress (--network=host)]
  │        Listener: VLESS + Go REALITY + Vision + Fallback
  │          ├─ Unauthenticated / Active Probes ──► MirrorConn <-> Dest (native TCP splice)
  │          ├─ VLESS + Vision Direct TCP (cmd=1) ─► Freedom Outbound (downlink TCP splice)
  │          ├─ VLESS + Mux / XUDP / DoQ (cmd=0) ──► Freedom Outbound (userspace TLS + WriteMultiBuffer)
  │          ├─ VLESS + Non-Vision TCP (flow="") ──► Freedom Outbound (Go REALITY full kTLS)
  │          └─ VLESS Fallback (non-VLESS / H2) ───► Go REALITY full kTLS (TLS_RX + TLS_TX)
  │                                                    │
  │                    Shared Unix Domain Socket (UDS, AF_UNIX stream, h2c cleartext)
  │                                                    ▼
  └──► Standalone XHTTP SNIs (nginx TLS termination w/ OpenSSL KTLS + sendfile)
         └──► UDS (h2c cleartext) ───────────────────► [Docker Container 2: Xray XHTTP (--network=host)]
                                                         Listener: XHTTP (splithttp h2c over UDS)
                                                           └─ splitConn demux ──► Freedom Outbound
```

**Operational & Scale Envelope:**
- **Role:** Linux server ingress/egress only. Client devices use stock upstream Xray (`uTLS` browser fingerprints untouched).
- **Scale:** Censorship-evasion deployment serving dozens of concurrent users (<1 Gbps aggregate throughput) with mixed daily traffic (interactive browsing, long-lived HTTP/2 multiplexing, video streaming, bursty XUDP/QUIC/DoQ DNS, and hostile active/passive censor probes).
- **Critical Topology Consequences:**
  1. **Container 1 ↔ Container 2 is an OS process boundary over `AF_UNIX` (`*net.UnixConn`)**: Any single-process in-memory `http.Server` channel handoff is structurally unreachable in production.
  2. **`nginx` terminates all standalone XHTTP TLS**: `kTLSListener` and `kREALITYListener` inside `transport/internet/splithttp/hub.go` receive **zero** production connections.
  3. **`nginx → Container 1 REALITY` MUST stay loopback TCP (`127.0.0.1` + `acceptProxyProtocol: true`), never UDS**: Linux `TCP_ULP="tls"` is `IPPROTO_TCP`-only (`EOPNOTSUPP` on `AF_UNIX`), so switching `nginx → REALITY` to UDS would permanently forfeit outer kTLS on Container 1.

---

## 3. First-Principles Feasibility Audit: Why Excluded Paradigms Fail

### 3.1 Socket-by-Socket Proof Against eBPF (`SK_SKB`, `SK_MSG`, `sockops`, `XDP`)

A recurring temptation across prior sessions was to find *somewhere* in the REALITY or TLS-free `Fallback → XHTTP (h2c)` pipeline where eBPF `SOCKMAP`/`SOCKHASH` (`SK_SKB` / `SK_MSG`) or `XDP` could accelerate forwarding. Tracing all four physical file descriptors on the fallback chain disproves every candidate pair at the Linux kernel level:

```
Internet ──► FD #1 (Container 1 REALITY Client TCP)
               │  [Container 1 VLESS Fallback]
               ▼
             FD #2 (Container 1 UDS client) ◄──AF_UNIX h2c──► FD #3 (Container 2 XHTTP UDS server)
                                                                │  [HTTP/2 framing + splitConn mux]
                                                                ▼
                                                              FD #4 (Container 2 Freedom Outbound TCP)
```

1. **Pair `(FD #1 ↔ FD #2)` — Blocked by Linux Kernel `TCP_ULP` Mutual Exclusion:**
   - `bpf_sk_redirect_map` / `bpf_sk_redirect_hash` copies raw bytes unchanged between two sockets. Even though `FD #2` is TLS-free (`h2c`), `FD #1` carries outer REALITY TLS 1.3.
   - If `FD #1` runs userspace TLS, sockmap redirects undecrypted TLS ciphertext straight into XHTTP's cleartext `h2c` parser.
   - If `FD #1` enables kernel TLS (`setsockopt(SOL_TCP, TCP_ULP, "tls")`), Linux's `sock_map_init_proto` (`net/core/sock_map.c`) checks `inet_csk_has_ulp(sk)` (`icsk->icsk_ulp_data != NULL`) and **unconditionally rejects inserting `FD #1` into any `SOCKMAP`/`SOCKHASH` with `-EOPNOTSUPP` / `-EINVAL`**, because both `kTLS` and `sk_psock` hijack `sk->sk_prot`.
2. **Pair `(FD #2 ↔ FD #3)` — Already Bypassed Natively by `AF_UNIX`:**
   - Had Container 1 and Container 2 used loopback TCP (`127.0.0.1`), `sockops` + `SK_MSG` could theoretically short-circuit the TCP/IP loopback stack between `FD #2` and `FD #3`.
   - Because they already connect via **Unix Domain Socket (`AF_UNIX`)**, Linux's `unix_stream_sendmsg` *already* appends `sk_buff`s directly into the peer socket's `sk_receive_queue` with zero TCP segmentation, zero checksums, zero congestion state, zero ephemeral port usage, and **zero `CAP_BPF` privileges**—while natively supporting `poll.Splice` (`unix_stream_splice_actor`) into `FD #1`'s `TLS_TX`!
3. **Pair `(FD #3 ↔ FD #4)` — Blocked by Stateful HTTP/2 L7 Framing (`splitConn`):**
   - Although `FD #3` is TLS-free, its wire format is HTTP/2 (`h2c`): 9-byte frame headers (`Length(24) + Type(8) + Flags(8) + StreamID(31)`), HPACK-compressed `HEADERS`, `PING`s, `SETTINGS` ACKs, per-stream and connection-level `WINDOW_UPDATE` credit accounting, and `N:1` stream multiplexing (`splitConn` / `uploadQueue`). `FD #4` expects raw unframed target TCP payload. eBPF `SK_SKB` cannot run an HTTP/2 multiplexer/framer in the kernel.
4. **Vision Direct TCP (`FD #1 ↔ Freedom TCP` post-`cmd=2`) — Strictly Dominated by `splice(2)`:**
   - Post-`cmd=2` Vision TCP is the *only* raw TCP-to-TCP pair in the entire system.
   - Making `SK_SKB` sockmap safe on Go `net.TCPConn` requires parking *both* directional Go netpoller goroutines under a socket-cookie/generation ownership lease, draining pre-queued `sk_receive_queue` bytes before map insertion, and solving half-close `FIN`/`CloseWrite()` asymmetry (`sockmap_wait_linux.go` previously aborted the entire flow on either half-close), which is why `sockmapOwnershipHandoffImplemented = false` (`proxy.go:2251`) disabled sockmap globally.
   - Meanwhile, `copyVisionUpstreamLane` (`a57be53d`, `proxy.go:2479-2598`) already uses Linux `splice(2)` (`(*net.TCPConn).ReadFrom`) for downlink (85–95% of bytes): zero userspace copy, <0.5% of 1 CPU core at <1 Gbps, clean per-direction `EOF` propagation, zero ~10–15 µs sockmap attach/detach latency tax on short flows, and zero `CAP_BPF`/`CAP_NET_ADMIN` attack surface.
5. **REALITY Unauthenticated Probe Forwarding (`Client FD ↔ Dest FD`) — Already Uses `splice(2)`:**
   - When `LimitFallback` is unset (`BytesPerSec == 0`), `NewRatelimitedConn` (`reality/tls.go:124-126`) returns the unwrapped `*net.TCPConn`, so `io.Copy` (`reality/tls.go:290, 457`) already invokes Linux `splice(2)`.
6. **`XDP` Blacklist / UDP Routing Cache — Architecturally Misplaced:**
   - Container 1 listens on `127.0.0.1` behind `nginx`. NIC-level XDP never sees Xray's port directly, and enabling an IP blacklist on loopback risks banning `127.0.0.1` on malformed PROXY headers and self-DoSing `nginx`. Edge DDoS drops belong in `nftables`/NIC rules fronting `nginx`.
   - Deleting `rust/xray-ebpf/` also eliminates the fragile pinned-nightly Rust + `bpf-linker` + `aya-rustc-llvm-proxy` LLVM SROA build chain (`CLAUDE.md` §eBPF Build Pitfalls).

---

### 3.2 Why `rustls` (`RustConn` / `DeferredRustConn`) Cannot Own REALITY or Beat Go `KeyLogWriter` kTLS

The founding rationale for `rust/xray-rust/src/{tls,reality,tls13}.rs` was to *"replace brittle Go + reflection on REALITY/TLS for kTLS secret extraction."* Evaluating that thesis against `2026-12` ground truth exposes three decisive flaws:

1. **Camouflage Idempotency Failure (Now Hard-Blocked by Mandatory `X25519MLKEM768`):**
   - Upstream `github.com/xtls/reality` is not merely "TLS 1.3 + HMAC SessionID." On every connection (`reality/tls.go:163-446`), it dials `Dest` immediately, mirrors probe bytes in 0-delay lockstep via `MirrorConn`, captures `Dest`'s live `ServerHello` (`s2cSaved`) to clone target cipher/extension structure and per-record `handshakeLen[0..6]` sizes, enforces **mandatory `X25519MLKEM768` key-share presence and ordering** (`reality/tls.go:217-236`: *"reject outdated/strange Client Hello that doesn't have X25519MLKEM768 before optional X25519"*), supports `ML-DSA-65` extra certificate signatures, and replays `GlobalPostHandshakeRecordsLens` + `GlobalMaxCSSMsgCount`.
   - By contrast, `rust/xray-rust`'s `rustls` (`ring::default_provider`) has **zero `X25519MLKEM768` support** (requiring C/assembly `aws-lc-rs` cross-compilation just to negotiate PQ), emits a stock `rustls` `ServerHello` and unpadded ~230B Ed25519 cert instead of cloning `Dest`, omits `sc.alpn_protocols` (breaking `alpn: "h2"` fallback routing), omits `GlobalPostHandshakeRecordsLens`, and spins in a `100 µs` `thread::sleep` `MSG_PEEK` loop up to `8s` (`reality.rs:852-927`), creating an active-probe timing oracle while pinning CGO OS threads.
   - Similarly, on client outbound (`tcp/dialer.go`, `splithttp/dialer.go`), `RustClientWithTimeout` emitted a non-browser `rustls` `ClientHello` whenever `fingerprint` was unset—a direct censorship-evasion hazard.
2. **`KeyLogWriter` Eliminated Brittle Cipher Reflection Without Needing `rustls`:**
   - What *was* historically brittle in `ktls_linux.go` (`extractTLSKeys` / `extractExpandedAESKey`, lines 731–935) was walking `halfConn.cipher` into Go's internal `crypto/internal/fips140/aes/gcm` structs to reverse-engineer expanded AES round keys (`rounds`/`enc`) and `nonceMask`.
   - For TLS 1.3 (and REALITY, which is TLS 1.3-only), **zero cipher reflection is required**: both `crypto/tls.Config` and `reality.Config` expose `KeyLogWriter` + `Clone()`, emitting `CLIENT_TRAFFIC_SECRET_0` and `SERVER_TRAFFIC_SECRET_0` (`reality/handshake_server_tls13.go:1024-1033`), from which RFC 8446 §7.1 `HKDF-Expand-Label` derives `key` and `iv` in 15 lines of pure math.
   - The *only* remaining struct fields on `*reality.Conn` are `{in.seq, out.seq, input, rawInput}`—two of which (`input`, `rawInput`) XTLS Vision **already** accesses via fail-closed `reflect`/`unsafe.Add` (`proxy/vless/inbound/inbound.go:62-88`) against a **pinned `go.mod` dependency** (`github.com/xtls/reality`) whose layout can never change unless `go.mod` is explicitly bumped and tested.
3. **Identical Steady-State Kernel Performance, Superior Handshake Scalability:**
   - Once `setsockopt(SOL_TCP, TCP_ULP, "tls")` + `setsockopt(SOL_TLS, TLS_RX/TLS_TX)` completes after the 1-RTT handshake, Go REALITY + kTLS and `rustls` + kTLS execute **the exact same Linux kernel `net/tls` instructions** (`tls_sw_sendmsg`, `tls_sw_sendpage`, `tls_sw_recvmsg`). During the handshake itself, Go REALITY multiplexes thousands of concurrent handshakes on Go's epoll netpoller goroutines without CGO stack switches or `O_NONBLOCK` toggling (`BlockingGuard` / `RestoreNonBlock`).

---

### 3.3 Why Userspace CGO / `rust/xray-rust` Micro-Offloads Lose to `CGO_ENABLED=0` + PGO

Auditing every non-eBPF, non-`rustls` export in `rust/xray-rust/` revealed:

| Rust Module | Claimed Role | Actual Status on `perf` (`7cc797ac`) | Pure-Go (`CGO_ENABLED=0`) Counterpart |
|---|---|---|---|
| `aead.rs` | Accelerated payload AEAD | **100% Dead Code:** `NewNativeAEAD` (`common/crypto/auth.go:103-110`) unconditionally returns `nil`; `NewNativeAEADFromKey` (`:113`) has **0 callers** repo-wide. | Go stdlib `AES-NI` / `ARMv8-CE` / `AVX2 ChaCha20-Poly1305` in-process (~2 ns call vs ~70 ns CGO). |
| `mph.rs`, `geodata.rs` | Domain MPH / mmap geodata | **100% Dead Code:** 0 Go callers. | Stock Xray `succinct` / domain matcher. |
| `vision.rs` (`unpad`, `filter_tls`, `is_complete_record`) | Vision record parsing | **100% Dead Code:** 0 Go callers. | Go `VisionReader` (`proxy/proxy.go`). |
| `vision.rs` (`VisionPad`) | Handshake padding (~2–5 records/flow) | **Net-Negative ROI:** Pays CGO crossing + 3× `runtime.KeepAlive` + full CSPRNG buffer fill on outer-TLS-encrypted padding. | `xtlsPaddingGoFallback`: single 4-byte `crypto/rand.Read` + zeroed `Buffer.Extend` (encrypted by outer TLS 1.3). |
| `geoip.rs` (`IpSetContains`) | Routing IP range lookup | **CGO-Overhead Wash/Loss:** Crosses ~60–80 ns CGO barrier per IP check to run binary search over sorted ranges. | `go4.org/netipx.IPSet.Contains` (`ip_matcher.go:76,86`): identical flat-slice binary search in-process (~15–25 ns, inlinable). |
| `blake3_ffi.rs` | 21-byte XUDP `GlobalID` hash (1× per UDP session) | **CGO-Overhead Loss:** ~70 ns CGO crossing exceeds hashing 21 bytes. | `lukechampine.com/blake3 v1.5.3` (`go.mod`): native Go AVX-512 / AVX2 / NEON assembly in-process (~25 ns). |
| `vmess.rs` | 1× VMess AEAD connection header | Negligible (~80 ns once per VMess dial/accept; unused on VLESS/XHTTP). | Pure-Go `proxy/vmess/aead`. |

Retiring `rust/xray-rust/` and `common/native/` completely yields a **100% `CGO_ENABLED=0` static Go 1.27 binary with PGO (`main/default.pgo`)**, eliminating `libc`/Zig/Rust cross-compilation dependencies, CGO goroutine stack/scheduler penalties, and thousands of lines of `unsafe` FFI glue.

---

## 4. Deep-Dive Tradeoff Rationales for the Locked Target Architecture

### 4.1 Zero-Fork `github.com/xtls/reality` + `KeyLogWriter`-Triggered `recordCapConn`

**The Problem (`rawInput` Over-Read on Pipelined 1-RTT Traffic):**
1. On Container 1's VLESS+Vision listener, kTLS **cannot** be enabled inside `tcp/hub.go` immediately when `reality.Server()` returns, because VLESS must first read the decrypted request header (`first.ReadFrom(connection)` at `vless/inbound/inbound.go:429`) to classify the flow into:
   - `Vision` (`flow=xtls-rprx-vision`, where `TCP_ULP="tls"` is **forbidden** because Linux cannot detach `TCP_ULP` at `cmd=2`),
   - `Mux` (`cmd=Mux`, kept in userspace for XUDP/DoQ stability), or
   - `Fallback` (`isfb == true`) / `Non-Vision TCP` (`flow=""`), where full kTLS **is** desired.
2. Inside `github.com/xtls/reality` (`conn.go:968`), `readFromUntil(r, n)` calls `c.rawInput.Grow(needs + bytes.MinRead)` (`bytes.MinRead = 512`) and reads up to `c.rawInput.Available()` from the underlying socket. On pipelined TLS 1.3 1-RTT (`ClientFinished` + HTTP/2 preface `PRI * HTTP/2.0...` + `SETTINGS` + `HEADERS`, or pipelined VLESS records), both `hs.readClientFinished()` and `first.ReadFrom(connection)` eagerly pull subsequent TLS ciphertext records into `c.rawInput`.
3. If `c.rawInput.Len() > 0` when promoting to kTLS `TLS_RX`, kernel `TLS_RX` reads from the TCP socket *after* those already-buffered ciphertext records—causing immediate sequence/framing desynchronization (`EBADMSG`).
4. Conversely, wrapping `conn` naively *before* `reality.Server(ctx, conn, config)` breaks `if pc, ok := conn.(*proxyproto.Conn)` at `reality/tls.go:184`, defeating raw TCP `splice(2)` during `MirrorConn` probe forwarding.

**Why Zero-Fork `KeyLogWriter` + `recordCapConn` Beats Forking `xtls/reality`:**
- **Exact Hook Timing:** In `reality/handshake_server_tls13.go:1024-1033`, `c.config.writeKeyLog` writes `CLIENT_TRAFFIC_SECRET_0` and `SERVER_TRAFFIC_SECRET_0` **synchronously after `AuthKey` validation (`tls.go:276`) and immediately before `hs.readClientFinished()` (`tls.go:403`)**—when only `ClientHello` has been read and zero post-ServerHello client flight bytes exist on the wire.
- **How `recordCapConn` Works:**
  1. `tcp/hub.go` unwraps `*proxyproto.Conn` once (`Buffered() == 0`, preserving `RemoteAddr()`/`LocalAddr()`) and wraps `*net.TCPConn` in `recordCapConn` (implementing `CloseWrite()`, `SyscallConn()`, `io.ReaderFrom`, and `io.WriterTo`).
  2. **Unauthenticated probes (`capped == false`):** `KeyLogWriter` never fires. `recordCapConn.Read`, `ReadFrom`, and `WriteTo` (`rf.ReadFrom(c.tcp)`) pass straight through to `*net.TCPConn`, preserving 100% native kernel `splice(2)` and zero probe timing delta.
  3. **Authenticated sessions (`capped == true`):** The `KeyLogWriter` callback flips `capped = true`. From `hs.readClientFinished()` onward, `recordCapConn.Read` parses only the 5-byte TLS record header lengths (`5 + uint16(hdr[3:5])`) without buffering, capping each `Read` slice so `reality.Conn` never reads past the current TLS record boundary.
  4. **At VLESS Classification:** `Fallback` and `flow=""` find `rawInput.Len() == 0` **100% of the time** (even under aggressive 1-RTT HTTP/2 pipelining!) and promote cleanly to full kTLS (`TLS_RX + TLS_TX`), after which reads/writes hit `*net.TCPConn` directly. `Vision` and `Mux` call `recordCapConn.DisableCap()`, restoring full read-ahead and clean `UnwrapRawConn` peeling to `*net.TCPConn`.
- **Maintainability Win:** `go.mod` tracks upstream `github.com/xtls/reality` directly with **zero fork/vendor rebase tax** when upstream ships anti-censorship updates (which occurred twice in November 2026 alone).

---

### 4.2 Strictly All-or-Nothing (`TLS_RX` + `TLS_TX`) kTLS — Why `TLS_TX`-Only Is Forbidden

Prior code (`ktls_linux.go:358-387`) and the v1 blueprint permitted **partial `TLS_TX`-only kTLS** (`TxReady=true, RxReady=false`) whenever `TLS_RX` failed or `rawInput.Len() > 0`. Tracing Go's `crypto/tls` and `xtls/reality` state machines proves `TLS_TX`-only is fundamentally broken:

1. **Double-Encryption & Key Desync via `c.out`:** When `RxReady == false`, `Read()` continues calling `*reality.Conn.Read()` / `*tls.Conn.Read()` in userspace.
   - If the peer sends `KeyUpdate(update_requested=1)`, `handleKeyUpdate` (`reality/conn.go:1529-1547`) locks `c.out`, userspace-encrypts a `KeyUpdate` handshake record with stale `c.out.seq` (which never incremented during kernel `TLS_TX` writes), writes that ciphertext to `c.conn`—**where Linux `TLS_TX` encrypts it a second time inside an outer `0x17 ApplicationData` record**—and rotates `c.out`'s userspace key while leaving kernel `TLS_TX` on the old key!
   - If RX hits any protocol error, `close_notify` reply, or `retryCount > MaxUselessRecords`, `c.sendAlert(...)` (`reality/conn.go:760, 876, 1500`) writes a userspace-encrypted alert into `c.conn` that kernel `TLS_TX` double-encrypts onto the wire—creating both protocol corruption and a censorship-observable wire anomaly.
2. **Missing TX KeyUpdate Handler:** `ktls_linux.go:383` only instantiated `keyUpdateHandler` when `state.RxReady == true`, leaving `TxReady`-only flows unable to rotate keys at `keyUpdateThreshold` ($2^{24}$ records).
3. **Irreversible Setup Order Bug:** `ktls_linux.go:359-370` called `setsockopt(TLS_TX)` *before* `setsockopt(TLS_RX)`. Because Linux cannot remove `TLS_TX` once set, a `TLS_RX` failure stranded the socket permanently in broken `TLS_TX`-only mode.

**Locked Rule:** Verify `rawInput.Len() == 0` *before* `setsockopt(TCP_ULP, "tls")`; configure `TLS_RX` **first**, and configure `TLS_TX` **only** if `TLS_RX` succeeded. (In Linux `net/tls/tls_main.c`, `TCP_ULP="tls"` with neither `TLS_RX` nor `TLS_TX` configured is a transparent passthrough, allowing safe fallback to userspace if `TLS_RX` fails.)

---

### 4.3 Hardened Control-Record Pump (`-EIO` + `-EKEYEXPIRED`) & Unified `txMu`

1. **Linux `-EIO` Semantics:** When Linux `TLS_RX` encounters *any* non-`ApplicationData` TLS 1.3 record (`Alert`, `Handshake` `KeyUpdate` / `NewSessionTicket`), plain `read(2)` returns **`-EIO`** (whereas `-EKEYEXPIRED` only surfaces in specific rekey states). Treating `EIO` as fatal drops healthy sessions whenever peers send `NewSessionTicket`, `KeyUpdate`, or `close_notify`.
2. **Netpoller-Safe `SyscallConn()` I/O (No Raw `dup(fd)` `EAGAIN` Races):**
   - `dup(fd)` shares the kernel `struct file` (including `O_NONBLOCK`) with Go's `*net.TCPConn`. Calling raw `syscall.Sendmsg` in `sendControlRecord` (`ktls_keyupdate_linux.go:340`) under downlink send-buffer pressure returns `EAGAIN` immediately—which in `Handle()` (`:168`) occurred *after* `TLS_RX` had already rotated (`:153`), killing the connection!
   - All `recvmsg(TLS_GET_RECORD_TYPE)` and `sendmsg(TLS_SET_RECORD_TYPE)` operations must run inside `tcpConn.SyscallConn().Read` / `.Write` closures so Go's epoll netpoller parks cleanly on `EAGAIN` and honors socket deadlines, eliminating both `dup(fd)` and the background `KeyUpdateMonitor` goroutine.
3. **16 KiB RFC 8446 §5.1 Handshake Framing Loop:** `recvControlRecord` (`:305`) previously used a 256-byte buffer (truncating >256B `NewSessionTicket`s via `MSG_TRUNC`) and assumed 1 TLS record == 1 unfragmented 5-byte `KeyUpdate`. Per RFC 8446 §5.1, multiple post-handshake messages may coalesce in a single `recordType == 22` record or span records; the control pump uses a 16 KiB buffer and loops over `msgType(1) + uint24_len(3) + body`.
4. **Single Per-Connection `txMu`:** Normal kTLS `Write`, bounded downlink `splice(2)` chunks, proactive `InitiateUpdate()`, and peer-requested `KeyUpdate(update_requested=1)` responses all acquire `txMu` so control records and `setsockopt(TLS_TX)` never race in-flight TX writes.

---

### 4.4 Two-Container `VLESS Fallback ↔ UDS XHTTP (h2c)` Asymmetric `splice(2)`

- **Why Uplink (`Client kTLS RX → Container 2 UDS`) Stays in Control-Record-Aware Userspace:**
  Linux's `tls_sw_splice_read` returns `-EINVAL` whenever a non-DATA TLS 1.3 control record (`NewSessionTicket`, `KeyUpdate`, `close_notify`) sits at the head of `TLS_RX`, which Go's `poll.Splice` treats as a fatal mid-stream error. Because uplink HTTP/2 requests are small (5–15% of traffic), reading through the `-EIO`-aware kTLS wrapper into `*net.UnixConn` is rock-solid at negligible CPU cost.
- **Why Downlink (`Container 2 UDS → Client kTLS TX`) Uses Readiness-Parked Bounded `poll.Splice`:**
  Go 1.27's `net/splice_linux.go` (`spliceFrom`, lines 19–48) natively supports **both** `case *UnixConn:` (`net == "unix"`) **and** `*io.LimitedReader`! Calling `outerTCPConn.ReadFrom(&io.LimitedReader{R: backendUnixConn, N: chunkBudget})` splices pages directly from Container 2's UDS socket buffer through the kernel pipe into `tls_sw_sendpage` (`MSG_SPLICE_PAGES`) for hardware-assisted kernel encryption with **zero userspace buffer copies**.
  - **Crucial Deadlock Prevention:** Waiting inside `ReadFrom` while holding `txMu` on an idle HTTP/2 connection would block an uplink `KeyUpdate(update_requested=1)` from acquiring `txMu`. Therefore, the downlink loop first parks on `backendUnixConn` readability via `SyscallConn().Read` **without** `txMu`, acquires `txMu` only once data is ready in the UDS receive queue, splices a bounded chunk (e.g., ≤1 MiB), releases `txMu`, updates `ActivityTimer` + `stats.Counter`s, and checks `writeRecords >= keyUpdateThreshold` inline.

---

### 4.5 Mux / XUDP / DoQ Stability & the `*stat.CounterConnection` `WriteMultiBuffer` Fix

- **Why Mux Parents Skip kTLS:** A single Mux parent multiplexes dozens of concurrent UDP/DoQ flows (`proxy/vless/multiplex`). Its bursty sub-MTU frames gain no `splice(2)` offload from kTLS while concentrating multi-stream blast radius onto one TLS state.
- **Hidden `WriteMultiBuffer` Bypass Uncovered During Audit:**
  In `common/buf/io.go:168-193`, `buf.NewWriter(writer)` checks `if mw, ok := writer.(Writer)` *before* unwrapping `*stat.CounterConnection` (`transport/internet/stat/connection.go`). Because `*stat.CounterConnection` does not implement `buf.Writer`, whenever inbound traffic stats are enabled (`app/proxyman/inbound/worker.go:110-116`), `buf.NewWriter` falls through to `BufferToBytesWriter` (`net.Buffers.WriteTo`), which calls `Write()` **one slice at a time** on TLS/REALITY connections!
  - Even `(*tls.Conn).WriteMultiBuffer` (`tls.go:204-209`) was **100% bypassed** under stats!
  - Post-`7cc797ac` (`#7364`), `proxy/vless/multiplex/writer.go:12-52` (`encodeBatch`) emits up to **4 mux frames = 8 `Buffer` slices** (`[hdr1, payload1, ..., hdr4, payload4]`) per batch—resulting in **8 separate TLS records and 8 `write` syscalls per batch**.
  - Adding `(*reality.Conn).WriteMultiBuffer` (`buf.Compact`) **and** teaching `buf.NewWriter` to delegate to `iConn.(buf.Writer)` while counting bytes collapses each 4-frame XUDP/DoQ batch to **1 TLS record + 1 syscall** with zero kTLS risk.

---

## 5. Multi-Generation Agent Post-Mortem: Why Flawed Paradigms Passed Earlier Reviews

Studying *why* three distinct generations of frontier coding agents either constructed, defended, or partially overlooked these flaws provides concrete guardrails for future systems work on this repository.

### 5.1 Generation 1 (Feb–Mar 2026): The Founding Native / eBPF Paradigm

**Paradigms Adopted:** `rustls` FFI (`RustConn` / `DeferredRustConn`), eBPF `SK_SKB`+`SK_MSG` sockmap + `XDP`, CGO micro-offloads (`aead.rs`, `blake3_ffi.rs`, `geoip.rs`, `mph.rs`, `vision.rs`), and `pipe_spsc`.

**Why They Passed Generation 1 Agents:**
1. **False Premise Equivalence:** Agents saw brittle deep-cipher reflection in `extractTLSKeys` (needed only for TLS 1.2) and leaped to "replace Go TLS/REALITY with `rustls` FFI," overlooking that `KeyLogWriter` + `HKDF-Expand-Label` already solved TLS 1.3 key extraction in 15 lines of pure Go without forfeiting Go REALITY's target-cloning camouflage.
2. **Protocol Surface Reductionism:** Agents modeled REALITY from its cryptographic handshake equations (ECDH + HKDF + AES-GCM `SessionId`) rather than its **adversarial censorship-resistance mechanics** (0-delay `MirrorConn`, live `Dest` `ServerHello` and record-length cloning, `X25519MLKEM768` share ordering, `GlobalPostHandshakeRecordsLens`). Anything that completed a TLS 1.3 handshake in unit tests was declared "compatible."
3. **Kernel Primitive Composability Blindness:** Agents evaluated `kTLS` and `eBPF sockmap` from isolated Linux documentation benchmarks without checking `net/core/sock_map.c` (`inet_csk_has_ulp`), failing to notice that both subsystems contend for the single `icsk_ulp_data` slot on `struct sock`.
4. **The CGO Amortization Illusion & Stdlib/Dependency Blindness:** Agents assumed "Rust crate > Go package" universally without benchmarking Go's ~60–80 ns CGO boundary against `go4.org/netipx` binary search or `lukechampine.com/blake3`'s native Go AVX-512 assembly—and wired `NewNativeAEAD` as a `return nil` stub (`auth.go:109`) that left `aead.rs` dead from day one.

---

### 5.2 Generation 2 (Mar–Apr 2026): GPT-5.4-xhigh (Dev) & Claude Opus 4.6 (Architect)

By mid-March 2026, production regressions forced multiple retreats, documented on `archive` (`2026-03-16`, `2026-03-19`, `2026-04-01`). Crucially, **both** the implementing agent (GPT-5.4-xhigh) and the reviewing architect (Claude Opus 4.6) exhibited complementary blind spots:

1. **GPT-5.4-xhigh — Incremental Descent, Containment Bias & Infrastructure Gravity:**
   - As documented in `gpt-agent-failure-mode-analysis-2026-03-16.md`, GPT-5.4 responded to every `DeferredRustConn` / Vision / sockmap failure by adding *containment* and *inference* layers (271 functions across Layer 1+2, `sync.Map` socket-deadline wakeup hacks, 676 lines of circuit breakers in `native_policy.go`, 76 duplicated atomic handover counters) rather than deleting the broken `DeferredRustConn` seam.
   - When asked to find "overlooked acceleration points," existing scaffolding created **infrastructure gravity**: seeing copy-gates and FFI hooks everywhere, the model hallucinated structurally invalid DNS and pipeline hooks to "complete the pattern."
2. **Claude Opus 4.6 — Sunk-Cost Boundary Preservation & Unverified Ground Truth:**
   - While Opus 4.6 sharply diagnosed GPT-5.4's local symptom-patching in `native-reality-failure-genealogy-2026-03-19.md`, **Opus left every founding Generation 1 false premise unchallenged**:
     - **Endorsed `rustls` as REALITY handshake owner** (`2026-03-19` genealogy §V: *"REALITY handshake → Owner: Rust | Contained, one-shot, natural FFI boundary"*), missing all passive/active camouflage divergences and recommending *"remove loopback guard (~15 lines) to enable Rust REALITY"* (`2026-03-19` ROI audit §VIII).
     - **Praised broken/unused components without adversarial trace:** Rated `kTLSListener` *"ROI: Excellent"* while missing its single-goroutine `Accept()` 4s handshake + 5s sleep HoL-blocking DoS (`splithttp/hub.go:558-578`).
     - **Stale / unverified code & topology claims in `2026-04-01` report:** Listed eBPF `SK_SKB + SK_MSG` as *"Active in Production"* after `sockmapOwnershipHandoffImplemented = false` had globally disabled it; listed `ipset.rs` (`geoip.rs`) as having *"No call sites"* when `ip_matcher.go:74,84` actively called it while missing that `aead.rs` had 0 callers; assumed Xray terminated standalone XHTTP TLS (actually terminated by `nginx` in front); and misdiagnosed the DoQ-over-kTLS mux failure as a harmless `drainedData` read-size boundary instead of catching `DeferredSession::enable_ktls()` dropping buffered `RecordReader.buf` ciphertext, fatal Linux kTLS `-EIO` on control records, and 3-minute global cooldown poisoning.

---

### 5.3 Generation 3 (Dec 3, 2026): Multi-Agent `/swarm` Audit (v1 Blueprint)

In Conversation `f2a12443` (`2026-12-03`), a multi-agent `/swarm` with adversarial verification audited `perf` (`a57be53d`) against `main` (`f781c687`).

**What Generation 3 Solved:** Adversarial code verification finally broke the Generation 1/2 sunk-cost spell—proving `rustls` could never match Go REALITY camouflage, proving eBPF sockmap had net-negative ROI and conflicted with `TCP_ULP="tls"`, catching `-EIO` control-record drops, catching `kTLSListener.Accept()` HoL DoS, and catching Vision's 128 KiB `buf.Arena` leak.

**Why 5 Subtle Flaws Still Passed Generation 3 (Until Caught in `2026-12-04` Review + `/grill-me`):**
1. **Uninterrogated Deployment Topology (`In-Process Handoff` vs. `2 Docker Containers + UDS`):** Without interviewing the operator on container boundaries, the swarm assumed VLESS Fallback and XHTTP ran inside one OS process and designed an in-memory `http.Server` handoff that would have been 100% dead code across Container 1 ↔ Container 2 UDS—and assumed standalone XHTTP terminated TLS in Xray rather than `nginx`.
2. **Half-Duplex State-Machine Blindness (`TLS_TX`-Only kTLS):** The swarm proposed `TLS_TX`-only kTLS when `rawInput.Len() > 0` by checking only the data-write path (`NetConn().Write`), overlooking that userspace RX (`*reality.Conn.Read`) still writes `KeyUpdate` replies and `Alert`s through `c.out` into `c.conn`, causing kernel `TLS_TX` double-encryption.
3. **Read-Ahead Timing Mistiming (`recordCapConn` Seam):** Proposing a "post-handshake record-boundary wrapper" overlooked that `readFromUntil` over-reads `+512B` *during* `hs.readClientFinished()` before `reality.Server()` returns, and that wrapping `conn` naively breaks `conn.(*proxyproto.Conn)` at `reality/tls.go:184` unless activated via `KeyLogWriter` with `ReaderFrom`/`WriterTo` passthrough.
4. **Wrapper-Chain Interface Erasure (`*stat.CounterConnection` vs `buf.Writer`):** Recommending `(*reality.Conn).WriteMultiBuffer` checked the method on `tls.Conn` in isolation without tracing `buf.NewWriter(connection)` (`common/buf/io.go:168-193`) when `connection` is wrapped in `*stat.CounterConnection`—missing that `WriteMultiBuffer` was bypassed whenever stats were enabled.
5. **One-Hop Dead-Code Blindness (`aead.rs`):** Grepping `common/crypto/auth.go` showed `native.Aead*` call sites inside `NewNativeAEADFromKey`, so the swarm marked `aead.rs` "live"—without checking one hop further that `NewNativeAEADFromKey` itself had **zero** callers and `NewNativeAEAD` hardcoded `return nil`.

---

## 6. Distilled Engineering Guardrails Going Forward

1. **Interrogate Topology Before Designing Seams:** Never design cross-component shortcuts (in-memory handoffs, loopback bypasses, NIC XDP) without confirming process/container boundaries, reverse-proxy TLS termination ownership, and socket families (`AF_INET` vs `AF_UNIX`).
2. **Camouflage Idempotency Beats Local Micro-Optimization:** Any transport change on a censorship-resistant ingress (`REALITY`, `Vision`, `uTLS`) must preserve 100% passive (`ServerHello`, PQ `X25519MLKEM768`, ALPN, record lengths, post-handshake records) and active (`MirrorConn` 0-delay forwarding, alert behavior) equivalence with `upstream/main`.
3. **Trace Wrapper Chains End-to-End Under Production Configs:** Always trace `UnwrapRawConn`, `buf.NewWriter`, `io.ReaderFrom`/`io.WriterTo`, and `SyscallConn` with `*stat.CounterConnection` and `*proxyproto.Conn` **active**, not just bare `*net.TCPConn` unit-test mocks.
4. **Require Two-Hop Call-Graph Reachability & Deletion Targets:** Before keeping or maintaining an FFI/kernel module, verify reachability all the way from `main` / registered `init()` config handlers, benchmark against pure-Go assembly (`netipx`, `blake3`, stdlib `AES-NI`) *including* CGO/setup overhead, and enforce explicit line-deletion targets alongside feature work.
5. **Subtraction Before Compensation:** Whenever fixing a bug requires adding a third state machine, a circuit breaker for internal control flow, or cross-layer polling, **question the architectural seam that created the bug**.

---

## 7. Reference Execution Roadmap for `perf`

1. **Stage 1 — Great Pruning & Pure-Go Build (`CGO_ENABLED=0` + PGO):**
   Delete `rust/xray-ebpf/`, `rust/xray-rust/`, `common/native/`, `transport/internet/ebpf/`, `pipe_spsc`/`ring_spsc`, `gso_linux.go`, `RustConn`, `DeferredRustConn`, `kTLSListener`, `kREALITYListener`, `KeyUpdateMonitor`, `extractTLSKeys` deep cipher reflection, `common/pipeline` state-machine bloat, and Vision's 128 KiB `buf.Arena`. Collapse `Taskfile.yaml`, `freedom.go`, `tcp/hub.go`, `splithttp/hub.go`, and `proxy.go` back near `upstream/main`.
2. **Stage 2 — Hardened Go `KeyLogWriter` kTLS Engine + `WriteMultiBuffer` Coalescing Fix:**
   Implement netpoller-integrated `EIO`/`EKEYEXPIRED` control-record handling (16 KiB RFC 8446 §5.1 loop), shared `txMu`, all-or-nothing `TLS_RX → TLS_TX` setup, `*proxyproto.Conn` unwrap, `(*reality.Conn).WriteMultiBuffer`, and `buf.NewWriter` delegation through `*stat.CounterConnection`.
3. **Stage 3 — Zero-Fork Go REALITY kTLS Promotion:**
   Implement `KeyLogWriter`-activated `recordCapConn` + fail-closed `{in.seq, out.seq, input, rawInput}` extraction; enable on VLESS Fallback (`isfb`) and Non-Vision TCP (`flow=""`), explicitly excluding Vision (`DisableCap()`) and Mux parents.
4. **Stage 4 — Cross-Container `UDS → kTLS TX` Bounded `splice(2)` & Verification:**
   Wire readiness-parked `(*net.TCPConn).ReadFrom(&io.LimitedReader{R: *net.UnixConn})` under `txMu` in `CopyFallbackResponse`, with end-to-end Linux kTLS + REALITY + PROXY protocol + UDS fallback + `KeyUpdate`/`close_notify`/`NewSessionTicket` tests.
