# Handoff — Discombubulator network diagnostics and scanner research

Updated: 2026-12-23

## Repository state

- Working branch: `feat/iran-network-diagnostics`
- Pull request: https://github.com/imanbarati/discom/pull/1
- Base: `main`
- This work is a proposal on the PR branch; it has not been merged into `main`.

## Implemented in this branch

1. Added `src/components/network-diagnostics.tsx`.
   - Browser STUN/ICE candidate gathering using a public STUN server.
   - HTTPS reachability timing for Chess.com and Cloudflare.
   - Explicitly reports opaque browser responses; it does not infer HTTP status.
   - Explains that browser fetch does not reveal negotiated HTTP/2 vs HTTP/3.
   - Explains that WireGuard and Aether need a native/local client.
2. Mounted the diagnostics component on the home route.
3. Relabelled legacy carrier notes as previously reported rather than live-verified.

## Research: UAC SNI Spoofer Android

Source: https://github.com/Floxu1/UAC-SNI-Spoofer-Android

The current README describes a native Android VPN client built on Android VpnService and TUN processing. Its Xray Auto route is a staged selection pipeline:

1. Detect operator / filtering profile (the README calls out MCI vs Irancell/Rightel).
2. Fetch a config list, with a mirror fallback.
3. Fetch/cache ECH material when a config needs it.
4. Race/test candidate configs in parallel through the real tunnel, including clean-IP candidates.
5. Rank candidates and connect using the best result.
6. Fail over to the next candidate when connection/health checks fail.
7. Monitor the active route and replace it if it becomes unhealthy.

It also offers separate Xray, Tor/WebTunnel, UAC PoW (Aether + Psiphon), and UAC Direct engines. The engine switch is a native VPN lifecycle operation: only one engine is active; switching while connected disconnects first.

**What this means for Discombubulator:** the useful design is a pluggable scanner/engine model, operator-aware test profiles, parallel candidate testing, measured ranking, explicit connection success, and health-based failover. A static list of “working IPs” is not equivalent to this pipeline.

## Research: Tartarus Portal

Source: https://github.com/TartarusPortal/Tartarus-Portal

Tartarus Portal is a Kotlin Android fork of PattNG/v2rayNG with Xray config support, SoftEther FreeGate servers, and Aether integration. Relevant implementation patterns inspected:

- `AetherScanner.kt` launches the native Aether core through `AetherCoreManager.runUntil(...)`.
- It selects a parser by protocol (MASQUE, WireGuard, GOOL, MIM, WireGuard-over-MASQUE).
- It parses structured log events for the selected gateway/endpoint. Multi-hop modes return outer and inner endpoints together.
- If an exit-country rule is set, the scanner waits for the core's accepted-exit event; a rejected candidate is discarded.
- Scan timeout is bounded (8 minutes in the inspected implementation).
- Unit tests cover IPv4/IPv6 endpoints, wrong-protocol log lines, incomplete endpoints, multi-hop results, and exit acceptance/rejection.
- The SoftEther CI patch separates the TCP dial address from TLS SNI/server identity. This matters when the TCP connection goes to a local relay such as 127.0.0.1 while the TLS ClientHello must identify the actual remote server.

This is not a generic “scan every IP and SNI” browser routine: it is a native-core scan whose results are parsed and validated before a candidate is accepted.

## What is NOT implemented / not verified

- No native Android VpnService/TUN engine has been added to this React/TanStack web application.
- No raw TCP/TLS ClientHello SNI override or SNI spoofing engine is implemented in the browser.
- No raw IP:port scanner or TCP connect scanner is implemented.
- No native Aether process, Aether log parser, WireGuard handshake, SoftEther client, Xray core, Tor bridge client, or Psiphon client is bundled.
- No protocol-aware HTTP/3/QUIC handshake probe is implemented.
- Browser STUN gathering is not a general UDP port scanner and may be restricted by browser privacy settings.
- Chess.com and Cloudflare checks are best-effort HTTPS reachability checks. A CORS/network policy failure is not proof that the ISP blocks the destination.
- No tests have been run from Irancell, MCI, Shatel, or Iranian fixed-fibre networks. The app's current environment cannot stand in for those ISP paths.
- No successful PR CI/build result is recorded here; check the PR's Actions checks before merging.

## Recommended next implementation phases

1. **Keep the web UI as a control/visualization layer.** Add explicit modes: SNI host override, IP candidate scan, Aether endpoint scan, and config health/race. Do not imply a mode is executable until a native agent reports support.
2. **Define a local companion API** with a versioned capability endpoint and explicit operations. The companion should report supported engines, candidate progress, measured latency, handshake/exit validation, selected endpoint, and sanitized logs. Require user confirmation before starting/stopping VPN tunnels.
3. **Implement the scanner in a native Android companion** (or a separate desktop agent) using supported native libraries. Browser-only code cannot bind arbitrary sockets, set TLS SNI independently of the dial IP, or own a system VPN tunnel.
4. **Use a common result schema**: engine, operator profile, candidate host/IP/port, SNI/server name, protocol, address family, connect time, handshake result, exit-policy result, traffic test, timestamp, and failure reason.
5. **Add deterministic parser/unit tests** modeled on Tartarus' protocol-specific log parser tests. Do not accept a candidate merely because a log line names an endpoint; require the tunnel-ready/handshake/exit-accepted event appropriate to that engine.
6. **Preserve attribution and licensing.** UAC SNI Spoofer declares AGPL-3.0; Tartarus Portal declares GPL-3.0. Do not copy their implementation into this repository without reviewing the applicable license obligations and third-party notices. Prefer a clean-room implementation of the documented architecture, or a separately packaged compatible component with its complete notices/source obligations.
7. **Test real carrier paths** with a repeatable matrix: Irancell mobile, MCI mobile, Shatel, and fixed fibre. Record timestamp, access type, IPv4/IPv6, DNS, UDP availability, SNI mode, candidate, protocol handshake, latency, packet loss, and whether the actual target application works. Keep results as dated observations, not universal claims.

## Suggested test matrix

| Test | Browser-only web app | Native companion |
|---|---:|---:|
| HTTPS reachability / timing | Best effort | Yes |
| STUN ICE candidate | Limited | Yes |
| HTTP/3 negotiation | Not exposed by fetch | Yes, protocol-aware client |
| TCP connect to arbitrary IP:port | No | Yes |
| TLS with independent SNI and dial IP | No | Yes |
| WireGuard handshake / tunnel | No | Yes |
| Aether endpoint scan / exit policy | No | Yes |
| Xray config race through a live tunnel | No | Yes |
| ISP-specific real-world result | Only on that user's browser path, limited | Yes |

## Reference files inspected

- UAC SNI Spoofer: `README.en.md`, `README.md`, repository metadata and recursive tree.
- Tartarus Portal: `README.md`, `AetherScanner.kt`, `AetherScannerTest.kt`, `patch-softether-tls-sni.py`, `LICENSE`, repository metadata and recursive tree.
