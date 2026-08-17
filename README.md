# WireGlass

WireGlass is a Swift package for app-local WireGuard connections on Apple platforms. It owns:

- strict parsing and redacted summaries for `wg-quick` client configurations;
- Secure Enclave and Keychain storage that requires device-owner presence to unlock;
- the Go userspace WireGuard engine used by a host app's native networking runtime;
- a small Swift tunnel lifecycle API that keeps configuration secrets out of app orchestration code.

WireGlass does not install an iOS VPN profile and does not change system routing. The host app supplies a `WireGuardTunnelRuntime` whose userspace network stack is shared with the protocol carried through the tunnel. This lets a work VPN continue handling its routes while one app independently reaches a private network.

## Add the package

Add this directory as a local Swift package and depend on the `WireGlass` product. A host app chooses a stable, app-specific Keychain service so updates keep using the same protected item:

```swift
import WireGlass

let vault = WireGuardCredentialVault(
    service: "com.example.my-app.wireguard",
    account: "home"
)

let configuration = try WireGuardConfiguration(qrPayload: scannedText)
try vault.store(configuration)
```

To connect, compile the Go packages under `TransportCore` into the same native runtime that carries the app protocol. Implement `WireGuardTunnelRuntime` as the narrow Swift bridge to that runtime, then pass it to `WireGuardTunnel`. Keeping both parts in one Go runtime lets the app protocol use the tunnel's userspace packet connection without installing an iOS VPN profile.

## Security contract

- Configuration text is validated before storage or tunnel startup.
- Debug descriptions and stored summaries never contain private keys, preshared keys, endpoint hostnames, or full tunnel configuration.
- The encrypted envelope is device-only and its private key requires user presence.
- Keychain service and account names are supplied by the host app. Changing either intentionally selects a different stored credential.
- `configurationDataForTunnel()` contains secrets and exists only for native-runtime integration. Do not log it or persist it outside protected storage.

Run `Scripts/test.sh` before committing changes.
