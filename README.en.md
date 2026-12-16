# MullvadFlow — Smart Split-Tunneling Router for Mullvad VPN on Windows

> **Automatic domain & GeoIP/GeoSite split-tunneling for Mullvad VPN on Windows**: domestic sites & apps go directly through your physical NIC, while international traffic routes cleanly through Mullvad's kernel WireGuard tunnel.

[中文文档](./README.md)

## Key Features

- **Dual-Mihomo + Kernel WireGuard Direct Bridge**:
  - **Main instance (`mihomo.exe`, `:7890` + `:53`)** is excluded via Mullvad Split Tunneling so `DIRECT` traffic exits natively through your physical NIC.
  - **Bridge instance (`mihomo-bridge.exe`, `:17891`)** binds directly to `interface-name: Mullvad` with its own isolated `10.64.0.1` DNS — bypassing Mullvad's slow shared userspace SOCKS5 (`10.64.0.1:1080`) for fast, concurrent connections.
- **Fail-Closed Leak Protection**:
  - When Mullvad disconnects, `mihomo-bridge` fails hard at the Windows socket bind layer (`bind4`), preventing accidental leaks to the physical NIC and recovering automatically on reconnect.
  - Explicit `NETWORK,UDP,REJECT` prevents Mihomo's `udp: false` implicit `DIRECT` fallback.
  - Pre-proxy exit gate validates `mullvad_exit_ip=true` before taking over Windows system proxy.
- **Anti-Drift Split DNS & Watchdog (`Guard.ps1`)**:
  - Automatically repairs DNS drift when Mullvad rotates relays, preserves backup on temporary disconnects (`-KeepBackup`), and auto-recovers proxy & DNS on reconnect.
  - Safe local-only shutdown (`-Stop` / `-FullExit`) without external DNS deadlocks.
- **100% Source-Auditable**: Zero precompiled opaque binaries in the repository. `Setup-Core.ps1` downloads official Mihomo releases; `Build-App.ps1` compiles `app/MullvadFlow.cs` and `lib/W.K.cs` locally using Windows' built-in .NET Framework 4.x `csc.exe`.

## Quick Start

1. Install and sign in to [Mullvad VPN for Windows](https://mullvad.net/download/vpn/windows).
2. Download Mihomo core & Geo databases:
   ```powershell
   .\Setup-Core.ps1
   ```
3. Compile the WinForms desktop GUI & helper DLL:
   ```powershell
   .\Build-App.ps1 -CreateShortcut
   ```
4. Launch `app\MullvadFlow.exe` (or run `.\Start-MullvadSmart.ps1` in an elevated PowerShell).

## License

[MIT License](./LICENSE). Mihomo and Geo databases are fetched separately from [MetaCubeX](https://github.com/MetaCubeX) under their respective licenses.
