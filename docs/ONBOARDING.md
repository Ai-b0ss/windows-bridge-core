# 5-Minute Onboarding Guide

Get FF Bridge running on your primary machine or connect a second laptop / friend's PC in three steps.

## 1. Set Up Your Primary Machine

1. Download the latest verified portable ZIP from [**Releases**](https://github.com/Ai-b0ss/windows-bridge-core/releases) and run **`INSTALL-FRIEND.cmd`** (Windows).
2. Initialize your local registry and CLI shim:
   ```powershell
   bridge init --install-shim
   ```
   This creates a local, untracked `bridge-registry.json`, a `plugins/` folder, and installs `bridge.cmd` into `%USERPROFILE%\.local\bin` so `bridge` works from any terminal.
3. Verify everything is green:
   ```powershell
   bridge status
   bridge doctor
   ```

## 2. Connect a Second Laptop or Friend's PC

From your main machine, register the new device in your local fleet registry and print its checklist:

```powershell
bridge pair FRIEND-LAPTOP --os Windows --role friend --transport cloudflare-mcp --notes "Dev laptop"
```

Then on the target machine:
1. Extract the portable release ZIP and run **`INSTALL-FRIEND.cmd`** (on macOS/Linux, run `python3 tools/bridge_cli.py init`).
2. Pair the chosen transport ([`docs/CLOUDFLARE_WORKER_SETUP.md`](CLOUDFLARE_WORKER_SETUP.md) for Cloudflare MCP or [`REMOTE-PAIRING.md`](../REMOTE-PAIRING.md) for private GitHub Issues).
3. Run `bridge doctor` to verify loopback health and autostart.

View all registered machines anytime with:
```powershell
bridge devices
```

## 3. Add Public or Private Plug-ins

- Scaffold a new module in seconds:
  ```powershell
  bridge plugins init my-addon --scope public --description "My custom bridge addon"
  ```
- Point `plugin_dirs` in your local `bridge-registry.json` to any private folder of personal addons so `bridge status` and `bridge doctor` track them automatically without touching the public repository.
