# FF Bridge Plug-in Standard (`plugin.json`)

FF Bridge separates **universal core capabilities** from **optional or personal modules** using a simple, zero-dependency manifest format.

## Manifest Schema (`plugin.json`)

Place a `plugin.json` file in the root directory of any module:

```json
{
  "name": "my-addon",
  "version": "1.0.0",
  "scope": "public",
  "description": "Short human-readable summary of what this module does",
  "port": 39100,
  "health_url": "http://127.0.0.1:39100/health",
  "entrypoint": "main.py",
  "autostart_task": "FF-MyAddon-Autostart"
}
```

### Fields

| Field | Required | Description |
| :--- | :---: | :--- |
| `name` | Yes | Unique lowercase slug (letters, digits, hyphens). |
| `version` | Yes | SemVer string (e.g. `1.0.0`). |
| `scope` | Yes | `"public"` (safe for open-source distribution) or `"private"` (local/personal module). |
| `description` | Yes | One-line explanation shown in `bridge plugins list`. |
| `port` | No | Local loopback TCP port (`1..65535`) if the plugin runs a background daemon, or `null` for on-demand libraries/CLIs. |
| `health_url` | No | HTTP health endpoint checked by `bridge status` and `bridge doctor` (defaults to `http://127.0.0.1:<port>/health` when `port` is set). |
| `entrypoint` | No | Main script or launcher relative to the plugin directory. |
| `autostart_task` | No | Optional Windows Task Scheduler / launchd / systemd service name. |

## Registering Local & Private Plugins

Keep a local, **untracked** `bridge-registry.json` next to your installation (or point to it via `FF_BRIDGE_REGISTRY`):

```json
{
  "plugin_dirs": [
    "/path/to/your/public-plugins",
    "/path/to/your/private-plugins"
  ],
  "devices": [
    {
      "name": "MY-WORKSTATION",
      "os": "Windows",
      "role": "primary",
      "transport": "cloudflare-mcp",
      "notes": "Main desktop"
    }
  ]
}
```

`bridge status` and `bridge doctor` scan every folder listed in `plugin_dirs` (plus the repository's `plugins/` folder and `FF_BRIDGE_PLUGIN_DIRS`) for `*/plugin.json`, validate each manifest, and probe live daemon health automatically.

## Scaffolding a New Plugin

```bash
bridge plugins init weather-helper --scope public --description "Local weather helper"
bridge plugins list
bridge doctor
```
