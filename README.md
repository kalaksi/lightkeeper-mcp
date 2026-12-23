# Lightkeeper MCP

`lightkeeper-mcp` connects AI assistants to [Lightkeeper](https://github.com/kalaksi/lightkeeper) using the
Model Context Protocol (MCP). An assistant can check host status, metrics, and alerts, and invoke
predefined Lightkeeper commands where permitted. It cannot run arbitrary shell commands.

## How it works

Your MCP client starts `lightkeeper-mcp` as a local stdio process. It connects to `lightkeeper-core`
through the restricted `mcp.sock` Unix socket, either directly on the same machine or over SSH if the
core runs elsewhere. If that connection drops (for example an SSH channel close), `lightkeeper-mcp`
reconnects automatically and retries the current tool call once. Lightkeeper Core communicates with
the managed hosts and nothing extra is installed on them.

Lightkeeper GUI uses a separate, full-access `core.sock`. In **Preferences > MCP**, you configure
which hosts MCP can access and can limit each host to read-only operations or only allow commands
from specific modules. The core enforces these restrictions.

![Lightkeeper MCP topology: the MCP client connects through the restricted MCP socket, while the GUI uses the core socket](https://raw.githubusercontent.com/kalaksi/lightkeeper/develop/src/frontend/qt/images/mcp-topology.svg)

## Setup

Requires **lightkeeper-core 0.57.0 or newer**. MCP currently needs a running standalone
[`lightkeeper-core`](https://github.com/kalaksi/lightkeeper#remote-core), even when the core and MCP
client run on the same machine. The desktop app's embedded backend does not expose `mcp.sock` yet.

1. In the Lightkeeper GUI, open **Preferences > MCP**, enable MCP, and configure host access.
   Restart `lightkeeper-core` after enabling MCP.
2. Download `lightkeeper-mcp` for your platform from
   [GitHub Releases](https://github.com/kalaksi/lightkeeper-mcp/releases) and place the binary on
   the machine that runs your MCP client. If no prebuilt binary is available, see the source
   installation instructions below.
   - **Linux:** glibc 2.35+ (Ubuntu 22.04 / Debian 12 or newer).
   - **macOS:** if Gatekeeper blocks the binary, clear quarantine with
     `xattr -d com.apple.quarantine /path/to/lightkeeper-mcp`.
3. Configure your MCP client. In Lightkeeper's MCP preferences, select **Copy client config...**
   and add the snippet to your client's configuration. Set `command` to the installed binary's
   path (or just `lightkeeper-mcp` if it's on your MCP client's `PATH`), then fill in the connection settings:
   - **Local core:** Leave `LIGHTKEEPER_MCP_SSH_HOST` unset. Run your MCP client under an OS account
     that can access `mcp.sock` but not `core.sock`, since `core.sock` is only for trusted users.
   - **Remote core:** Supply the SSH settings and the path to `mcp.sock` on the core host.
     Use a dedicated SSH account with access to `mcp.sock` but not `core.sock`.

See the [setup guide](https://github.com/kalaksi/lightkeeper/blob/develop/doc/lightkeeper-mcp.md) for
local and remote client configuration, socket defaults, and dedicated SSH account setup.

### Install from source

From this repository, with Rust 1.89 or newer:

```sh
CARGO_TARGET_DIR="$PWD/target" cargo install --path .
```

Cargo installs the binary in `~/.cargo/bin` by default.

# License
Copyright © 2026 kalaksi@users.noreply.github.com.  
  
This software is licensed under GNU Affero General Public License 3 or later.  
**Alternative licensing is available. Please get in touch if your organization requires a different license.**
