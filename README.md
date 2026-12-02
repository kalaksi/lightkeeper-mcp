# Lightkeeper MCP

Lightkeeper MCP is a Model Context Protocol (MCP) server for [Lightkeeper](https://github.com/kalaksi/lightkeeper).
It lets AI agents view host status, monitors, metrics, and alerts through `lightkeeper-core`.

- **Read-only** - Tools only read data. Nothing is changed on the managed hosts.
- **Local or remote** - Connects to a local core through a Unix socket or to a remote core over SSH.
- **No extra daemons** - Runs on the agent machine over stdio. Managed hosts stay agentless.

# License
Copyright © 2026 kalaksi@users.noreply.github.com.  
  
This software is licensed under GNU Affero General Public License 3 or later.  
**Dual-licensing is possible if your organization needs something else than AGPL. Get in contact.**  
