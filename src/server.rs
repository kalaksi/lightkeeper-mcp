/*
 * SPDX-FileCopyrightText: Copyright (C) 2026 kalaksi@users.noreply.github.com
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

use std::collections::HashSet;
use std::future::Future;
use std::sync::Mutex;

use rmcp::{
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{
        ErrorData as McpError,
        ListResourcesResult,
        ReadResourceRequestParams,
        ReadResourceResult,
        Resource,
        ResourceContents,
        ServerCapabilities,
        ServerConfig,
    },
    schemars,
    service::RequestContext,
    tool,
    tool_handler,
    tool_router,
    ErrorData,
    RoleServer,
    ServerHandler,
};
use lightkeeper::enums::Criticality;
use lightkeeper::metrics::lmserver::LMSResponse;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::connection::ConnectionConfig;
use crate::wire::{CoreClient, CoreError, McpAccessMode};

const HOSTS_RESOURCE_URI: &str = "lightkeeper://hosts";
const HOST_STATUS_URI_PREFIX: &str = "lightkeeper://hosts/";
const HOST_STATUS_URI_SUFFIX: &str = "/status";

struct CoreSession {
    client: Option<CoreClient>,
    last_error: Option<String>,
}

pub struct LightkeeperMcp {
    config: ConnectionConfig,
    core: Mutex<CoreSession>,
    tool_router: ToolRouter<Self>,
}

impl LightkeeperMcp {
    /// Connects if possible. A failed core connection is stored and returned from later tool calls.
    pub fn start(config: ConnectionConfig) -> Self {
        let (client, last_error) = match config.connect_core() {
            Ok(client) => (Some(client), None),
            Err(error) => {
                eprintln!("{error}");
                (None, Some(error))
            }
        };
        Self {
            config,
            core: Mutex::new(CoreSession { client, last_error }),
            tool_router: Self::tool_router(),
        }
    }

    /// Core calls block on socket reads (up to minutes for invocations), so run them off the async worker.
    /// On transport loss, reconnects (with backoff) and retries the action once.
    fn with_core<T>(&self, mut action: impl FnMut(&mut CoreClient) -> Result<T, CoreError>) -> Result<T, String> {
        tokio::task::block_in_place(|| {
            let mut session = self.core.lock().map_err(|_| "core client lock poisoned".to_string())?;
            if session.client.is_none() {
                match self.config.connect_core() {
                    Ok(client) => {
                        session.client = Some(client);
                        session.last_error = None;
                    }
                    Err(error) => {
                        session.last_error = Some(error.clone());
                        return Err(error);
                    }
                }
            }
            let reconnect_error = {
                let Some(core) = session.client.as_mut()
                else {
                    return Err(session.last_error.clone().unwrap_or_else(|| "lightkeeper-core is unavailable".to_string()));
                };
                match action(core) {
                    Ok(value) => return Ok(value),
                    Err(CoreError::Other(message)) => return Err(message),
                    Err(CoreError::Transport(error)) => match core.reconnect() {
                        Ok(()) => return action(core).map_err(|error| error.to_string()),
                        Err(reconnect_error) => format!("{error}; reconnect failed: {reconnect_error}"),
                    },
                }
            };
            session.client = None;
            session.last_error = Some(reconnect_error.clone());
            Err(reconnect_error)
        })
    }
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct HostArg {
    /// Host id as shown by list_hosts / get_capabilities.
    host: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct RefreshMonitorsArg {
    /// Host id as shown by list_hosts / get_capabilities.
    host: String,
    /// Optional monitor category. When omitted, refreshes all MCP-allowed monitors for the host.
    #[serde(default)]
    category: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct MetricsArg {
    /// Host id as shown by list_hosts / get_capabilities.
    host: String,
    /// Monitor id allowed for this host over MCP.
    monitor: String,
    /// Range start as Unix seconds.
    start_time: i64,
    /// Range end as Unix seconds. At most 31 days after start_time.
    end_time: i64,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct AlertsArg {
    /// Host id as shown by list_hosts / get_capabilities.
    host: String,
    /// Optional monitor id. When omitted, returns alerts for all monitors on the host.
    #[serde(default)]
    monitor: Option<String>,
    /// Optional search text filter.
    #[serde(default)]
    search: String,
    /// Range start as Unix seconds.
    start_time: i64,
    /// Range end as Unix seconds. At most 31 days after start_time.
    end_time: i64,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct AllAlertsArg {
    /// Optional search text filter.
    #[serde(default)]
    search: String,
    /// Range start as Unix seconds.
    start_time: i64,
    /// Range end as Unix seconds. At most 31 days after start_time.
    end_time: i64,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct ExecuteCommandArg {
    /// Host id as shown by list_hosts / get_capabilities.
    host: String,
    /// Command id allowed for this host over MCP (see list_commands).
    command: String,
    /// Positional parameters. For commands with a parent monitor, these must start with the `command_params`
    /// of a data point from that monitor (see get_host_status), followed by user parameters in capability order.
    #[serde(default)]
    parameters: Vec<String>,
}

#[tool_router]
impl LightkeeperMcp {
    /// List hosts exposed to MCP with effective access mode and live status summary.
    #[tool(
        name = "list_hosts",
        description = "List hosts available over MCP with mode, status, platform, groups, and criticality counts.",
        annotations(read_only_hint = true)
    )]
    fn list_hosts(&self) -> Result<String, String> {
        self.with_core(|core| {
            let capabilities = core.get_mcp_capabilities()?;
            let mut hosts = Vec::new();
            for host in capabilities.hosts.iter().filter(|host| host.mode != McpAccessMode::Off) {
                // When MCP is disabled, status RPCs are denied; return capability fields only.
                let live = if capabilities.enabled {
                    match core.get_mcp_host_status(&host.host_id) {
                        Ok(status) => Some(status),
                        Err(_) => None,
                    }
                }
                else {
                    None
                };
                hosts.push(json!({
                    "host_id": host.host_id,
                    "mode": host.mode.as_str(),
                    "status": live.as_ref().map(|status| status.status).unwrap_or_default(),
                    "platform": live.as_ref().map(|status| &status.platform),
                    "groups": live.as_ref().map(|status| status.groups.clone()).unwrap_or_default(),
                    "monitor_count": host.monitors.len(),
                    "command_count": host.commands.len(),
                    "critical_count": live.as_ref().map(|status| status.critical_count).unwrap_or(0),
                    "warning_count": live.as_ref().map(|status| status.warning_count).unwrap_or(0),
                    "error_count": live.as_ref().map(|status| status.error_count).unwrap_or(0),
                }));
            }
            Ok(serde_json::to_string(&json!({
                "enabled": capabilities.enabled,
                "hosts": hosts,
            }))?)
        })
    }

    /// Full MCP capability view from core (hosts, monitors, commands).
    #[tool(
        name = "get_capabilities",
        description = "Fetch the core MCP capability view (hosts, allowed monitors/commands).",
        annotations(read_only_hint = true)
    )]
    fn get_capabilities(&self) -> Result<String, String> {
        self.with_core(|core| {
            let capabilities = core.get_mcp_capabilities()?;
            Ok(serde_json::to_string(&capabilities)?)
        })
    }

    /// List allowed commands for one host from the capability view.
    #[tool(
        name = "list_commands",
        description = "List MCP-allowed commands for a host (id, access, description, mutating, user_parameters).",
        annotations(read_only_hint = true)
    )]
    fn list_commands(&self, Parameters(HostArg { host }): Parameters<HostArg>) -> Result<String, String> {
        self.with_core(|core| {
            let capabilities = core.get_mcp_capabilities()?;
            let Some(host_caps) = capabilities.hosts.iter().find(|entry| entry.host_id == host)
            else {
                return Err(format!("host '{host}' not found in MCP capabilities").into());
            };
            let commands: Vec<_> = host_caps
                .commands
                .iter()
                .map(|command| {
                    let mutating = matches!(command.access.as_str(), "write" | "delete");
                    json!({
                        "id": command.id,
                        "access": command.access,
                        "description": command.description,
                        "mutating": mutating,
                        "user_parameters": command.user_parameters,
                    })
                })
                .collect();
            Ok(serde_json::to_string(&commands)?)
        })
    }

    /// List allowed monitors for one host from the capability view.
    #[tool(
        name = "list_monitors",
        description = "List MCP-allowed monitors for a host (id, access, description).",
        annotations(read_only_hint = true)
    )]
    fn list_monitors(&self, Parameters(HostArg { host }): Parameters<HostArg>) -> Result<String, String> {
        self.with_core(|core| {
            let capabilities = core.get_mcp_capabilities()?;
            let Some(host_caps) = capabilities.hosts.iter().find(|entry| entry.host_id == host)
            else {
                return Err(format!("host '{host}' not found in MCP capabilities").into());
            };
            Ok(serde_json::to_string(&host_caps.monitors)?)
        })
    }

    /// Live monitor values and criticality for one host.
    #[tool(
        name = "get_host_status",
        description = "Fetch live status for a host (status, platform, groups, monitor values, criticality counts).",
        annotations(read_only_hint = true)
    )]
    fn get_host_status(&self, Parameters(HostArg { host }): Parameters<HostArg>) -> Result<String, String> {
        self.with_core(|core| {
            let status = core.get_mcp_host_status(&host)?;
            Ok(serde_json::to_string(&status)?)
        })
    }

    /// Trigger a monitor refresh, wait for owned invocations, then return live status.
    #[tool(
        name = "refresh_monitors",
        description = "Refresh MCP-allowed monitors for a host (optional category), wait for completion, then return get_host_status.",
        annotations(read_only_hint = true)
    )]
    fn refresh_monitors(
        &self,
        Parameters(RefreshMonitorsArg { host, category }): Parameters<RefreshMonitorsArg>,
    ) -> Result<String, String> {
        self.with_core(|core| {
            let invocation_ids = match category.as_deref().filter(|value| !value.is_empty()) {
                Some(category) => core.refresh_monitors_of_category(&host, category)?,
                None => core.refresh_host_monitors(&host)?,
            };
            core.await_invocations(&invocation_ids)?;
            let status = core.get_mcp_host_status(&host)?;
            Ok(serde_json::to_string(&json!({
                "invocation_ids": invocation_ids,
                "status": status,
            }))?)
        })
    }

    /// Fetch lmserver metric history for one monitor.
    #[tool(
        name = "get_metrics",
        description = "Fetch metric history for a host monitor (Unix start_time/end_time).",
        annotations(read_only_hint = true)
    )]
    fn get_metrics(
        &self,
        Parameters(MetricsArg { host, monitor, start_time, end_time }): Parameters<MetricsArg>,
    ) -> Result<String, String> {
        self.with_core(|core| {
            let response = core.get_metrics(&host, &monitor, start_time, end_time)?;
            lms_response_json(&response)
        })
    }

    /// Fetch lmserver alert history for one host (optional monitor).
    #[tool(
        name = "get_alerts",
        description = "Fetch alert history for a host (optional monitor/search, Unix start_time/end_time). \
             Alert from_level/to_level are Criticality names (e.g. Warning, Critical).",
        annotations(read_only_hint = true)
    )]
    fn get_alerts(
        &self,
        Parameters(AlertsArg {
            host,
            monitor,
            search,
            start_time,
            end_time,
        }): Parameters<AlertsArg>,
    ) -> Result<String, String> {
        let monitor = monitor.unwrap_or_default();
        self.with_core(|core| {
            let response = core.get_alerts(&host, &monitor, &search, start_time, end_time)?;
            lms_response_json(&response)
        })
    }

    /// Fetch lmserver alert history across MCP-exposed hosts.
    #[tool(
        name = "get_all_alerts",
        description = "Fetch alert history across MCP-exposed hosts (optional search, Unix start_time/end_time). \
             Alert from_level/to_level are Criticality names (e.g. Warning, Critical).",
        annotations(read_only_hint = true)
    )]
    fn get_all_alerts(
        &self,
        Parameters(AllAlertsArg { search, start_time, end_time }): Parameters<AllAlertsArg>,
    ) -> Result<String, String> {
        self.with_core(|core| {
            let capabilities = core.get_mcp_capabilities()?;
            let allowed: HashSet<_> = capabilities
                .hosts
                .iter()
                .filter(|host| host.mode != McpAccessMode::Off)
                .map(|host| host.host_id.clone())
                .collect();
            let mut response = core.get_alerts("", "", &search, start_time, end_time)?;
            response.alerts.retain(|alert| allowed.contains(&alert.host_id));
            lms_response_json(&response)
        })
    }

    /// Execute an MCP-allowed read command and wait for the compact InvocationEvent result.
    #[tool(
        name = "run_read_command",
        description = "Run an MCP-allowed command with read access on a host and return its result. \
             Use execute_command for write/delete commands. Output may be truncated.",
        annotations(title = "Run read command", read_only_hint = true)
    )]
    fn run_read_command(
        &self,
        Parameters(ExecuteCommandArg { host, command, parameters }): Parameters<ExecuteCommandArg>,
    ) -> Result<String, String> {
        self.run_command(host, command, parameters, true)
    }

    /// Execute any MCP-allowed command and wait for the compact InvocationEvent result.
    #[tool(
        name = "execute_command",
        description = "Execute an MCP-allowed command on a host and return its result. Prefer run_read_command \
             for read access. Check list_commands access (read/write/delete) before calling; core enforces \
             the allowlist. Output may be truncated.",
        annotations(title = "Execute command", read_only_hint = false, destructive_hint = true)
    )]
    fn execute_command(
        &self,
        Parameters(ExecuteCommandArg { host, command, parameters }): Parameters<ExecuteCommandArg>,
    ) -> Result<String, String> {
        self.run_command(host, command, parameters, false)
    }
}

impl LightkeeperMcp {
    fn run_command(&self, host: String, command: String, parameters: Vec<String>, read_only: bool) -> Result<String, String> {
        self.with_core(|core| {
            let capabilities = core.get_mcp_capabilities()?;
            let Some(host_caps) = capabilities.hosts.iter().find(|entry| entry.host_id == host)
            else {
                return Err(format!("host '{host}' not found in MCP capabilities").into());
            };
            if host_caps.mode == McpAccessMode::Off {
                return Err(format!("host '{host}' MCP access is off").into());
            }
            let Some(command_caps) = host_caps.commands.iter().find(|entry| entry.id == command)
            else {
                return Err(format!("command '{command}' is not allowed on host '{host}'").into());
            };
            if read_only && command_caps.access != "read" {
                return Err(format!(
                    "command '{command}' has {} access; use execute_command",
                    command_caps.access
                )
                .into());
            }
            let invocation_id = core.execute_command(&host, &command, &parameters)?;
            let event = core.await_command_invocation(invocation_id)?;
            Ok(serde_json::to_string(&json!({
                "command_id": command,
                "access": command_caps.access,
                "event": event,
            }))?)
        })
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for LightkeeperMcp {
    fn get_info(&self) -> ServerConfig {
        let capabilities = ServerCapabilities::builder().enable_tools().enable_resources().build();
        ServerConfig::new(capabilities).with_instructions(
            "Lightkeeper MCP tools and resources. Use list_hosts / get_capabilities / list_commands \
             before running commands: run_read_command for read access, execute_command for write/delete. \
             Core enforces the allowlist. Prefer get_host_status or lightkeeper:// resources for live state.",
        )
    }

    fn list_resources(
        &self,
        _request: Option<rmcp::model::PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<ListResourcesResult, McpError>> + Send + '_ {
        async move {
            let hosts_resource = Resource::new(HOSTS_RESOURCE_URI, "hosts")
                .with_description("MCP-exposed hosts (same payload as list_hosts)")
                .with_mime_type("application/json");
            let Ok(capabilities) = self.with_core(|core| Ok(core.get_mcp_capabilities()?))
            else {
                return Ok(ListResourcesResult::with_all_items(vec![hosts_resource]));
            };
            let mut resources = vec![hosts_resource];
            for host in capabilities.hosts.iter().filter(|host| host.mode != McpAccessMode::Off) {
                let uri = format!("{HOST_STATUS_URI_PREFIX}{}{HOST_STATUS_URI_SUFFIX}", host.host_id);
                resources.push(
                    Resource::new(uri, format!("{}-status", host.host_id))
                        .with_title(format!("{} status", host.host_id))
                        .with_description("Live monitor status for one MCP host")
                        .with_mime_type("application/json"),
                );
            }
            Ok(ListResourcesResult::with_all_items(resources))
        }
    }

    fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<rmcp::model::ReadResourceResponse, McpError>> + Send + '_ {
        async move {
            let text = if request.uri == HOSTS_RESOURCE_URI {
                self.list_hosts().map_err(|error| ErrorData::internal_error(error, None))?
            }
            else if let Some(host_id) = host_status_resource_host(&request.uri) {
                self.get_host_status(Parameters(HostArg { host: host_id.to_string() }))
                    .map_err(|error| ErrorData::internal_error(error, None))?
            }
            else {
                return Err(ErrorData::resource_not_found(format!("unknown resource '{}'", request.uri), None));
            };
            Ok(ReadResourceResult::new(vec![ResourceContents::text(text, request.uri)]).into())
        }
    }
}

fn host_status_resource_host(uri: &str) -> Option<&str> {
    let rest = uri.strip_prefix(HOST_STATUS_URI_PREFIX)?;
    let host_id = rest.strip_suffix(HOST_STATUS_URI_SUFFIX)?;
    if host_id.is_empty() || host_id.contains('/') {
        None
    }
    else {
        Some(host_id)
    }
}

/// lmserver stores Criticality as u8; expose names in MCP JSON like the GUI alert history.
fn criticality_name(level: u8) -> String {
    Criticality::try_from(level)
        .map(|criticality| criticality.to_string())
        .unwrap_or_else(|_| level.to_string())
}

fn lms_response_json(response: &LMSResponse) -> Result<String, CoreError> {
    let alerts: Vec<Value> = response
        .alerts
        .iter()
        .map(|alert| {
            json!({
                "time": alert.time,
                "host_id": alert.host_id,
                "monitor_id": alert.monitor_id,
                "entry_id": alert.entry_id,
                "label": alert.label,
                "value": alert.value,
                "from_level": criticality_name(alert.from_level),
                "to_level": criticality_name(alert.to_level),
            })
        })
        .collect();
    Ok(serde_json::to_string(&json!({
        "request_id": response.request_id,
        "lag": response.lag,
        "metrics": response.metrics,
        "alerts": alerts,
        "errors": response.errors,
    }))?)
}
