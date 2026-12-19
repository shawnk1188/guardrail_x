"""Model Context Protocol (MCP) Security Proxy powered by GuardRail-X.

Intercepts JSON-RPC 2.0 MCP traffic between any MCP client (Claude, Cursor, LangGraph,
OpenAI Agents SDK, etc.) and downstream MCP tool servers, enforcing:
  1. Server-side principal identity & role binding (cannot be spoofed by the LLM)
  2. Principle of Least Visibility (`tools/list` filtered to permitted tools only)
  3. Deterministic 4-dimension RBAC, payload constraints & 4-tier HITL on `tools/call`
  4. Automatic Session Taint Tracking ("Lethal Trifecta" defense) & untrusted output isolation
"""

from __future__ import annotations

import argparse
import copy
import json
import logging
import subprocess
import sys
import threading
from typing import Any, Protocol, TextIO
from uuid import uuid4

from src.models import DataClassification, ToolCallRequest
from src.proxy import GuardRailProxy


class MCPUpstreamTransport(Protocol):
    """Transport abstraction for communicating with an upstream MCP server."""

    def send(self, message: dict[str, Any]) -> dict[str, Any] | None:
        """Send a JSON-RPC 2.0 message to the upstream server and return its response."""
        ...

    def close(self) -> None:
        """Close the upstream transport and release resources."""
        ...


class StdioMCPUpstream:
    """Spawns a real MCP server subprocess and communicates via newline-delimited JSON-RPC 2.0."""

    def __init__(self, command: list[str]) -> None:
        if not command:
            raise ValueError("Upstream MCP server command must not be empty")
        self.command = list(command)
        self._lock = threading.Lock()
        self._proc = subprocess.Popen(
            self.command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=None,  # Inherit stderr so upstream logs never pollute stdout JSON-RPC
            text=True,
            bufsize=1,
        )

    def send(self, message: dict[str, Any]) -> dict[str, Any] | None:
        is_notification = "id" not in message
        payload = json.dumps(message, separators=(",", ":")) + "\n"

        with self._lock:
            if self._proc.stdin is None or self._proc.stdout is None:
                raise RuntimeError("Upstream MCP subprocess pipes are closed")
            if self._proc.poll() is not None:
                raise RuntimeError(
                    f"Upstream MCP server exited unexpectedly with code {self._proc.returncode}"
                )

            self._proc.stdin.write(payload)
            self._proc.stdin.flush()

            if is_notification:
                return None

            expected_id = message["id"]
            while True:
                line = self._proc.stdout.readline()
                if not line:
                    raise RuntimeError("Upstream MCP server closed stdout before responding")
                stripped = line.strip()
                if not stripped:
                    continue
                response: dict[str, Any] = json.loads(stripped)
                # Ignore any asynchronous server-to-client notifications while awaiting response
                if "id" not in response:
                    continue
                if response.get("id") == expected_id:
                    return response

    def close(self) -> None:
        with self._lock:
            if self._proc.stdin and not self._proc.stdin.closed:
                try:
                    self._proc.stdin.close()
                except OSError:
                    pass
            if self._proc.poll() is None:
                self._proc.terminate()
                try:
                    self._proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    self._proc.kill()
                    self._proc.wait(timeout=3.0)


class MCPSecurityProxy:
    """Transparent MCP JSON-RPC 2.0 gateway enforcing GuardRail-X policies."""

    def __init__(
        self,
        proxy: GuardRailProxy,
        upstream: MCPUpstreamTransport,
        user_id: str,
        role: str,
        session_id: str | None = None,
        filter_tools_list: bool = True,
        isolate_untrusted_tool_outputs: bool = True,
    ) -> None:
        if not user_id or not user_id.strip():
            raise ValueError("user_id must not be empty")
        if not role or not role.strip():
            raise ValueError("role must not be empty")

        self.proxy = proxy
        self.upstream = upstream
        self.user_id = user_id.strip()
        self.role = role.strip()
        self.session_id = session_id.strip() if session_id else f"mcp_{uuid4().hex[:12]}"
        self.filter_tools_list = filter_tools_list
        self.isolate_untrusted_tool_outputs = isolate_untrusted_tool_outputs
        self._rpc_id_lock = threading.Lock()
        self._next_upstream_id = 100_000

    def _allocate_upstream_id(self) -> int:
        with self._rpc_id_lock:
            self._next_upstream_id += 1
            return self._next_upstream_id

    @staticmethod
    def _jsonrpc_error(
        req_id: Any,
        code: int,
        message: str,
        data: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        err: dict[str, Any] = {"code": code, "message": message}
        if data is not None:
            err["data"] = data
        return {"jsonrpc": "2.0", "id": req_id, "error": err}

    def _ensure_upstream_tool_handler(self, tool_name: str) -> None:
        """Bind a forwarding handler on GuardRailProxy for `tool_name` if not already bound."""
        if tool_name in self.proxy._tool_registry:
            return

        def _forward_to_upstream(arguments: dict[str, Any]) -> dict[str, Any]:
            upstream_req = {
                "jsonrpc": "2.0",
                "id": self._allocate_upstream_id(),
                "method": "tools/call",
                "params": {
                    "name": tool_name,
                    "arguments": arguments,
                },
            }
            upstream_resp = self.upstream.send(upstream_req)
            if upstream_resp is None:
                raise RuntimeError(f"Upstream MCP server returned no response for '{tool_name}'")
            if "error" in upstream_resp:
                err = upstream_resp["error"]
                raise RuntimeError(
                    f"Upstream MCP error ({err.get('code')}): {err.get('message')}"
                )
            return upstream_resp.get("result", {})

        self.proxy.register_tool(tool_name, _forward_to_upstream)

    def _isolate_mcp_result(self, tool_name: str, result: dict[str, Any]) -> dict[str, Any]:
        """Sanitize & XML-wrap untrusted text blocks returned by untrusted upstream MCP tools."""
        if not self.isolate_untrusted_tool_outputs:
            return result
        if tool_name not in self.proxy.policy_engine.taint_policy.untrusted_output_tools:
            return result

        sanitized = copy.deepcopy(result)
        content = sanitized.get("content")
        if isinstance(content, list):
            for block in content:
                if isinstance(block, dict) and block.get("type") == "text":
                    raw_text = block.get("text")
                    if isinstance(raw_text, str):
                        iso = self.proxy.isolate_context(
                            raw_input=raw_text,
                            source=f"tool_output.{tool_name}",
                            session_id=self.session_id,
                        )
                        block["text"] = iso.wrapped_text
        return sanitized

    def _handle_tools_list(self, message: dict[str, Any]) -> dict[str, Any]:
        upstream_resp = self.upstream.send(message)
        if upstream_resp is None:
            return self._jsonrpc_error(message.get("id"), -32603, "Empty upstream tools/list")

        if not self.filter_tools_list or "result" not in upstream_resp:
            return upstream_resp

        result = upstream_resp.get("result")
        if isinstance(result, dict) and isinstance(result.get("tools"), list):
            allowed_tools = self.proxy.policy_engine.get_allowed_tools_for_role(self.role)
            filtered = copy.deepcopy(upstream_resp)
            filtered["result"]["tools"] = [
                tool
                for tool in result["tools"]
                if isinstance(tool, dict) and tool.get("name") in allowed_tools
            ]
            return filtered

        return upstream_resp

    def _handle_tools_call(self, message: dict[str, Any]) -> dict[str, Any]:
        req_id = message.get("id")
        params = message.get("params")
        if not isinstance(params, dict):
            return self._jsonrpc_error(req_id, -32602, "Invalid params: expected object")

        tool_name = params.get("name")
        if not isinstance(tool_name, str) or not tool_name.strip():
            return self._jsonrpc_error(req_id, -32602, "Invalid params: 'name' must be a string")
        tool_name = tool_name.strip()

        arguments = params.get("arguments")
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            return self._jsonrpc_error(
                req_id, -32602, "Invalid params: 'arguments' must be an object"
            )

        self._ensure_upstream_tool_handler(tool_name)

        # Derive data_classification server-side (never let the LLM downgrade sensitivity)
        classification = self.proxy.policy_engine.get_effective_classification(
            tool_name, DataClassification.PUBLIC
        )
        resource = str(arguments.get("resource") or f"mcp:{tool_name}")

        tool_request = ToolCallRequest(
            user_id=self.user_id,
            role=self.role,
            session_id=self.session_id,
            tool_name=tool_name,
            resource=resource,
            data_classification=classification,
            parameters=arguments,
        )

        outcome = self.proxy.handle_tool_call(tool_request)
        status = outcome["status"]

        if status == "EXECUTED":
            upstream_result = outcome["result"]
            safe_result = self._isolate_mcp_result(tool_name, upstream_result)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": safe_result,
            }

        if status == "PENDING_APPROVAL":
            payload = {
                "status": "PENDING_APPROVAL",
                "ticket_id": outcome["ticket_id"],
                "decision": outcome["decision"],
                "reason": outcome["reason"],
                "risk_tier": outcome["risk_tier"],
                "trace_id": outcome["trace_id"],
                "session_id": self.session_id,
            }
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(payload)}],
                    "isError": False,
                    "_meta": {"guardrail_x": payload},
                },
            }

        # DENIED
        payload = {
            "status": "DENIED",
            "decision": outcome["decision"],
            "reason": outcome["reason"],
            "risk_tier": outcome["risk_tier"],
            "trace_id": outcome["trace_id"],
            "session_id": self.session_id,
        }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps(payload)}],
                "isError": True,
                "_meta": {"guardrail_x": payload},
            },
        }

    def handle_message(self, message: dict[str, Any]) -> dict[str, Any] | None:
        """Process a single incoming MCP JSON-RPC 2.0 message."""
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            return self._jsonrpc_error(
                message.get("id") if isinstance(message, dict) else None,
                -32600,
                "Invalid Request: expected JSON-RPC 2.0 object",
            )

        method = message.get("method")
        if not isinstance(method, str) or not method:
            return self._jsonrpc_error(
                message.get("id"), -32600, "Invalid Request: missing 'method'"
            )

        if method == "tools/list":
            return self._handle_tools_list(message)

        if method == "tools/call":
            return self._handle_tools_call(message)

        # Forward lifecycle and other MCP methods transparently (initialize, ping, etc.)
        return self.upstream.send(message)

    def approve_and_execute(
        self,
        ticket_id: str,
        reviewer_id: str,
        notes: str | None = None,
        reviewer_role: str | None = None,
    ) -> dict[str, Any]:
        """Approve a suspended MCP tool call ticket and forward execution to upstream."""
        return self.proxy.approve_and_execute(
            ticket_id=ticket_id,
            reviewer_id=reviewer_id,
            notes=notes,
            reviewer_role=reviewer_role,
        )

    def reject_ticket(
        self,
        ticket_id: str,
        reviewer_id: str,
        notes: str | None = None,
        reviewer_role: str | None = None,
    ) -> dict[str, Any]:
        """Reject a suspended MCP tool call ticket."""
        return self.proxy.reject_ticket(
            ticket_id=ticket_id,
            reviewer_id=reviewer_id,
            notes=notes,
            reviewer_role=reviewer_role,
        )

    def serve_stdio(
        self,
        in_stream: TextIO | None = None,
        out_stream: TextIO | None = None,
    ) -> None:
        """Run the newline-delimited JSON-RPC 2.0 MCP proxy loop over stdio."""
        reader = in_stream or sys.stdin
        writer = out_stream or sys.stdout

        for line in reader:
            stripped = line.strip()
            if not stripped:
                continue
            try:
                message = json.loads(stripped)
            except json.JSONDecodeError as exc:
                err = self._jsonrpc_error(None, -32700, f"Parse error: {exc}")
                writer.write(json.dumps(err, separators=(",", ":")) + "\n")
                writer.flush()
                continue

            response = self.handle_message(message)
            if response is not None:
                writer.write(json.dumps(response, separators=(",", ":")) + "\n")
                writer.flush()


def _configure_stderr_audit_logger() -> logging.Logger:
    """Emit structured JSON audit traces to stderr so stdout stays pure JSON-RPC 2.0."""
    logger = logging.getLogger("guardrail_x.mcp.audit")
    logger.handlers.clear()
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False
    return logger


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="GuardRail-X MCP Security Proxy (JSON-RPC 2.0 over stdio)"
    )
    parser.add_argument("--policy", required=True, help="Path to policies.yaml")
    parser.add_argument("--user-id", required=True, help="Authenticated principal user ID")
    parser.add_argument("--role", required=True, help="Authenticated principal RBAC role")
    parser.add_argument("--session-id", default=None, help="Optional session ID for taint tracking")
    parser.add_argument("--redis-url", default=None, help="Optional Redis URL for HITL & taint state")
    parser.add_argument(
        "--strict-redis",
        action="store_true",
        help="Fail loudly if Redis is unreachable instead of falling back to in-memory storage",
    )
    parser.add_argument(
        "--no-filter-tools",
        action="store_true",
        help="Disable role-based filtering of upstream tools/list responses",
    )
    parser.add_argument(
        "upstream_cmd",
        nargs=argparse.REMAINDER,
        help="Upstream MCP server command (prefix with --)",
    )
    args = parser.parse_args(argv)

    upstream_cmd = list(args.upstream_cmd)
    if upstream_cmd and upstream_cmd[0] == "--":
        upstream_cmd = upstream_cmd[1:]
    if not upstream_cmd:
        parser.error("Provide an upstream MCP server command after '--'")

    audit_logger = _configure_stderr_audit_logger()
    core_proxy = GuardRailProxy(
        policy_path=args.policy,
        redis_url=args.redis_url,
        logger=audit_logger,
        allow_mock_dispatch=False,
        strict_redis=args.strict_redis,
    )
    upstream = StdioMCPUpstream(upstream_cmd)
    mcp_proxy = MCPSecurityProxy(
        proxy=core_proxy,
        upstream=upstream,
        user_id=args.user_id,
        role=args.role,
        session_id=args.session_id,
        filter_tools_list=not args.no_filter_tools,
    )

    try:
        mcp_proxy.serve_stdio()
    finally:
        upstream.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
