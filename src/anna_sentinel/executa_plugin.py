#!/usr/bin/env python3
"""Anna Executa Plugin Entrypoint (JSON-RPC 2.0 over stdio: describe, invoke, health)."""

from __future__ import annotations

import json
import queue
import sys
import threading
import uuid
from collections.abc import Callable
from typing import Any

from anna_sentinel.a2ui_renderer import render_sentinel_surface
from anna_sentinel.checker import check_before_you_run
from anna_sentinel.second_opinion import ENERGY_ESTIMATE, TIME_ESTIMATE, Sampler
from anna_sentinel.mock_hub import generate_attestation_receipt, using_default_key, verify_attestation_receipt
from anna_sentinel.sentinel_server import _run_claim_check
from anna_sentinel.verifier_ast import audit_source


EXECUTA_MANIFEST: dict[str, Any] = {
    "name": "anna-sentinel",
    "display_name": "Anna Sentinel",
    "version": "1.2.2",
    "description": "Paste a command or script before you run it. Get one plain verdict: DANGEROUS, RISKY or LOOKS OK, with the flagged line, why, and a safer way. Also audits Python and checks claims against a source text.",
    "author": "Mike Anderson",
    "tools": [
        {
            "name": "check_before_you_run",
            "description": "Check a pasted terminal command or script (bash, zsh, PowerShell or Python) before the user runs it. Returns DANGEROUS, RISKY or LOOKS OK with the flagged lines, why, and a safer alternative. Rule and capability check that can miss things. The default check uses no AI model and costs 0 Energy. Only if the user explicitly asks for an AI second opinion on this check, set ai_second_opinion to true: it asks the user's Anna model once, can only raise the verdict, and has an estimated cost of " + ENERGY_ESTIMATE + ".",
            "parameters": [
                {"name": "text", "type": "string", "description": "The command or script exactly as pasted", "required": True},
                {"name": "ai_second_opinion", "type": "boolean", "description": "Opt in, off by default. Set to true only when the user explicitly asked for an AI second opinion on this check. Estimated cost: " + ENERGY_ESTIMATE + ", " + TIME_ESTIMATE + ". Leave it out otherwise (0 Energy).", "required": False},
            ],
        },
        {
            "name": "audit_code",
            "description": "Audit Python code using static AST checks. The receipt is signed with a public development key unless ANNA_SENTINEL_SECRET_KEY is set, so it is not proof of anything.",
            "parameters": [
                {"name": "source_code", "type": "string", "description": "Python source code", "required": True}
            ],
        },
        {
            "name": "verify_claims",
            "description": "Verify claim statements against source_text.",
            "parameters": [
                {"name": "claims", "type": "array", "description": "List of claim strings", "items_type": "string", "required": True},
                {"name": "source_text", "type": "string", "description": "Ground-truth text", "required": False},
            ],
        },
        {
            "name": "verify_receipt",
            "description": "Recompute the HMAC-SHA256 receipt for source_code. Only meaningful if you set your own signing key.",
            "parameters": [
                {"name": "source_code", "type": "string", "description": "Original source", "required": True},
                {"name": "receipt", "type": "object", "description": "Receipt object", "required": True},
            ],
        },
        {
            "name": "create_a2ui_card",
            "description": "Generate a declarative JSON review card for audit and claim results.",
            "parameters": [
                {"name": "source_code", "type": "string", "description": "Python source code", "required": True},
                {"name": "source_text", "type": "string", "description": "Ground-truth text", "required": False},
                {"name": "claims", "type": "array", "description": "List of claim strings", "items_type": "string", "required": False},
            ],
        },
    ],
    "credentials": [],
    "runtime": {"type": "binary"},
}


def opted_in(value: Any) -> bool:
    """Only an explicit yes turns the AI second opinion on. Anything else, a missing value included, means off."""
    return value is True or (isinstance(value, str) and value.strip().lower() in ("true", "yes", "on"))


def invoke_tool(tool: str, arguments: dict[str, Any], sampler: Sampler | None = None, invoke_id: str = "") -> dict[str, Any]:
    """Execute one Anna Executa tool call."""
    if tool == "check_before_you_run":
        text = str(arguments.get("text", ""))
        if not text.strip():
            return {"success": False, "error": "Paste the command or script to check in the text argument."}
        wants = opted_in(arguments.get("ai_second_opinion"))
        result = check_before_you_run(text, sampler=sampler if wants else None, invoke_id=invoke_id, ai_second_opinion=wants)
        return {"success": True, "data": result}

    if tool == "audit_code":
        src = str(arguments.get("source_code", ""))
        audit_res = audit_source(src).to_dict()
        receipt = generate_attestation_receipt(src)
        return {"success": True, "data": {"audit": audit_res, "attestation": receipt}}

    if tool == "verify_claims":
        offline = {k: v for k, v in arguments.items() if k != "use_model"}  # Ollama path is not offered here
        return {"success": True, "data": _run_claim_check(offline)}

    if tool == "verify_receipt":
        src = str(arguments.get("source_code", ""))
        receipt = arguments.get("receipt")
        return {"success": True, "data": {"valid": isinstance(receipt, dict) and verify_attestation_receipt(src, receipt), "signed_with_default_key": using_default_key()}}

    if tool == "create_a2ui_card":
        src = str(arguments.get("source_code", ""))
        claims = arguments.get("claims", [])
        offline = {k: v for k, v in arguments.items() if k != "use_model"}  # same rule as verify_claims
        qag_res = _run_claim_check(offline) if claims else None
        return {"success": True, "data": render_sentinel_surface(audit_source(src).to_dict(), qag_res)}

    raise ValueError(f"unknown tool: {tool}")


SAMPLING_TIMEOUT_S = 15.0  # matches TIME_ESTIMATE on the card


def handle_executa_request(req: dict[str, Any], state: dict[str, Any] | None = None,
                           sampler: Sampler | None = None) -> dict[str, Any]:
    """Handle one Anna Executa wire protocol request.

    `state` remembers whether the host negotiated protocol v2, which is the only way sampling is allowed. `sampler` is
    used for one invoke only when v2 was negotiated and the invoke carries `sampling_token` and `invoke_id`."""
    state = state if state is not None else {}
    method = req.get("method")
    params = req.get("params")
    params = params if isinstance(params, dict) else {}
    if method == "initialize":
        asked = str(params.get("protocolVersion") or "")
        v2 = asked.startswith("2")
        state["sampling"] = v2
        return {
            "result": {
                "protocolVersion": "2.0" if v2 or not asked else asked,
                "server_info": {"name": EXECUTA_MANIFEST["name"], "version": EXECUTA_MANIFEST["version"]},
                "serverInfo": {"name": EXECUTA_MANIFEST["name"], "version": EXECUTA_MANIFEST["version"]},
                "capabilities": {"sampling": {}} if v2 else {},
            }
        }
    if method == "describe":
        return {"result": EXECUTA_MANIFEST}
    if method == "health":
        return {"result": {"status": "ready"}}
    if method == "invoke":
        ctx = params.get("context") if isinstance(params.get("context"), dict) else {}
        usable = sampler if (state.get("sampling") and ctx.get("sampling_token") and ctx.get("invoke_id")) else None
        args = params.get("arguments")
        try:
            result = invoke_tool(str(params.get("tool", "")), args if isinstance(args, dict) else {}, usable, str(ctx.get("invoke_id") or ""))
            return {"result": result}
        except ValueError as exc:
            return {"error": {"code": -32601, "message": str(exc)}}
        except Exception as exc:  # noqa: BLE001
            return {"error": {"code": -32603, "message": str(exc)}}
    return {"error": {"code": -32601, "message": f"unknown method: {method}"}}


class StdioHost:
    """One reader thread splits stdin into host requests and responses to our own reverse RPC calls.

    A message with a `method` is a request. A message with only `id` and `result` or `error` answers a reverse call.
    Stdout carries frames only, written under one lock."""

    def __init__(self, stdin: Any, stdout: Any) -> None:
        self._out = stdout
        self._lock = threading.Lock()
        self._requests: queue.Queue[dict[str, Any] | None] = queue.Queue()
        self._pending: dict[str, queue.Queue[dict[str, Any]]] = {}
        threading.Thread(target=self._read, args=(stdin,), daemon=True).start()

    def _read(self, stdin: Any) -> None:
        for line in stdin:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError as exc:
                self.send({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}})
                continue
            if isinstance(msg, dict) and "method" not in msg and ("result" in msg or "error" in msg):
                waiter = self._pending.pop(str(msg.get("id")), None)
                if waiter is not None:
                    waiter.put(msg)
                continue
            self._requests.put(msg if isinstance(msg, dict) else {})
        for waiter in list(self._pending.values()):  # stdin closed: stop waiting for answers that cannot come
            waiter.put({"error": "host closed the connection"})
        self._requests.put(None)

    def send(self, obj: dict[str, Any]) -> None:
        with self._lock:
            self._out.write(json.dumps(obj) + "\n")
            self._out.flush()

    def next_request(self) -> dict[str, Any] | None:
        return self._requests.get()

    def sampler(self, params: dict[str, Any]) -> dict[str, Any]:
        """Send sampling/createMessage and wait for the host's answer. Raises on error or timeout."""
        rid = str(uuid.uuid4())
        waiter: queue.Queue[dict[str, Any]] = queue.Queue()
        self._pending[rid] = waiter
        self.send({"jsonrpc": "2.0", "id": rid, "method": "sampling/createMessage", "params": params})
        try:
            reply = waiter.get(timeout=SAMPLING_TIMEOUT_S)
        except queue.Empty:
            raise TimeoutError("sampling timed out") from None
        finally:
            self._pending.pop(rid, None)
        if "error" in reply:
            raise RuntimeError(str(reply["error"]))
        return reply["result"]


def main() -> None:
    """Serve requests until stdin closes. Stdout carries frames only."""
    sys.stdin.reconfigure(encoding="utf-8", errors="replace")  # a bad byte becomes a parse error, not a dead reader
    sys.stdout.reconfigure(encoding="utf-8")
    host = StdioHost(sys.stdin, sys.stdout)
    state: dict[str, Any] = {}
    while (req := host.next_request()) is not None:
        try:
            payload = handle_executa_request(req, state, host.sampler)
        except Exception as exc:  # noqa: BLE001  one bad request must not end the session
            payload = {"error": {"code": -32603, "message": str(exc)}}
        host.send({"jsonrpc": "2.0", "id": req.get("id"), **payload})


if __name__ == "__main__":
    main()
