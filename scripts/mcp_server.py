"""Minimal stdio MCP server. The only tool accepts bytes, never a path or URL."""
import base64
import json
import subprocess
import sys

from guard import MAX_INPUT, check

MAX_MESSAGE = 4 * ((MAX_INPUT + 2) // 3) + 4096
TOOL = {
    "name": "scan_untrusted_bytes",
    "description": "Inspect document or skill bytes locally. Return risk and evidence, never the extracted text.",
    "inputSchema": {
        "type": "object",
        "properties": {
            "kind": {"type": "string", "enum": ["skill", "document"]},
            "data_base64": {"type": "string", "maxLength": MAX_MESSAGE - 4096},
        },
        "required": ["kind", "data_base64"],
        "additionalProperties": False,
    },
    "annotations": {"readOnlyHint": True, "openWorldHint": False},
}


def call(params):
    if not isinstance(params, dict) or params.get("name") != TOOL["name"]:
        raise ValueError
    args = params.get("arguments")
    if not isinstance(args, dict) or set(args) != {"kind", "data_base64"}:
        raise ValueError
    if args["kind"] not in ("skill", "document") or not isinstance(args["data_base64"], str):
        raise ValueError
    try:
        data = base64.b64decode(args["data_base64"], validate=True)
        code, text = check(data, args["kind"] == "skill")
        if code == 2:
            text = "Do not proceed without human review.\n" + text
        return {"content": [{"type": "text", "text": text}], "isError": False}
    except (ValueError, OSError, subprocess.SubprocessError):
        return {"content": [{"type": "text", "text": "Scan failed. Do not proceed."}], "isError": True}


def serve():
    ready = False
    while line := sys.stdin.buffer.readline(MAX_MESSAGE + 1):
        if len(line) > MAX_MESSAGE:
            return 1
        reply = {"jsonrpc": "2.0", "id": None}
        try:
            request = json.loads(line)
            if not isinstance(request, dict) or request.get("jsonrpc") != "2.0":
                raise ValueError
            if "id" not in request:
                continue
            if type(request["id"]) not in (str, int):
                raise ValueError
            reply["id"] = request["id"]
            method = request.get("method")
            if method == "initialize":
                params = request.get("params")
                if not isinstance(params, dict):
                    raise ValueError
                version = params.get("protocolVersion")
                if version not in ("2025-11-25", "2025-06-18", "2025-03-26"):
                    version = "2025-11-25"
                reply["result"] = {"protocolVersion": version, "capabilities": {"tools": {}},
                                   "serverInfo": {"name": "doc-inject", "version": "0.2.1"}}
                ready = True
            elif method == "ping":
                reply["result"] = {}
            elif ready and method == "tools/list":
                reply["result"] = {"tools": [TOOL]}
            elif ready and method == "tools/call":
                reply["result"] = call(request.get("params"))
            else:
                reply["error"] = {"code": -32601, "message": "Method unavailable"}
        except (ValueError, RecursionError):
            reply["error"] = {"code": -32602, "message": "Invalid request"}
        print(json.dumps(reply, ensure_ascii=True), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(serve())
