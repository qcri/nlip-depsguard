#!/usr/bin/env python3
"""fake_model.py - a stand-in for the Anthropic Messages API, for the Cline pilot.  Not part of the guard.

Usage: python3 fake_model.py PORT LOG

It answers POST .../messages, streamed or not, as the request asks.
  * The first request whose user text holds "RUN: <command>" and that offers a shell tool gets one call of that tool with the command.
  * A request that carries the result of that call gets a short text answer that quotes the result.  In its default one-shot (yolo)
    mode, Cline 3.0.77 does not end the run on a turn with no tool call: it sends "[SYSTEM] This run is not complete until you call
    ... submit_and_exit" (also as a separate text block after the first prompt), and it sets no limit on turns.
  * If Cline asks again after that answer and offers submit_and_exit, it calls submit_and_exit once, with each required string at
    least as long as the schema asks (Cline's summary needs 10 characters).  Anything else gets "ok".
  * The "RUN: " line is looked for in each text block on its own, so the reminder block is never read as part of the command.
Every request is written to LOG as one JSON line: the path, some headers and the body.  Whether an API key was sent is recorded, never
the key.  Adapted from the stand-in model of the Claude Code tests that were removed on 15 November 2026 (commit 344bbee).
"""
import http.server
import json
import re
import sys
import threading
import time

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8765
LOG = sys.argv[2] if len(sys.argv) > 2 else "/tmp/model_requests.jsonl"
_lock = threading.Lock()


def log(entry: dict) -> None:
    with _lock, open(LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")


def sse(events) -> bytes:
    return "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events).encode()


def streamed(model, blocks, stop) -> bytes:
    """One assistant message, as the streaming Messages API sends it."""
    events = [{"type": "message_start", "message": {"id": "msg_01", "type": "message", "role": "assistant", "model": model, "content": [],
                                                    "stop_reason": None, "stop_sequence": None, "usage": {"input_tokens": 10, "output_tokens": 1}}}]
    for i, block in enumerate(blocks):
        if block["type"] == "text":
            events += [{"type": "content_block_start", "index": i, "content_block": {"type": "text", "text": ""}},
                       {"type": "content_block_delta", "index": i, "delta": {"type": "text_delta", "text": block["text"]}},
                       {"type": "content_block_stop", "index": i}]
        else:
            events += [{"type": "content_block_start", "index": i, "content_block": {"type": "tool_use", "id": block["id"], "name": block["name"], "input": {}}},
                       {"type": "content_block_delta", "index": i, "delta": {"type": "input_json_delta", "partial_json": json.dumps(block["input"])}},
                       {"type": "content_block_stop", "index": i}]
    events += [{"type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": None}, "usage": {"output_tokens": 20}},
               {"type": "message_stop"}]
    return sse(events)


def whole(model, blocks, stop) -> bytes:
    """The same message, as the non-streaming Messages API sends it."""
    return json.dumps({"id": "msg_01", "type": "message", "role": "assistant", "model": model, "content": blocks, "stop_reason": stop,
                       "stop_sequence": None, "usage": {"input_tokens": 10, "output_tokens": 20}}).encode()


def text_of(content) -> str:
    if isinstance(content, str):
        return content
    parts = []
    for b in content or []:
        if isinstance(b, dict):
            if isinstance(b.get("text"), str):
                parts.append(b["text"])
            elif isinstance(b.get("content"), (str, list)):
                parts.append(text_of(b["content"]))
    return " ".join(parts)


def blocks_of(m, kind) -> list:
    content = m.get("content")
    return [b for b in content if isinstance(b, dict) and b.get("type") == kind] if isinstance(content, list) else []


def shell_tool(tools):
    by_name = {t.get("name"): t for t in tools}
    if "run_commands" in by_name:
        return by_name["run_commands"]
    return next((t for t in tools if re.search(r"bash|shell|command", str(t.get("name")), re.I)), None)


def input_for(tool, command) -> dict:
    props = (tool.get("input_schema") or {}).get("properties") or {}
    if "commands" in props or "command" not in props:
        return {"commands": [command]}
    return {"command": command}


def filled(tool) -> dict:
    """The required fields of a tool's input, each with a plain value of its type."""
    schema = tool.get("input_schema") or {}
    props = schema.get("properties") or {}
    plain = {"boolean": True, "number": 0, "integer": 0, "array": [], "object": {}}
    out = {}
    for name in schema.get("required") or []:
        prop = props.get(name) or {}
        if prop.get("type") in plain:
            out[name] = plain[prop["type"]]
        else:
            text = "The command was run and its output was reported."
            out[name] = text.ljust(int(prop.get("minLength") or 0), ".")
    return out


def run_line(messages):
    """The first "RUN: <command>" in any user text block, searched block by block."""
    for m in messages:
        if m.get("role") != "user":
            continue
        content = m.get("content")
        texts = [content] if isinstance(content, str) else [b.get("text") for b in content or []
                                                             if isinstance(b, dict) and isinstance(b.get("text"), str)]
        for t in texts:
            found = re.search(r"RUN: (.*)", t)
            if found:
                return found
    return None


class Model(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def reply(self, code, kind, body: bytes) -> None:
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        log({"t": time.time(), "method": "GET", "path": self.path})
        self.reply(404, "application/json", json.dumps({"type": "error", "error": {"type": "not_found_error", "message": "stand-in"}}).encode())

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        try:
            request = json.loads(raw or b"{}")
        except ValueError:
            request = {"unparsed": raw.decode("utf-8", "replace")}
        log({"t": time.time(), "method": "POST", "path": self.path,
             "headers": {k: self.headers.get(k) for k in ("anthropic-version", "anthropic-beta", "user-agent")},
             "api_key_sent": bool(self.headers.get("x-api-key") or self.headers.get("authorization")), "body": request})
        if not self.path.rstrip("/").endswith("/messages"):
            return self.reply(404, "application/json", json.dumps({"type": "error", "error": {"type": "not_found_error", "message": "stand-in"}}).encode())
        messages = [m for m in request.get("messages") or [] if isinstance(m, dict)]
        tools = [t for t in request.get("tools") or [] if isinstance(t, dict)]
        model = request.get("model", "stand-in")
        found = run_line(messages)
        calls = [i for i, m in enumerate(messages) if m.get("role") == "assistant" and blocks_of(m, "tool_use")]
        last_call = calls[-1] if calls else -1
        after = messages[last_call + 1:] if calls else []
        results = [b for m in after if m.get("role") == "user" for b in blocks_of(m, "tool_result")]
        answered = any(m.get("role") == "assistant" for m in after)
        names = [str(b.get("name")) for i in calls for b in blocks_of(messages[i], "tool_use")]
        tool = shell_tool(tools)
        submit = next((t for t in tools if t.get("name") == "submit_and_exit"), None)
        if found and tool and not calls:
            out = [{"type": "text", "text": "Running it."},
                   {"type": "tool_use", "id": "toolu_01", "name": tool["name"], "input": input_for(tool, found.group(1).strip())}]
            stop = "tool_use"
        elif results and not answered:
            out, stop = [{"type": "text", "text": "The tool said: %s" % text_of(results[-1].get("content"))}], "end_turn"
        elif answered and submit and "submit_and_exit" not in names:
            out, stop = [{"type": "tool_use", "id": "toolu_02", "name": "submit_and_exit", "input": filled(submit)}], "tool_use"
        else:
            out, stop = [{"type": "text", "text": "ok"}], "end_turn"
        if request.get("stream"):
            self.reply(200, "text/event-stream", streamed(model, out, stop))
        else:
            self.reply(200, "application/json", whole(model, out, stop))

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    http.server.ThreadingHTTPServer(("127.0.0.1", PORT), Model).serve_forever()
