"""Live monitoring: a local status page over the latest run snapshot."""

from __future__ import annotations

import html
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def render_status_page(output_root: Path) -> str:
    status_path = output_root / "latest_status.json"
    status: dict = {}
    if status_path.exists():
        try:
            status = json.loads(status_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            status = {"state": "status file unreadable"}
    trace_tail = ""
    trace_path = status.get("trace_path")
    if trace_path and Path(str(trace_path)).exists():
        lines = Path(str(trace_path)).read_text(encoding="utf-8").splitlines()
        trace_tail = "\n".join(lines[-12:])
    rows = "".join(
        f"<tr><th>{html.escape(str(k))}</th><td>{html.escape(str(v))}</td></tr>"
        for k, v in sorted(status.items())
    )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="refresh" content="2">
<title>Gatekeeper live status</title>
<style>body{{font-family:system-ui,sans-serif;margin:2rem;max-width:60rem}}
table{{border-collapse:collapse}}th,td{{border:1px solid #ccc;padding:.4rem .7rem;text-align:left}}
pre{{background:#111;color:#eee;padding:1rem;overflow:auto}}</style></head>
<body><h1>Gatekeeper live status</h1>
<p>Read-only view. Refreshes every 2 seconds. Kill switch: create a STOP file in the output directory or run the stop command.</p>
<table>{rows or '<tr><td>No run yet. Run the demo first.</td></tr>'}</table>
<h2>Trace tail</h2><pre>{html.escape(trace_tail) or 'No trace yet.'}</pre>
</body></html>"""


def serve(output_root: Path, port: int = 8765) -> None:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802 - stdlib API name
            body = render_status_page(output_root).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args: object) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"Gatekeeper status page: http://127.0.0.1:{port}/  (Ctrl+C to stop)")
    server.serve_forever()
