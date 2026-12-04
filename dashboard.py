#!/usr/bin/env python3
"""
Local Web Dashboard for Email Header & Spoofing Checker
Serves a lightweight HTML summary of .eml files in a samples directory
and includes an interactive form to paste and analyze raw email headers.
Uses Python's standard library only.
"""

import argparse
import html
from email import policy
from email.parser import BytesParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from header_checker import analyze_headers, parse_eml

MAX_FORM_BYTES = 1_048_576  # 1 MB safety cap for pasted input


def parse_raw_text(raw_text: str):
    """Parse pasted raw email headers or .eml content into an EmailMessage."""
    normalized = raw_text.lstrip("\r\n")
    return BytesParser(policy=policy.default).parsebytes(normalized.encode("utf-8", errors="replace"))


def collect_reports(samples_dir: Path) -> list[tuple[str, dict]]:
    """Parse and analyze all .eml files in the target directory."""
    reports: list[tuple[str, dict]] = []
    if not samples_dir.is_dir():
        return reports

    for eml_path in sorted(samples_dir.glob("*.eml")):
        msg = parse_eml(eml_path)
        report = analyze_headers(msg)
        reports.append((eml_path.name, report))
    return reports


def format_badge(risk_level: str, score: int) -> str:
    """Return an HTML pill badge for the risk level."""
    badge_colors = {
        "LOW": ("#166534", "#dcfce7"),
        "MEDIUM": ("#92400e", "#fef3c7"),
        "HIGH": ("#991b1b", "#fee2e2"),
    }
    fg, bg = badge_colors.get(risk_level, ("#1f2937", "#e5e7eb"))
    return (
        f'<span style="display:inline-block;padding:4px 10px;border-radius:12px;'
        f'font-weight:600;color:{fg};background:{bg};">'
        f"{html.escape(risk_level)} ({score})</span>"
    )


def render_pasted_result(report: dict | None, error_msg: str | None = None) -> str:
    """Render the analysis card for pasted raw headers, if submitted."""
    if error_msg:
        return f"""
        <div class="card error-box">
          <strong>Input Error:</strong> {html.escape(error_msg)}
        </div>
        """

    if not report:
        return ""

    findings_html = (
        "<ul>" + "".join(f"<li>{html.escape(item)}</li>" for item in report["findings"]) + "</ul>"
        if report["findings"]
        else "<p>No spoofing or routing anomalies flagged.</p>"
    )

    hops_html = ""
    if report["received_headers"]:
        hop_items = "".join(
            f"<li><code>{html.escape(' '.join(hop.split()))}</code></li>"
            for hop in report["received_headers"]
        )
        hops_html = f"""
        <h4>Received Chain (Top = Most Recent Hop, Bottom = Earliest Hop)</h4>
        <ol>{hop_items}</ol>
        """

    return f"""
    <div class="card result-card">
      <div class="result-header">
        <h3 style="margin:0;">Pasted Header Analysis Result</h3>
        {format_badge(report["risk_level"], report["score"])}
      </div>
      <div class="meta-grid">
        <div><strong>Subject:</strong> {html.escape(report["subject"])}</div>
        <div><strong>Date:</strong> {html.escape(report["date"])}</div>
        <div><strong>From:</strong> {html.escape(report["from"])}</div>
        <div><strong>Reply-To:</strong> {html.escape(report["reply_to"])}</div>
        <div><strong>Return-Path:</strong> {html.escape(report["return_path"])}</div>
        <div><strong>Relay Hops:</strong> {report["hop_count"]}</div>
      </div>
      <h4>Findings</h4>
      {findings_html}
      {hops_html}
    </div>
    """


def render_html(
    samples_dir: Path,
    reports: list[tuple[str, dict]],
    pasted_text: str = "",
    pasted_report: dict | None = None,
    error_msg: str | None = None,
) -> str:
    """Build the full dashboard HTML page."""
    rows_html = []
    for filename, rep in reports:
        findings_list = (
            "<ul>" + "".join(f"<li>{html.escape(item)}</li>" for item in rep["findings"]) + "</ul>"
            if rep["findings"]
            else "<span>No spoofing or routing anomalies flagged.</span>"
        )
        rows_html.append(
            f"""
            <tr>
                <td><strong>{html.escape(filename)}</strong><br><small>{html.escape(rep["subject"])}</small></td>
                <td>{html.escape(rep["from"])}</td>
                <td>{html.escape(rep["return_path"])}</td>
                <td>{rep["hop_count"]}</td>
                <td>{format_badge(rep["risk_level"], rep["score"])}</td>
                <td>{findings_list}</td>
            </tr>
            """
        )

    table_body = "\n".join(rows_html) if rows_html else (
        f'<tr><td colspan="6">No .eml files found in {html.escape(str(samples_dir))}.</td></tr>'
    )

    pasted_section = render_pasted_result(pasted_report, error_msg=error_msg)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Email Header &amp; Spoofing Dashboard</title>
  <style>
    body {{
      font-family: Arial, sans-serif;
      margin: 32px;
      background: #f8fafc;
      color: #0f172a;
      max-width: 1200px;
    }}
    h1 {{ margin-bottom: 6px; }}
    h2 {{ margin-top: 28px; margin-bottom: 10px; font-size: 18px; }}
    h4 {{ margin-top: 16px; margin-bottom: 6px; }}
    p.meta {{ color: #475569; margin-top: 0; }}
    .card {{
      background: #ffffff;
      border: 1px solid #e2e8f0;
      border-radius: 8px;
      padding: 18px;
      margin-bottom: 20px;
      box-shadow: 0 1px 3px rgba(0, 0, 0, 0.06);
    }}
    .result-card {{
      border-left: 4px solid #1e293b;
    }}
    .error-box {{
      border-left: 4px solid #991b1b;
      background: #fef2f2;
      color: #991b1b;
    }}
    .result-header {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 12px;
      padding-bottom: 10px;
      border-bottom: 1px solid #e2e8f0;
    }}
    .meta-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
      gap: 8px 16px;
      font-size: 14px;
    }}
    textarea {{
      width: 100%;
      box-sizing: border-box;
      min-height: 170px;
      font-family: Consolas, "Courier New", monospace;
      font-size: 13px;
      padding: 10px;
      border: 1px solid #cbd5e1;
      border-radius: 6px;
      resize: vertical;
    }}
    .btn-row {{
      margin-top: 10px;
      display: flex;
      gap: 10px;
      align-items: center;
    }}
    button {{
      background: #1e293b;
      color: #ffffff;
      border: none;
      padding: 9px 16px;
      border-radius: 6px;
      font-weight: 600;
      cursor: pointer;
    }}
    button:hover {{ background: #334155; }}
    a.clear-link {{
      color: #475569;
      font-size: 14px;
      text-decoration: none;
    }}
    a.clear-link:hover {{ text-decoration: underline; }}
    table {{
      width: 100%;
      border-collapse: collapse;
      background: #ffffff;
      box-shadow: 0 1px 3px rgba(0, 0, 0, 0.08);
    }}
    th, td {{
      padding: 12px 14px;
      border-bottom: 1px solid #e2e8f0;
      text-align: left;
      vertical-align: top;
      font-size: 14px;
    }}
    th {{
      background: #1e293b;
      color: #ffffff;
    }}
    ul, ol {{
      margin: 0;
      padding-left: 20px;
    }}
    li {{ margin-bottom: 4px; }}
  </style>
</head>
<body>
  <h1>Email Header &amp; Spoofing Dashboard</h1>
  <p class="meta">Local inspection tool for raw email headers and <code>.eml</code> fixtures.</p>

  <div class="card">
    <h2 style="margin-top:0;">Paste Raw Email Headers or .eml Source</h2>
    <form method="POST" action="/">
      <textarea name="raw_headers" placeholder="Paste raw headers here (From:, Return-Path:, Received:, Authentication-Results:, etc.)...">{html.escape(pasted_text)}</textarea>
      <div class="btn-row">
        <button type="submit">Analyze Headers</button>
        <a class="clear-link" href="/">Clear</a>
      </div>
    </form>
  </div>

  {pasted_section}

  <h2>Sample Directory Fixtures (<code>{html.escape(str(samples_dir))}</code> | {len(reports)} file(s))</h2>
  <table>
    <thead>
      <tr>
        <th>File &amp; Subject</th>
        <th>From</th>
        <th>Return-Path</th>
        <th>Hops</th>
        <th>Risk</th>
        <th>Findings</th>
      </tr>
    </thead>
    <tbody>
      {table_body}
    </tbody>
  </table>
</body>
</html>
"""


def make_handler(samples_dir: Path):
    """Create a request handler bound to the target samples directory."""

    class DashboardHandler(BaseHTTPRequestHandler):
        def _send_html(self, html_body: str, status_code: int = 200) -> None:
            encoded = html_body.encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def do_GET(self):
            parsed_path = urlparse(self.path).path
            if parsed_path not in ("/", "/index.html"):
                self.send_response(404)
                self.end_headers()
                self.wfile.write(b"Not Found")
                return

            reports = collect_reports(samples_dir)
            self._send_html(render_html(samples_dir, reports))

        def do_POST(self):
            parsed_path = urlparse(self.path).path
            if parsed_path not in ("/", "/index.html"):
                self.send_response(404)
                self.end_headers()
                self.wfile.write(b"Not Found")
                return

            content_length = int(self.headers.get("Content-Length", "0"))
            reports = collect_reports(samples_dir)

            if content_length <= 0:
                self._send_html(
                    render_html(samples_dir, reports, error_msg="Please paste raw email headers before submitting.")
                )
                return

            if content_length > MAX_FORM_BYTES:
                self._send_html(
                    render_html(samples_dir, reports, error_msg="Pasted content exceeds the 1 MB size limit."),
                    status_code=413,
                )
                return

            body_bytes = self.rfile.read(content_length)
            form_data = parse_qs(body_bytes.decode("utf-8", errors="replace"))
            raw_headers = form_data.get("raw_headers", [""])[0]

            if not raw_headers.strip():
                self._send_html(
                    render_html(samples_dir, reports, error_msg="Please paste raw email headers before submitting.")
                )
                return

            msg = parse_raw_text(raw_headers)
            pasted_report = analyze_headers(msg)
            self._send_html(
                render_html(
                    samples_dir,
                    reports,
                    pasted_text=raw_headers,
                    pasted_report=pasted_report,
                )
            )

        def log_message(self, format, *args):
            return

    return DashboardHandler


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run a local web dashboard for .eml and pasted raw header analysis."
    )
    parser.add_argument(
        "--samples-dir",
        type=Path,
        default=Path("samples"),
        help="Directory containing .eml files (default: ./samples)",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Host interface to bind (default: 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8000,
        help="Port to listen on (default: 8000)",
    )
    args = parser.parse_args()

    server = ThreadingHTTPServer((args.host, args.port), make_handler(args.samples_dir))
    print(f"Dashboard running at http://{args.host}:{args.port} (scanning '{args.samples_dir}')")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nDashboard stopped.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()