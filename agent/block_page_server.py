from http.server import BaseHTTPRequestHandler, HTTPServer
import html
import threading

class _BlockPageHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        host = self.headers.get("Host", "trang web này")
        h_esc = html.escape(host)
        body = f"""<!DOCTYPE html>
<html lang="vi">
<head><meta charset="utf-8"><title>Trang đã được chặn</title></head>
<body style="font-family:sans-serif;background:#eef7f3;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0">
  <div style="background:#fff;padding:32px;border-radius:20px;max-width:440px;text-align:center;box-shadow:0 8px 24px rgba(0,0,0,.08)">
    <h2 style="color:#1b4d3e;margin-top:0">Trang web tạm thời bị chặn</h2>
    <p><b>{h_esc}</b></p>
    <p style="color:#555;font-size:14px">Lý do: Bố mẹ đã đưa trang này vào danh sách hạn chế.</p>
    <p style="color:#777;font-size:13px">Nếu em cần dùng trang này để học tập, hãy mở <b>Góc của Trẻ</b> để gửi yêu cầu cho bố mẹ nhé.</p>
  </div>
</body>
</html>""".encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        return

def start_block_page_server(port=80, fallback_port=8080):
    for p in (port, fallback_port):
        try:
            srv = HTTPServer(("127.0.0.1", p), _BlockPageHandler)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            print(f"[OGK-BlockPage] Đang chạy trang giải thích chặn web (NT4) tại http://127.0.0.1:{p}")
            return srv, p
        except (PermissionError, OSError):
            continue
    return None, None
