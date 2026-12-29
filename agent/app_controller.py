import hashlib
import os
import threading
import psutil

def file_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def _show_popup(app_name: str, reason: str):
    try:
        import tkinter as tk
        from tkinter import messagebox
        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        messagebox.showinfo(
            "Thông báo từ Child Care",
            f"Đã tạm đóng {app_name}\nLý do: {reason}\nEm có thể gửi yêu cầu cho bố mẹ nếu cần dùng nhé!",
        )
        root.destroy()
    except Exception:
        pass

def notify_block(app_name: str, reason: str = "Ứng dụng nằm trong danh sách hạn chế của gia đình"):
    """F2 & NT4: Chạy popup ở thread riêng để không làm đứng vòng lặp agent."""
    print(f"[Child Care] Đã tạm đóng '{app_name}': {reason}.")
    threading.Thread(target=_show_popup, args=(app_name, reason), daemon=True).start()

def scan_and_enforce(blocked_names=None, blocked_hashes=None, notify=True, set_by="bố mẹ"):
    blocked_names = {n.lower() for n in (blocked_names or [])}
    blocked_hashes = {h.lower() for h in (blocked_hashes or [])}
    terminated = []
    if not blocked_names and not blocked_hashes:
        return terminated
    for proc in psutil.process_iter(["pid", "name", "exe"]):
        try:
            name = (proc.info.get("name") or "").lower()
            exe = proc.info.get("exe") or ""
            matched = name in blocked_names
            reason = "trùng tên ứng dụng bị chặn"
            if not matched and exe and os.path.isfile(exe) and blocked_hashes:
                digest = file_sha256(exe)
                if digest in blocked_hashes:
                    matched = True
                    reason = "trùng mã băm SHA-256 bị chặn"
            if matched:
                orig_name = proc.info.get("name") or "Ứng dụng"
                proc.terminate()
                terminated.append({"pid": proc.info["pid"], "name": orig_name, "reason": reason})
                if notify:
                    notify_block(orig_name, f"{reason} (luật do {set_by} đặt)")
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return terminated
