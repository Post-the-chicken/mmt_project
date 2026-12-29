
## Yêu cầu hệ thống
* **Python:** `3.11+`
* **OpenSSL** (để tạo chứng chỉ HTTPS tự ký)

---

## Hướng dẫn cài đặt và chạy

### Bước 1: Cài đặt thư viện, tạo chứng chỉ TLS & chạy Server

Mở **PowerShell** tại thư mục gốc của dự án và chạy lần lượt:

```powershell
# 1. Cài đặt thư viện cho Server và Agent
pip install -r server/requirements.txt
pip install -r agent/requirements.txt

# 2. Tạo chứng chỉ HTTPS tự ký kèm subjectAltName
openssl req -x509 -newkey rsa:2048 -keyout server/key.pem -out server/cert.pem -days 365 -nodes -subj "/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1"

# 3. Lấy mã SHA-256 fingerprint (copy lại chuỗi này để dùng ở Bước 3)
openssl x509 -in server/cert.pem -noout -fingerprint -sha256
```

Đặt biến môi trường bí mật, nạp dữ liệu mẫu và khởi động Server:

```powershell
$env:OGK_POLICY_SECRET = "mmt-do-an-hmac-secret-2026-9f8a7c6b"
$env:OGK_AES_KEY = "mmt-do-an-aes-secret-2026-1d2e3f4a"

cd server
python seed.py
uvicorn main:app --host 0.0.0.0 --port 8443 --ssl-keyfile key.pem --ssl-certfile cert.pem
```

---

### Bước 2: Mở giao diện Web trên trình duyệt

Truy cập 2 đường dẫn sau trên Chrome/Edge:
* **Dashboard Phụ huynh:** `https://127.0.0.1:8443/dashboard/index.html`
* **Góc của Trẻ:** `https://127.0.0.1:8443/dashboard/child.html`

> **Lưu ý:** Nếu trình duyệt cảnh báo *Your connection is not private* (do dùng chứng chỉ tự ký), bấm **Advanced** → **Proceed to 127.0.0.1 (unsafe)**.

---

### Bước 3: Liên kết tài khoản & ghép đôi thiết bị

1. Đăng nhập vào cả **tài khoản phụ huynh** và **tài khoản trẻ em**.
2. Ở giao diện **Phụ huynh**: bấm **Thêm trẻ** để xuất mã liên kết ngẫu nhiên.
3. Ở giao diện **Trẻ em**: bấm **Liên kết với phụ huynh** và dán mã vừa nhận.
4. Quay lại giao diện **Phụ huynh**, cuộn xuống mục tác vụ nâng cao → bấm **Ghép máy / quản lý thiết bị** để lấy mã ghép đôi thiết bị.
5. Mở một cửa sổ **PowerShell mới** và chạy:

```powershell
cd agent
$env:OGK_SERVER_URL = "https://127.0.0.1:8443"
$env:OGK_CA_CERT = "../server/cert.pem"
$env:OGK_CERT_SHA256 = "<Dan_SHA256_fingerprint_tu_Buoc_1>"

python enroll.py "<Ma_ghep_may_tu_Dashboard_Phu_huynh>"
```

---

### Bước 4: Chạy kiểm thử tự động

Đứng tại **thư mục gốc của dự án** (nếu đang ở `agent/`, chạy `cd ..` trước):

```powershell
pytest -v

cd server
python export_categories.py
```

---

## Gỡ cài đặt Agent

Mở PowerShell với quyền **Administrator** và chạy (cần mật khẩu phụ huynh):

```powershell
python uninstall.py
```

---

## Tài khoản demo

| Vai trò | Tên đăng nhập | Mật khẩu |
| :--- | :--- | :--- |
| **Phụ huynh** | `parent_demo` | `DemoParent@2026!` |
| **Trẻ em** | `child_demo` | `DemoChild@2026!` |

---

## Kiến trúc và lựa chọn thiết kế

* **Windows Service (`SYSTEM`):** Giữ token, khóa HMAC, cache và giờ đã dùng trong `ProgramData\OGK\secure`; chạy DNS proxy và cổng nội bộ `127.0.0.1:47111`.
* **Agent phiên trẻ (`user_session_agent.py`):** Đếm giờ sử dụng, khóa máy, đóng ứng dụng bị chặn và hiển thị thông báo; không lưu giữ khóa bí mật.
* **Cơ chế xác thực:** Access token có hạn **15 phút**, tự động làm mới bằng refresh token; phụ huynh có thể gỡ thiết bị bất cứ lúc nào để thu hồi quyền.
* **Chế độ ngoại tuyến:** Khi mất kết nối quá **7 ngày**, hệ thống tự động giới hạn thời gian dùng còn **30 phút/ngày** (fail-closed một phần).