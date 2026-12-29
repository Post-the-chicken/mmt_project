# Child Care
Đây là đồ án môn mạng máy tính: trình quản lý trẻ em

## Cài đặt trên máy sạch
Cần Python 3.11+ 

### Các bước cài đặt và chạy
## Bước 1:
# Hãy mở terminal lên và nhập lần lượt các dòng vào
pip install -r server/requirements.txt
pip install -r agent/requirements.txt
openssl req -x509 -newkey rsa:2048 -keyout server/key.pem -out server/cert.pem -days 365 -nodes -subj "/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1"
openssl x509 -in server/cert.pem -noout -fingerprint -sha256 
# Sau khi chạy sẽ thấy một dòng fingerprint, hãy copy lại.
# Chạy lần lượt các dòng sau trong terminal
$env:OGK_POLICY_SECRET = "mmt-do-an-hmac-secret-2026-9f8a7c6b"
$env:OGK_AES_KEY = "mmt-do-an-aes-secret-2026-1d2e3f4a"
cd server
python seed.py
uvicorn main:app --host 0.0.0.0 --port 8443 --ssl-keyfile key.pem --ssl-certfile cert.pem
## Bước 2: Mở trình duyệt
# Mở chrome lên và copy đường link sau:
https://127.0.0.1:8443/dashboard/index.html
https://127.0.0.1:8443/dashboard/child.html
# Lưu ý
Nếu mà bị cảnh báo và chặn vì đường link không an toàn thì hãy bấm nút Advanced ở góc dưới bên trái và bấm dòng Proceed to 127.0.0.1 (unsafe)
## Bước 3: Lấy mã để ghép đôi máy
- Đăng nhập vào ở cả 2 tài khoản phụ huynh và trẻ em
- Ở tài khoản phụ huynh: bấm thêm trẻ em và xuất mã ngẫu nhiên.
- Ở tài khoản trẻ em: bấm liên kết với phụ huynh và copy mã ở bên phụ huynh vào
- Quay lại tài khoản của phụ huynh, kéo xuống, bấm vào Ghép máy/ quản lý thiết bị
- Mở terminal mới và nhập các dòng sau:
cd agent
$env:OGK_SERVER_URL = "https://127.0.0.1:8443"
$env:OGK_CA_CERT = "../server/cert.pem"
$env:OGK_CERT_SHA256 = "Đoạn finger print đã được copy ở bước 1"
python enroll.py "Đoạn code sinh ra khi bấm ghép máy/ quản lý thiết bị"

## Bước 4: chạy kiểm thử chương trình
Mở terminal và nhập lần lượt các dòng sau:
pip install -r server/requirements.txt 
pip install -r agent/requirements.txt 
cd .. ( chuyển về thư mục do_an_mmt từ thư mục agent nếu đã ở sẵn thì không cần)
pytest -v
cd server
python export_categories.py

### Gỡ cài đặt
`python uninstall.py` (Administrator, cần mật khẩu phụ huynh).

## Tài khoản demo
Tài khoản phụ huynh: parent_demo; password: DemoParent@2026!
Tài khoản trẻ em: child_demo; password: DemoChild@2026!

## Kiến trúc và lựa chọn thiết kế
- Service (SYSTEM) giữ token, khóa HMAC, cache, giờ đã dùng trong `ProgramData\OGK\secure`, chạy DNS proxy và cổng `127.0.0.1:47111` .
- Agent phiên trẻ đếm giờ, khóa máy, đóng ứng dụng, hiện thông báo; không giữ bí mật.
- Token truy cập 15 phút, làm mới bằng refresh token; phụ huynh gỡ thiết bị để thu hồi.
- Quá 7 ngày mất kết nối: giới hạn 30 phút/ngày (fail-closed một phần).
