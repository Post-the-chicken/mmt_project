# Mô hình mối đe dọa STRIDE

| # | STRIDE | Kịch bản | Đối phó | Rủi ro còn lại |
|---|---|---|---|---|
| 1 | Spoofing | Giả máy chủ để gửi chính sách nới lỏng | TLS, ghim chứng chỉ, chữ ký HMAC | Lộ khóa nếu có quyền Administrator |
| 2 | Spoofing | **Trẻ tấn công**: giả lệnh, số phút tới cổng localhost | Token cục bộ, broker giữ giờ lớn nhất | Trẻ đọc được token cục bộ, có thể lấy mất lệnh khóa |
| 3 | Tampering | **Trẻ** lùi đồng hồ | Đồng hồ đơn điệu, giờ máy chủ, ghi sự kiện | Tiến ngày khi mất mạng |
| 4 | Tampering | **Trẻ** sửa cache, giờ đã dùng | ACL chỉ SYSTEM và Administrators | Khởi động từ USB |
| 5 | Tampering | **Trẻ** đổi tên tệp game | So SHA-256 | Cần nhập mã băm; bản cập nhật đổi mã băm |
| 6 | Repudiation | Phủ nhận việc đổi luật | Nhật ký kiểm toán | Người quản trị máy chủ sửa được CSDL |
| 7 | Information disclosure | Lộ dữ liệu của trẻ | Chỉ lưu siêu dữ liệu, phân quyền, xóa sau 90 ngày | CSDL không mã hóa toàn bộ |
| 8 | Denial of service | **Trẻ** kết thúc agent | Service mở lại, Service Recovery | Gián đoạn vài giây |
| 9 | Elevation of privilege | **Trẻ** dừng service | Tài khoản trẻ không phải admin | Biết mật khẩu admin |
| 10 | Tampering (bypass) | DoH, VPN, đổi DNS | Chặn điểm cuối DoH, chính sách trình duyệt, ép DNS | VPN, IP trực tiếp, DNS IPv6 |
| 11 | Lạm dụng (stalkerware) | Cài lén để theo dõi người lớn | Luôn có biểu tượng khay và thông báo, không có chế độ ẩn, trẻ xem được dữ liệu | Người có quyền admin vẫn có thể sửa mã nguồn |
