# Chính sách Quyền riêng tư (PRIVACY.md)

| Trường dữ liệu | Mục đích | Thời hạn lưu | Ai xem được |
|---|---|---|---|
| `ts` | Ghi nhận thời điểm sự kiện để thống kê khung giờ | 90 ngày (tự xóa) | Phụ huynh & Trẻ |
| `device_id` | Phân biệt thiết bị của trẻ | Tới khi gỡ thiết bị | Phụ huynh |
| `child_id` | Liên kết sự kiện/quy tắc với đúng hồ sơ trẻ | 90 ngày (tự xóa) | Phụ huynh của trẻ & chính trẻ |
| `policy_id` | Xác định phiên bản chính sách đang áp dụng khi ghi nhận sự kiện | 90 ngày (tự xóa) | Phụ huynh của trẻ |
| `type` | Phân loại sự kiện (app_start, blocked_domain, ...) | 90 ngày (tự xóa) | Phụ huynh & Trẻ |
| `subject` | Tên ứng dụng hoặc tên miền cấp hai (không lưu URL đầy đủ) | 90 ngày (tự xóa) | Phụ huynh & Trẻ |
| `duration_sec` | Tính hạn mức thời gian sử dụng | 90 ngày (tự xóa) | Phụ huynh & Trẻ |
| `ip_address` (trong `AuditLog`) | Phát hiện thao tác bất thường và phục vụ kiểm toán bảo mật | 90 ngày (tự xóa) | Chỉ phụ huynh của trẻ |
| `reason` (trong `ChildRequest`) | Giải thích lý do xin thêm giờ hoặc báo trang bị chặn nhầm | 90 ngày (tự xóa) | Phụ huynh của trẻ & chính trẻ |

## Phiên bản dành cho trẻ đọc
Ứng dụng chỉ ghi lại tên phần mềm em mở, tên trang web ngắn (ví dụ: `olm.vn`) và em dùng bao lâu. Ứng dụng **không** chụp ảnh màn hình, **không** đọc tin nhắn, **không** ghi phím em gõ và **không** gửi dữ liệu cho người lạ.

## Dữ liệu tài khoản và thiết bị

| Trường dữ liệu | Mục đích | Thời hạn lưu | Ai xem được |
|---|---|---|---|
| `username`, `name`, `full_name` | Đăng nhập, hiển thị ai đặt luật | Tới khi xóa tài khoản | Phụ huynh & Trẻ |
| `password_hash`, `totp_secret` (mã hóa) | Xác thực | Tới khi xóa tài khoản | Không ai xem được |
| Tên thiết bị, `fingerprint` (đã băm) | Ghép và thu hồi máy | Tới khi gỡ thiết bị | Phụ huynh |
| `last_heartbeat`, số phút đã dùng | Trạng thái và hạn mức | Tới khi gỡ thiết bị | Phụ huynh & Trẻ |
| `parent_note` | Phản hồi yêu cầu của trẻ | 90 ngày | Phụ huynh & Trẻ |
| `idempotency_key` | Chống ghi trùng sự kiện | 90 ngày | Chỉ hệ thống |
