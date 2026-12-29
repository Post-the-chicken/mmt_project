# Checklist OWASP ASVS (cơ bản, tự đánh giá)
- [x] V2 Xác thực: mật khẩu tối thiểu 10 ký tự, Argon2id/scrypt, khóa 15 phút sau 5 lần sai, giới hạn theo IP, TOTP (API).
- [x] V3 Phiên: cookie HttpOnly, SameSite=Lax, Secure khi HTTPS, hạn 12 giờ, đăng xuất hủy phía máy chủ, CSRF.
- [x] V4 Phân quyền: parent, child; kiểm tra quyền sở hữu ở truy vấn. Admin chỉ là khóa API.
- [x] V5 Đầu vào: Pydantic, kiểm tra loại và nội dung sự kiện, escape HTML.
- [x] V7 Nhật ký: nhật ký kiểm toán các thay đổi.
- [ ] V8 Dữ liệu: chỉ mã hóa TOTP bằng AES-GCM; `device.json` dựa vào ACL.
- [x] V9 Truyền tải: TLS 1.2+, ghim chứng chỉ ở agent. Cổng localhost dùng HTTP.
