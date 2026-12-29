"""
Tiến trình chạy trong phiên đăng nhập tương tác của trẻ .
Tách riêng khỏi Windows Service để đảm bảo:
- Đếm giờ dựa trên GetLastInputInfo() đúng phiên của trẻ
- Gọi LockWorkStation() tác động đúng màn hình của trẻ
- Hiển thị hộp thoại cảnh báo 10p/1p và biểu tượng khay hệ thống 
"""
from service_main import main_loop

if __name__ == "__main__":
    main_loop(interval=3, service_only=False)
