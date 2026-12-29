# Tắt DNS-over-HTTPS trên trình duyệt (chạy bằng Administrator)
```powershell
reg add HKLM\SOFTWARE\Policies\Google\Chrome /v DnsOverHttpsMode /t REG_SZ /d off /f
reg add HKLM\SOFTWARE\Policies\Microsoft\Edge /v DnsOverHttpsMode /t REG_SZ /d off /f
```
Firefox tự tắt DoH khi `use-application-dns.net` trả NXDOMAIN (agent đã làm).
Giới hạn: VPN, truy cập bằng địa chỉ IP và DNS IPv6 vẫn có thể vượt bộ lọc.
