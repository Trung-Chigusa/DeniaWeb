# DeniaWeb — Trình kiểm tra bảo mật website

Ứng dụng desktop Windows (WPF, .NET, MVVM) để kiểm tra bảo mật website trước khi bàn giao.
Toàn bộ giao diện, cảnh báo và báo cáo bằng **tiếng Việt**.

> ⚠️ Công cụ này chỉ dùng cho hệ thống bạn **được cấp phép** kiểm tra. Việc quét/thử tải
> hệ thống không thuộc quyền của bạn là vi phạm pháp luật.

---

## 1. Tính năng

### Các module quét bảo mật
1. **HTTP Security Headers** — HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, Cache-Control cho trang nhạy cảm; phát hiện lộ thông tin server. Gợi ý cấu hình Nginx/Apache/ASP.NET.
2. **TLS / HTTPS** — redirect HTTP→HTTPS, hạn chứng chỉ, khớp hostname (CN/SAN), self-signed, giao thức TLS đàm phán, cảnh báo mixed content.
3. **Cookie / Session** — Secure, HttpOnly, SameSite; nhận diện cookie phiên/xác thực và mức độ rủi ro.
4. **CORS** — wildcard `*`, phản chiếu Origin, kết hợp với `Allow-Credentials`.
5. **Form & CSRF** — phát hiện form login/register/search/contact, kiểm tra CSRF token, method GET/POST, autocomplete trên trường mật khẩu.
6. **XSS phản xạ (an toàn)** — gửi payload đánh dấu vào `q/search/keyword/name/...`, phát hiện phản hồi **chưa mã hoá**. Không đánh cắp cookie, không thực thi mã.
7. **SQL Injection (dấu hiệu)** — chỉ dùng dấu nháy đơn để dò **thông báo lỗi SQL**. Không dump dữ liệu.
8. **Directory / File Exposure** — `/admin`, `/.git/`, `/.env`, `/backup.zip`, `/db.sql`, `/phpinfo.php`, `/server-status`... với 2 mức wordlist: `light` và `advanced`.
9. **HTTP Methods** — phát hiện TRACE/PUT/DELETE bật bất thường.
10. **Rate Limit** — gửi loạt request có kiểm soát, phát hiện `429 Too Many Requests`.
11. **Kiểm tra chống brute-force đăng nhập (có kiểm soát)** — gửi một số lần đăng nhập **sai cố ý** trong ngân sách giới hạn để xác minh hệ thống có khoá/giới hạn hay không. Không dùng từ điển mật khẩu thật, không nhằm chiếm quyền.
12. **Dò Subdomain** — chỉ trong phạm vi domain gốc được nhập (resolve DNS).

### Load test (HTTP/HTTPS có kiểm soát) — module 11
- Cấu hình: URL, method, RPS mục tiêu, concurrency, duration, ramp-up, timeout, header/body tuỳ chỉnh.
- Preset: **Nhẹ 50 RPS**, **Vừa 200 RPS**, **Nặng 1000 RPS**, hoặc tự nhập.
- **Tự dừng an toàn** khi độ trễ trung bình / tỷ lệ 5xx / timeout vượt ngưỡng.
- Realtime: RPS thực tế, p50/p95/p99, 2xx/3xx/4xx/5xx, timeout, throughput (Mbps), **biểu đồ thời gian thực**.

> **Lưu ý phạm vi:** DeniaWeb chỉ thực hiện **load test ở tầng ứng dụng HTTP/HTTPS**.
> Các kỹ thuật tầng mạng như SYN flood, UDP flood, raw packet và **giả mạo IP (IP spoofing)**
> **không được triển khai** — đó là kỹ thuật tấn công từ chối dịch vụ (DoS), không phải kiểm thử
> bảo mật website và không giúp đánh giá an toàn của ứng dụng. Việc kiểm tra "site có rate limit
> và chịu tải được không" đã được đáp ứng đầy đủ bằng load test HTTP/HTTPS ở trên.

### Báo cáo — module 12
- Xuất **HTML**, **PDF**, **JSON**.
- Mỗi phát hiện: tên lỗi, mức độ (Thấp/Trung bình/Cao/Nghiêm trọng), URL ảnh hưởng, bằng chứng, vì sao nguy hiểm, cách sửa, ví dụ cấu hình, mapping OWASP Top 10.
- **Điểm bảo mật 0–100** + xếp hạng A–F + **danh sách ưu tiên sửa lỗi**.
- Tự lưu **lịch sử quét** (xem lại trong tab Lịch sử).

### Khác
- Thanh điều hướng trái, dashboard, tab Quét trực tiếp, Kết quả, Load Test, Báo cáo, Cấu hình, Lịch sử.
- **Nút DỪNG KHẨN CẤP** dừng ngay toàn bộ quét + load test.
- Chạy đa luồng (`Parallel.ForEachAsync` theo số nhân CPU; HTTP song song có giới hạn cấu hình được) — tận dụng tốt CPU 10 nhân/20 luồng.
- UI không bị treo: toàn bộ tác vụ async/await, có progress bar và log realtime.
- Chỉ quét đúng host/domain được nhập (kiểm tra phạm vi `InScope`).

---

## 2. Kiến trúc & model

```
DeniaWeb/
├─ Models/            Finding, ScanTarget, ScanResult, LoadTestResult,
│                     SecurityHeaderResult, ScanProfile, LoadTestConfig, Severity
├─ Services/
│  ├─ HttpClientProvider.cs      Quản lý HttpClient tập trung (timeout/redirect/UA)
│  ├─ ScanContext.cs             Ngữ cảnh dùng chung + cache trang chính
│  ├─ ScanOrchestrator.cs        Điều phối chạy song song các module
│  ├─ PersistenceService.cs      Lưu profile (JSON) + lịch sử quét
│  ├─ Scanners/                  Mỗi module 1 service (ISecurityScanner)
│  ├─ LoadTesting/LoadTestEngine.cs
│  └─ Reporting/                 Score, HTML, JSON, PDF
├─ ViewModels/        MainViewModel, LoadTestViewModel (MVVM, CommunityToolkit.Mvvm)
├─ Converters/        Severity→màu/chữ, v.v.
├─ Assets/            denia.ico, denia.png
├─ App.xaml           Theme tối hiện đại + style
└─ MainWindow.xaml    Giao diện chính (nav trái + 7 tab)
```

Cấu hình & lịch sử lưu tại: `%AppData%\DeniaWeb\` (`profile.json`, thư mục `history\`).

---

## 3. Yêu cầu

- Windows 10/11 (x64).
- .NET SDK 10 (đã cài: `10.0.300`) để **build** từ mã nguồn.
- Để **chạy bản EXE đã publish** trên máy khác: **không cần cài .NET** (bản self-contained đã kèm runtime).

---

## 4. Build & Run

### Chạy nhanh (máy có .NET SDK)
```powershell
dotnet run --project DeniaWeb/DeniaWeb.csproj -c Release
```

### Build thường
```powershell
dotnet build DeniaWeb/DeniaWeb.csproj -c Release
```

### Tạo EXE portable (đem sang máy khác, không cần cài .NET)
```powershell
dotnet publish DeniaWeb/DeniaWeb.csproj -c Release -r win-x64 --self-contained true `
  -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true
```

File kết quả (1 file duy nhất, ~66 MB):
```
DeniaWeb\bin\Release\net10.0-windows\win-x64\publish\DeniaWeb.exe
```
Chỉ cần copy `DeniaWeb.exe` sang máy Windows x64 khác và chạy.

---

## 5. Cách dùng nhanh
1. Nhập URL mục tiêu (vd `https://example.com` hoặc `http://192.168.1.225`).
2. Tab **Cấu hình** — bật/tắt module, chọn wordlist, số luồng, ngân sách thử đăng nhập.
3. Bấm **Bắt đầu quét** — xem log & phát hiện realtime ở tab **Quét trực tiếp**.
4. Xem chi tiết ở tab **Kết quả**, tổng quan ở **Tổng quan**.
5. Tab **Load Test** — chọn preset hoặc tự nhập, **Bắt đầu**, theo dõi biểu đồ realtime.
6. Tab **Báo cáo** — xuất HTML/PDF/JSON.
7. Cần dừng gấp: **DỪNG KHẨN CẤP** (góc trái dưới).

---

## 6. Ghi chú kỹ thuật
- HttpClient quản lý qua `HttpClientProvider` (pool, timeout, decompression, redirect tách biệt).
- Cancellation token xuyên suốt; nút dừng khẩn cấp huỷ mọi tác vụ.
- XSS/SQLi ở mức **phát hiện dấu hiệu** an toàn — kết quả là "nghi vấn", cần kiểm chứng thủ công.
- Các kết quả có thể có dương tính giả (false positive); luôn xác minh trước khi kết luận.
