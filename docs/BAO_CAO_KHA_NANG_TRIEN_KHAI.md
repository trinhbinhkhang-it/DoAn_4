# 📄 BÁO CÁO NGẮN: KHẢ NĂNG TRIỂN KHAI HỆ THỐNG SIEM CHO DOANH NGHIỆP NHỎ

**Ngày:** 06/12/2026  
**Đối tượng:** Người review đồ án / đại diện doanh nghiệp  

---

## 1. KẾT LUẬN

Hệ thống được xây dựng theo **chuẩn SIEM hiện nay** và có thể triển khai ngay cho doanh nghiệp nhỏ mà không cần thay đổi kiến trúc. Mỗi doanh nghiệp chạy **một instance riêng với database riêng** (mô hình on-prem, giống Wazuh/ELK), nên dữ liệu không bị lẫn giữa các tổ chức.

---

## 2. CÁC CHUẨN ĐÃ ÁP DỤNG

| Chuẩn | Triển khai trong hệ thống |
|-------|---------------------------|
| Syslog RFC 3164/5424 | Collector UDP, parser `hostname/tag/message`, PRI → facility/severity |
| Unified Schema | 6 nhóm trường: định danh, nguồn gửi, mạng, ngữ cảnh, phân loại, bằng chứng gốc |
| MITRE ATT&CK | 16 luật chuẩn (T1110, T1190, T1595, T1046, T1059.001...) |
| Phân loại 3 lớp | Normal / Scan/Probe / Real Attack |
| Hot/Cold storage | PostgreSQL lưu event đã phân tích; raw log lưu file riêng |
| Cảnh báo realtime | Discord webhook (embed, cooldown 60s) |
| Xác thực | JWT, phân quyền Admin/Analyst/Viewer |

---

## 3. CHI PHÍ & TRIỂN KHAI

- **License:** 0đ — dùng Python, Redis, PostgreSQL (mã nguồn mở)
- **Không tính phí theo GB hay sự kiện/giây** như SIEM thương mại
- **Triển khai:** 1 lệnh `start.bat` → Docker khởi động Redis + PostgreSQL + Collector + Processor + API/Dashboard
- **Cấu hình thiết bị:** chỉ cần trỏ Syslog về IP máy SIEM, cổng 1515/UDP

> Lưu ý trung thực: "miễn phí license" ≠ "miễn phí tổng chi phí" — vẫn có chi phí máy chủ và vận hành, nhưng doanh nghiệp tự kiểm soát.

---

## 4. PHẠM VI ĐÁP ỨNG

| Quy mô | Đáp ứng? |
|--------|----------|
| Lab / demo | ✅ Hoàn toàn |
| Doanh nghiệp nhỏ (10–50 máy, web + RDP/SSH + router) | ✅ Đủ cho SIEM cơ bản |
| Doanh nghiệp lớn / SOC 24/7 | ⚠️ Cần mở rộng: scale processor, partition DB, retention policy |

---

## 5. ĐIỂM MẠNH KHI TRIỂN KHAI

1. **Cài đặt nhanh:** một lệnh, không cần cấu hình phức tạp
2. **Tự nhận diện nguồn tấn công:** không cần thêm IP attacker thủ công
3. **Luật mở rộng:** 16 luật chuẩn + giao diện tự thêm luật riêng
4. **Không mất log:** raw backup ghi trước khi đẩy hàng đợi
5. **Giám sát pipeline:** API `/pipeline/status` cảnh báo ngay khi nhận ≠ xử lý

---

## 6. KHUYẾN NGHỊ TRÌNH BÀY

> ✅ Nên nói: *"Hệ thống đáp ứng SIEM cơ bản cho doanh nghiệp nhỏ, dùng stack mã nguồn mở, triển khai on-prem với database riêng cho từng tổ chức."*
>
> ❌ Tránh nói: *"Hệ thống đáp ứng mọi quy mô"* hoặc *"Không tốn chi phí gì"*.

---

**HẾT BÁO CÁO.**
