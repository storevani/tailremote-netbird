# TailRemote NetBird: lộ trình phát triển

Base ban đầu: TailRemote 2.4.0, `f35f252`. Windows x64 trước; sau đó macOS arm64 và Linux Wayland. Không merge, phát hành công khai hoặc triển khai nếu chưa được chủ dự án duyệt.

| PR | Phạm vi và tiêu chí nghiệm thu | Trạng thái |
| --- | --- | --- |
| 1 | Windows chỉ đọc NetBird: CLI tin cậy có giới hạn, panel/CLI phân biệt peer NetBird với máy đã xác minh TailRemote; test JSON và build Windows; không thay listener, routing, firewall hay Tailscale | Nhánh `feat/netbird-windows-discovery`; xem PR và Actions tương ứng |
| 2 | Chế độ rõ ràng, LAN opt-in; xác minh interface cho HTTP/signaling và UDP/ICE; fail closed nếu đổi IP/mất NetBird; LAN không dùng lại quyền NetBird | Nhánh `feat/netbird-network-policy`: có contract/test thuần và chưa nối runtime. Chưa có NetBird Only |
| 3 | Ghép nối ngắn hạn, tin cậy thiết bị, thu hồi và ngắt phiên; kiểm tra quyền riêng cho xem, input, tệp và clipboard | Chưa bắt đầu |
| 4 | UI/DPI/cảm ứng; Chrome Android và Safari iOS; phân biệt test mô phỏng với thiết bị thật | Chưa bắt đầu |
| 5 | macOS arm64, kiểm tra Screen Recording/Accessibility, không đoán kết quả đồ họa từ CI | Chưa bắt đầu |
| 6 | Linux Wayland, PipeWire và portal; áp dụng cùng các test phân quyền | Chưa bắt đầu |
| 7 | Artifact CI Windows/macOS/Linux, không release công khai; commit, kiến trúc, chữ ký, SHA-256; hướng dẫn tiếng Việt và AGPL-3.0 | Chưa bắt đầu |

## Quy tắc kiểm thử và phát hành

- GitHub là nguồn trạng thái PR; đối chiếu commit và CI trước khi tiếp tục. Không mang IP/DNS/credentials/cookie, dữ liệu hoặc ảnh màn hình thật vào fixture và artifact.
- PR1 không xác nhận quyền truy cập, trạng thái TailRemote trên peer hoặc khả năng kết nối; kết nối NetBird thật, đồng thời Tailscale, P2P/Relay và mất mạng cần thiết bị thử được phép.
- Không dùng release workflow hoặc secrets upstream cho bản thử. Chưa dùng trên PC công ty. Không tự thay cài đặt mạng thật.
- Trước pilot đóng gói, xác minh bản fork không tự tải/cài cập nhật upstream. Audit các đường HTTP, WebRTC/ICE, UDP, UI và installer trước khi kết luận NetBird Only.

## Thử PR1 trên Windows

- Chỉ thử trong VM hoặc mạng thử cô lập, không chạy trên PC công ty.
  Bản này kế thừa hành vi listener/Direct cũ; **chưa có NetBird Only**.
- Với NetBird đã cài ở vị trí MSI Windows x64 mặc định, dùng nút **NetBird**
  trong panel hoặc chạy `tailremote netbird`. NetBird v0.85.2 là hợp đồng JSON
  đối chiếu từ mã nguồn; bản cũ có thể chỉ hiện thông tin một phần.
  Danh sách peer không có nghĩa là đã ghép nối hay đã chạy TailRemote.
- Windows workflow chỉ xuất ZIP portable unsigned và SHA-256, không tạo
  Release. Chỉ dùng artifact đúng commit sau khi CI đạt. Bản thử tắt cả
  kiểm tra và cài cập nhật upstream; không tắt xác minh chữ ký của Windows.
- Test parser portable từ thư mục gốc:
  `g++ -std=c++20 -Wall -Wextra -Werror -Iwindows/host -Iwindows/host/json windows/tests/test_netbird.cpp windows/host/NetBirdStatus.cpp windows/host/json/Json.cpp -o /tmp/tail-netbird-test && /tmp/tail-netbird-test`.

## PR2: kiểm thử hợp đồng chọn chế độ

Policy thuần chưa được gọi bởi host. Kiểm thử C++ bao gồm nâng cấp cấu hình, lựa chọn rõ ràng, chặn khi thiếu bằng chứng signaling/media/xác thực và thay đổi generation. Không bật LAN hay NetBird Only, không chứng minh cách ly mạng. PR tiếp theo cần nối thiết lập và kiểm tra interface thật, cả TCP lẫn UDP/ICE, trước khi mở tính năng.

### LAN Direct trong PR2

Không tự mở Direct khi thiếu Tailscale hay thiếu cấu hình. Bản cũ từng
lưu cả lựa chọn tự động thành `enabled: true`, nên bản ghi cũ không có
dấu xác nhận được giữ tắt tới khi quản trị viên chọn bật tại máy, với
mã mới. Đọc trạng thái hoặc đổi cổng không xác nhận bật. Nếu phải quay
về bản cũ, kiểm tra cấu hình trước: bản cũ có thể tự mở Direct với cấu
hình gốc chưa chuyển đổi. Direct chủ động bật vẫn kế thừa HTTP cũ, không
đủ điều kiện dùng LAN công ty. NetBird Only, cách ly UDP và phân quyền
ghép nối chưa được bật bởi thay đổi này.
