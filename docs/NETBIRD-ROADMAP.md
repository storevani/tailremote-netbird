# TailRemote NetBird: lộ trình phát triển

Base ban đầu: TailRemote 2.4.0, `f35f252`. `main` chỉ đồng bộ với repo gốc, không sửa; mọi thay đổi NetBird gom vào nhánh tích hợp `netbird` (PR #1 nhắm vào `netbird`, các PR sau xếp chồng). Windows x64 trước; sau đó macOS arm64 và Linux Wayland. Không merge, phát hành công khai hoặc triển khai nếu chưa được chủ dự án duyệt.

| PR | Phạm vi và tiêu chí nghiệm thu | Trạng thái |
| --- | --- | --- |
| 1 | Windows chỉ đọc NetBird: CLI tin cậy có giới hạn, panel/CLI phân biệt peer NetBird với máy đã xác minh TailRemote; test JSON và build Windows; không thay listener, routing, firewall hay Tailscale | Nhánh `feat/netbird-windows-discovery`; xem PR và Actions tương ứng |
| 2 | Chế độ rõ ràng, LAN opt-in; xác minh interface cho HTTP/signaling và UDP/ICE; fail closed nếu đổi IP/mất NetBird; LAN không dùng lại quyền NetBird | Nhánh `feat/netbird-network-policy`: Direct mặc định tắt; có bộ đối chiếu adapter, socket UDP ghim theo interface cả hai chiều, inventory adapter Windows và bộ theo dõi thế hệ phạm vi. Listener TCP/HTTP có `bind_scoped_ipv4` (IPv4 đúng interface, strong host, không forwarding, ghim chiều trả lời). Chưa nối vào Host, chưa có nguồn định danh NetBird tin cậy nên NetBird Only vẫn chưa khả dụng |
| 3 | Ghép nối ngắn hạn, tin cậy thiết bị, thu hồi và ngắt phiên; kiểm tra quyền riêng cho xem, input, tệp và clipboard | Nhánh `feat/netbird-device-grants`: lõi `DeviceGrants.h` thuần và test logic. Chưa nối vào Host/HTTP/UI, chưa lưu xuống đĩa, chưa có HTTPS cho LAN |
| 4 | UI/DPI/cảm ứng; Chrome Android và Safari iOS; phân biệt test mô phỏng với thiết bị thật | Nhánh `feat/netbird-mobile-pairing`: helper ghép nối phía trình duyệt `web/pairing.js` khớp quy tắc host, có test Node. Chưa có màn hình ghép nối, chưa thử trên thiết bị thật |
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

### Cổng nghiệm thu NetBird Only trên Windows

1. **Danh tính adapter:** trạng thái CLI và địa chỉ là tín hiệu để đối chiếu, không phải
   bằng chứng sở hữu adapter. Đối chiếu định danh adapter được xác nhận từ nguồn NetBird
   với LUID/GUID và địa chỉ unicast hiện hành do Windows báo. Không chọn theo tên adapter,
   dải IP hay default route; thiếu nguồn định danh hoặc có kết quả mơ hồ thì không mở.
   Tại NetBird v0.85.2, [mã adapter](https://github.com/netbirdio/netbird/blob/v0.85.2/client/iface/device/device_windows.go)
   lấy GUID thực từ LUID, nhưng [JSON status](https://github.com/netbirdio/netbird/blob/v0.85.2/client/status/status.go)
   không cung cấp định danh đó. Xem [GetAdaptersAddresses](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getadaptersaddresses)
   và [GetIfEntry2](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getifentry2).
2. **Phạm vi truyền tải:** quản trị vẫn loopback. TCP/signaling phải giới hạn trước khi
   gọi listen. Media phải giới hạn socket UDP thật, ở cả chiều gửi và nhận; chỉ lọc
   candidate SDP là không đủ. Xác minh interface đầu vào, địa chỉ nguồn đầu ra và cấm
   dùng wildcard, tự đổi sang IPv6 hoặc relay chưa được duyệt. Winsock mô tả các tùy chọn
   datagram [IP_IFLIST và IP_UNICAST_IF](https://learn.microsoft.com/en-us/windows/win32/winsock/ipproto-ip-socket-options);
   đây chưa phải bằng chứng trên Windows thật.
3. **Mất phạm vi:** khi NetBird đổi adapter, IP, profile hoặc ngắt, vô hiệu hóa thế hệ
   đang dùng, đóng toàn bộ endpoint/phiên thuộc thế hệ đó, giữ quản trị tại máy.
   Khi có lại kết nối phải xác minh từ đầu; không thay thế bằng LAN hoặc Tailscale.
4. **Thử trên VM/mạng được phép:** cùng một máy có NetBird, Tailscale và LAN; mỗi
   đường thử riêng TCP/signaling, UDP/ICE và phiên WebRTC thật. NetBird có đúng quyền
   mới kết nối được; LAN/Tailscale không gọi được qua NetBird Only. Lặp khi NetBird
   ngắt, đổi IP hoặc profile, khi IPv6 hoạt động; kiểm tra phiên cũ đã đóng và cấu hình
   LAN không tự bị thay đổi. Không dùng kết quả test thuần hay chỉ xem SDP để đánh
   dấu tiêu chí này đạt.

Kiểm thử chuẩn bị: `test_netbird_adapter_evidence` dùng mẫu tổng hợp để từ chối
adapter trùng, không rõ chủ sở hữu, ô địa chỉ không ưu tiên và dữ liệu không
đồng nhất thế hệ. Không đọc adapter thật và không cấp quyền. `test_bound_ipv4`
kiểm tra socket UDP thật trên loopback, không wildcard/fallback; chưa được Host
gọi và không chứng minh packet đến từ đúng interface. Luồng TailRTC mặc định,
bao gồm Tailscale, không đổi. Vẫn cần bộ thu Windows và đủ bốn cổng nghiệm thu
trước khi chuyển NetBird Only sang khả dụng.

### Phần đã thêm sau bàn giao (chưa nối vào Host)

- **UDP theo interface:** `tailrtc_create_scoped_ipv4(config, ipv4, if_index)` bind
  đúng một IPv4 và ghim interface ở chiều gửi (Linux `SO_BINDTOIFINDEX`, cần
  CAP_NET_RAW; Windows `IP_UNICAST_IF`; Apple `IP_BOUND_IF`). Chiều nhận: mọi
  datagram phải có `IP_PKTINFO` đúng interface và đúng địa chỉ đích, nếu không thì
  bị bỏ và đếm qua `tailrtc_scope_rejected`; thiếu packet info cũng bị bỏ. Interface
  không tồn tại thì tạo thất bại (Linux chấp nhận ghim vào index không tồn tại nên
  phải tự kiểm tra). `test_scoped_ipv4` chạy socket thật trên loopback: nhận đúng
  interface, bỏ gói khi phạm vi là interface khác, và trên Linux không nhận gói
  loopback khi ghim sang interface khác. Đường TailRTC mặc định và Tailscale không đổi.
  Chưa kiểm chứng trên Windows thật.
- **Inventory Windows:** `collectAdapterInventory` đọc mọi adapter IPv4 (kể cả
  adapter tắt) bằng `GetAdaptersAddresses`, lấy GUID từ LUID bằng
  `ConvertInterfaceLuidToGuid`, đánh dấu địa chỉ preferred theo `DadState` và trả
  `IfIndex` để ghim UDP. Lỗi API hoặc thiếu GUID thì inventory không đầy đủ. Chỉ mới
  kiểm tra biên dịch bằng MinGW.
- **Vòng đời phạm vi:** `ScopeLifecycle` cấp thế hệ mới khi xác minh, thu hồi thế
  hệ cũ khi mất NetBird hoặc đổi adapter, IP, interface index hay profile; xác minh
  lại cùng adapter vẫn được thế hệ mới, không bao giờ dùng lại thế hệ cũ.
- **Nguồn định danh adapter:** NetBird v0.85.2 yêu cầu GUID mặc định cố định
  `{f2f29e61-d91f-4d76-8151-119b20c4bdeb}` khi tạo TUN (`device_windows.go`), chỉ test
  mới đổi qua `CustomWindowsGUIDString`. Theo quyết định ở PR2, hằng số GUID không
  được coi là bằng chứng sở hữu, vì tiến trình khác có quyền quản trị có thể chiếm
  GUID đó khi NetBird không chạy. Cần một nguồn từ chính NetBird (daemon/gRPC hoặc
  bản NetBird về sau) trước khi đặt `ownershipVerified`.
- **TCP/HTTP/signaling:** `http::Server::bind_scoped_ipv4(ipv4, ifIndex, port)` chỉ
  nghe trên IPv4 đang gán (DAD preferred) cho đúng interface, từ chối nếu bảng
  interface IPv4 có weak host receive hoặc forwarding ở bất kỳ interface nào (khi đó
  gói tới địa chỉ NetBird từ LAN/Tailscale có thể vào listener), ghim chiều trả lời
  bằng `IP_UNICAST_IF` ở listener và từng kết nối. Logic kiểm tra bảng có test thuần;
  phần Winsock chỉ mới qua biên dịch MinGW, chưa chạy trên Windows.
- **Còn thiếu cho NetBird Only:** nối các phần trên vào Host, lọc candidate ICE, và toàn bộ cổng nghiệm thu 4 trên VM.

## PR3: lõi ghép nối và cấp quyền thiết bị (chưa nối vào Host)

- **Ghép nối:** quản trị tại máy (loopback) tạo mã một lần 120 bit, 24 ký tự
  Crockford base32, hạn tối đa 10 phút, mỗi mạng một mã; mã mới thay mã cũ. Thiết bị
  nhập mã trong body form, không bao giờ trong URL. Chỉ lưu digest của mã. Sai 5 lần
  thì mã bị hủy. Dùng xong mã bị xóa.
- **Thông tin xác thực thiết bị:** 32 byte ngẫu nhiên, trả một lần; host chỉ lưu
  digest (host phải tiêm SHA-256 BCrypt), so sánh thời gian hằng. Lỗi RNG thì từ chối.
- **Ràng buộc mạng:** quyền ghép qua NetBird chỉ dùng được trên NetBird, quyền LAN chỉ
  dùng trên LAN. Phiên gắn với thế hệ phạm vi mạng (`ScopeLifecycle`); đổi hoặc mất
  phạm vi thì phiên hết quyền và `closeScope` trả danh sách phiên phải ngắt.
- **Quyền riêng:** View bắt buộc; Control, Files, Clipboard tách riêng, mặc định tắt.
  Mỗi request đặc quyền gọi `allows` lại. Đổi quyền (kể cả mở rộng) ngắt phiên cũ.
- **Thu hồi và hết hạn:** `revoke`, `revokeAll`, `expire` trả về các phiên phải ngắt.
  Hạn quyền tối đa 90 ngày; tối đa 64 thiết bị, 16 phiên, 4 phiên mỗi thiết bị.
- **Mã hóa Windows:** `DeviceCrypto.cpp` dùng SHA-256 và RNG của CNG (BCrypt).
  `test_device_crypto` kiểm tra vector SHA-256 chuẩn và chạy cả vòng ghép nối bằng
  crypto thật, chỉ chạy được trên Windows (CTest trên Actions).
- **Lưu grant:** `serialize`/`restore` chỉ ghi digest, không ghi thông tin xác thực,
  token phiên hay mã ghép nối. `restore` từ chối toàn bộ nếu có một dòng sai, trùng,
  vượt giới hạn hoặc bộ đếm id đã cạn, và trả về các phiên phải ngắt.
- **Route quản trị tại máy:** `POST /api/netbird/pairing`, `POST /api/netbird/pairing/cancel`,
  `GET /api/netbird/devices`, `POST /api/netbird/devices/{id}/revoke` và
  `/capabilities`. Chỉ nhận request loopback có local key và đúng Origin, trả
  `Cache-Control: no-store`; danh sách thiết bị không chứa bí mật. Grant được ghi vào
  `device-grants.txt` cạnh `local.key` (cùng ACL riêng, ghi nguyên tử), nạp lại khi
  khởi động; tệp hỏng thì không khôi phục thiết bị nào. Host thử nghiệm không ghi.
  Chưa có route đổi mã từ xa vì listener NetBird chưa mở.
- **Còn thiếu:** route đổi mã và phiên trên listener NetBird, nối quyền vào WebRTC/input/
  tệp/clipboard, panel,
  giới hạn tốc độ theo peer, HTTPS tin cậy và khóa riêng cho LAN trước khi cân nhắc
  LAN công ty.

## PR4: phía trình duyệt (đang làm)

- `web/pairing.js` chuẩn hóa mã ghép nối giống hệt `DeviceGrants.h` (đối chiếu bằng
  vector sinh từ host), hiển thị theo nhóm 4 ký tự cho dễ gõ trên điện thoại, kiểm
  tra tên thiết bị cùng giới hạn với host, gợi ý tên chung chung từ user agent
  (ví dụ "Chrome Android", "Safari iPhone", không lấy model máy) và chỉ dựng mã vào
  body JSON, không bao giờ vào URL.
- Test là Node trên Linux; chưa thử Chrome Android hay Safari iPhone thật. Màn hình
  ghép nối và nối vào `app.js` làm sau khi host có route đổi mã trên listener NetBird.

## v1: điều khiển qua NetBird (bản đơn giản, chủ repo đã duyệt)

Mục tiêu: có NetBird là thấy và điều khiển được các máy TailRemote cùng mạng NetBird.

- Host: công tắc "NetBird" trong panel, mặc định tắt, chỉ bật được tại máy (route `/api/netbird/control`, chỉ loopback).
- Khi bật, host lấy IPv4 từ `netbird status`, yêu cầu đúng một adapter đang giữ IP đó (hoạt động, DAD preferred), rồi chỉ nghe `IP:7445` trên adapter đó (`bind_scoped_ipv4`). Media WebRTC cũng ghim vào adapter đó (`tailrtc_create_scoped_ipv4`).
- Chỉ nhận kết nối từ peer NetBird đang Connected; Host header phải là `IP:7445` hoặc `fqdn:7445`; request khác GET cần Origin khớp.
- Mất NetBird, đổi IP, đổi adapter hay đổi profile: đóng cổng 7445 và kết thúc mọi phiên NetBird, không chuyển sang LAN hay Tailscale.
- Tường lửa: quy tắc "TailRemote (NetBird TCP)" cho cổng 7445, chỉ từ 100.64.0.0/10, chỉ tồn tại khi công tắc bật.
- Panel: tab thứ ba "NetBird" hiển thị trạng thái, IP, nút "Copy link" và "Devices" (các peer có TailRemote, dò bằng `GET /api/device` mỗi khoảng 30 giây). Chọn một máy sẽ mở trình duyệt tại `http://<IP peer>:7445/`. Điện thoại có app NetBird mở được cùng địa chỉ.

Giới hạn đã chấp nhận cho v1:

- Mọi peer mà ACL NetBird cho phép đều điều khiển được; chưa có ghép nối riêng từng thiết bị (lõi ghép nối PR3/PR4 chưa nối vào v1).
- HTTP bên trong đường hầm WireGuard; trình duyệt coi là không an toàn nên clipboard có thể không chạy trên điện thoại.
- Định danh adapter dựa trên việc khớp IPv4 với `netbird status`; phần mềm độc hại có quyền admin có thể giả mạo.
