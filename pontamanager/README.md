# Ponta Manager 1.5.0 cho aaPanel

Plugin quản trị một VPS. Giao diện tiếng Việt hoặc tiếng Anh, sáng hoặc tối. Một số thông báo hệ thống và kết quả từ Ponta Console giữ nguyên ngôn ngữ gốc. Gói kèm mã nguồn Python, HTML và trình cài đặt. Không cần máy chủ quản lý riêng.

## Giao diện 1.5.0

Hộp thoại dùng nút Hủy và Xác nhận. Nhấn Esc để hủy trước khi chạy. Bước giữ hoặc hoàn tác thay đổi mạng vẫn hoạt động riêng.

Tổng quan tập trung vào lịch bảo trì và hoạt động gần đây. Vào Cài đặt để kiểm tra sức khỏe. Hộp xác nhận tóm tắt lựa chọn và thông báo hiển thị trạng thái tác vụ. Mở Chi tiết kỹ thuật để xem cấu hình đầy đủ, lỗi gốc hoặc liên kết đăng nhập NetBird. Nhật ký vẫn hiển thị log trực tiếp.


Cửa sổ tự căn giữa khi mở. Sau khi kéo hoặc thay đổi kích thước, bấm nút Căn giữa cạnh nút Căn sát phải để đưa cửa sổ về giữa. Trong khung Layui của aaPanel, kéo thanh tiêu đề hoặc vùng trống cạnh tên mục. Nút mũi tên có vạch đứng căn cửa sổ sát mép phải. Kéo góc dưới bên phải để đổi kích thước. Giao diện thu gọn thanh bên khi cửa sổ hẹp. Với panel dùng khung khác, plugin hiển thị trong vùng được cấp và giữ cơ chế điều khiển cửa sổ của panel.

Khi nâng cấp, đóng plugin rồi nhập lại ZIP. Trình cài đặt cài mới hoặc cập nhật cả plugin và CLI tại /usr/local/sbin/ponta-console, kiểm tra phiên bản và đối chiếu hai bản mã. Không cần đồng bộ thủ công. Mở Cài đặt để kiểm tra trạng thái và phiên bản. Nếu vẫn thấy giao diện cũ, tải lại trang bằng Ctrl+Shift+R.

Bản cũ của những tệp chương trình cần thay được lưu theo thời gian trong /var/backups/ponta-console. Nếu kiểm tra sau khi ghi thất bại, trình cài thử khôi phục CLI và backend trước đó. Thư mục giao diện do aaPanel quản lý riêng. Trình cài không ghi lại tùy chọn, timer, cache IPsum, cấu hình NetBird, Docker hay firewall. Nếu đang thử thay đổi mạng, hãy giữ hoặc hoàn tác trước khi cập nhật. Trình cài từ chối thay tệp lạ, liên kết tượng trưng hoặc hạ phiên bản CLI mới hơn.

Trong IPsum → Cài đặt IPsum, chọn Level 1–8 rồi bấm Lưu và cập nhật ngay. Mặc định là 3. Mức thấp có danh sách lớn hơn, tốn RAM hơn và tăng nguy cơ chặn nhầm. Hãy giữ đường truy cập dự phòng. Nguồn https://github.com/stamparm/ipsum. Nếu tải hoặc kiểm tra danh sách thất bại, bản lưu cũ được giữ lại. Mức cache cũ có thể chưa xác định cho tới lần cập nhật thành công. Phục hồi tùy chọn chỉ thay mức cho lần cập nhật sau.

FORWARD hiển thị các chuỗi bộ lọc ip và inet. Khi chỉ có chuỗi do dịch vụ quản lý hoặc không có chuỗi phù hợp, hãy dùng Quy tắc cổng để quản lý cổng công khai Docker. Không tự tạo chuỗi hay thay policy của Docker và NetBird.

## Cài lần đầu

1. Dùng Debian hoặc Ubuntu có systemd, /usr/bin/python3 từ 3.10 và aaPanel Linux tại /www/server/panel. Plugin cần phiên quản trị aaPanel với backend chạy quyền root. Nên thử trên VPS phụ có console khôi phục trước khi dùng trên máy chính.
2. Trong aaPanel mở App Store → Third-party Plug-ins → Import plugins. Chọn nguyên file pontamanager.zip và cài đặt. Nếu nâng cấp, sao lưu trước vì aaPanel thay thư mục plugin trùng tên. Hướng dẫn aaPanel tại https://www.aapanel.com/docs/Function/AppStore.html
3. Mở Ponta Manager → Cài đặt. Xem trạng thái Ponta Console và chính sách dọn tự động. Import ZIP không tự bật lịch, đổi firewall hoặc khởi động lại Docker. Timer Ponta Console gọi _scheduled sẽ dùng CLI mới trong lần chạy tiếp theo. Máy chưa có tùy chọn Ponta Manager dùng mặc định Safe 7 ngày cho lịch Docker. Timer Bash cũ cần chuyển riêng.
4. Dùng nút kiểm tra sức khỏe ở Cài đặt. Cài các phụ thuộc còn thiếu trong Cài đặt. Docker rootful và aaPanel Nginx do bạn cài riêng nếu cần. Chỉ bật từng lịch sau khi kiểm tra. Tránh tạo lịch trùng trong Cron của aaPanel.
5. Trong Sao lưu, tạo bản sao trước khi sửa cấu hình. Trong Cài đặt, có thể chọn múi giờ Asia/Ho_Chi_Minh. Biểu thức OnCalendar theo giờ VPS, thời điểm trên giao diện theo trình duyệt.

## Docker

| Chế độ | Đối tượng đủ điều kiện theo số ngày giữ |
|---|---|
| Safe | Cache build dangling và image dangling. Mặc định 7 ngày |
| Standard | Thêm container đã exited và network local rời |
| Deep Clean | Cache build không dùng, image không được container tham chiếu có tối đa một tag, container exited và network local rời |
| Volume Clean | Volume local không được tham chiếu, gồm cả volume có tên. Phải tích chọn thủ công |
| Tùy chỉnh | Chọn từng nhóm và số ngày. 0 bỏ giới hạn tuổi khi dọn thủ công |

- Lịch tự động chỉ cho Safe hoặc Standard, tối thiểu một ngày. Không dọn volume theo lịch. Lệnh dọn thủ công của CLI cũ giữ hành vi riêng, có thể xóa rộng hơn và không áp dụng danh sách bảo vệ của plugin.
- Nhập tên chính xác các container cần giữ, cách nhau bằng dấu phẩy. Gắn nhãn `ponta.protect=true` riêng cho từng container, image, network hoặc volume cần giữ. Nhãn không áp dụng cho cache build. Tuổi tính từ lúc container dừng, hoặc lúc tài nguyên được tạo. Bỏ qua tài nguyên thiếu mốc hợp lệ.
- Xem trước, bỏ chọn đối tượng cần giữ và bấm **Xác nhận**. Danh sách được đối chiếu lại trước khi dọn. Cache build dùng bộ lọc của Docker và vẫn chạy khi bỏ chọn mọi dòng nếu nhóm cache đang bật. Tránh deploy đồng thời. Không có hoàn tác cho dữ liệu đã xóa. Sao lưu cơ sở dữ liệu và volume riêng.
- Số liệu dung lượng lấy từ Docker và biến động ổ đĩa chứa Docker, có thể chịu ảnh hưởng của tác vụ khác. Giới hạn log cập nhật /etc/docker/daemon.json sau khi dockerd kiểm tra. Nếu có file cũ, bản sao nằm trong /var/backups/pontamanager/daemon-*.bak. Chủ động thu xếp khởi động lại Docker và tạo lại container để nhận mặc định mới.
- Kiểm tra mạng dùng iproute2 và nsenter. Nếu không chỉ định đích và không có container chạy, plugin dùng alpine:3.22 tạm để thử ping, DNS và HTTPS qua api.ipify.org. Container tự xóa, image được giữ lại.

## Tường lửa và NetBird

Giữ một phiên SSH dự phòng và quyền vào console nhà cung cấp. Khi đang thử, kết nối lại SSH và aaPanel từ phiên mới rồi mới chọn **Giữ thay đổi**. Phiên cũ có thể vẫn hoạt động do established. Đừng reboot, cập nhật plugin hoặc reload firewall trong thời gian thử. Nếu mất kết nối, chờ systemd thử khôi phục. Có thể dùng các lệnh sau trong phiên dự phòng sau khi cài plugin.

| Thay đổi | Thời gian tối đa | Hoàn tác khi đang thử |
|---|---|---|
| INPUT VPS, Docker và proxy | 180 giây | `sudo ponta-console firewall rollback` |
| FORWARD của host | 300 giây | `sudo ponta-console rollback` |
| Ngắt NetBird hoặc đổi Exit Node | 120 giây | `sudo ponta-console netbird rollback` |

- Trước khi chuyển VPS sang DROP, cho phép cổng SSH, cổng quản trị aaPanel thực tế và các dịch vụ cần thiết. Giao diện web không biết IP phiên SSH nên yêu cầu rule cho phép SSH khi kiểm tra. IP/CIDR cách nhau bằng dấu phẩy. nftables của aaPanel, NetBird và firewall nhà cung cấp vẫn có thể chặn riêng.
- Docker mặc định DROP khi tạo phạm vi mới. Chọn đúng WAN, bridge và cổng công khai bên trái ánh xạ. Ví dụ 8000 → 8080 thì nhập 8000. IPv4 và IPv6 dùng bảng inet. Đường DNAT qua FORWARD và docker-proxy qua INPUT cần kiểm tra riêng từ ngoài VPS. Nếu VPS DROP, mở cổng proxy ở cả hai phạm vi. Cần docker.service, cgroup v2 và nft socket cgroupv2. Hook lọc proxy có thể ngăn Docker khởi động nếu nạp quy tắc thất bại. Không áp dụng cho rootless, host network, Swarm hoặc direct routing.
- FORWARD chỉ sửa chain host tương thích đã tồn tại. ACCEPT mở rộng lưu lượng chuyển tiếp, giữ các rule chặn có điều kiện. Nếu chỉ cần container ra Internet, ưu tiên Docker → WAN.
- NetBird có cài qua APT, kết nối qua liên kết đăng nhập trong log, ngắt và chọn Exit Node đã được cấp. Không chia sẻ link xác thực. Việc cài gói và kết nối lần đầu không có hẹn giờ hoàn tác.

## Bảo trì và khôi phục

- IPsum lọc IPv4 theo danh sách, tìm kiếm cache, xem lượt chặn và khôi phục danh sách đã lưu. Cloudflare cập nhật dải Real IP vào /www/server/panel/vhost/nginx/0.cloudflare_realip.conf và kiểm tra Nginx.
- Lịch chạy quản lý timer Docker, IPsum, Cloudflare. Nhật ký hiển thị log dịch vụ và lịch sử gần nhất. Thông báo email cần /usr/sbin/sendmail đã cấu hình. Nút thử gửi thư thật. Ngưỡng ổ đĩa kiểm tra phân vùng / sau lần chạy lịch thành công.
- Sao lưu lưu tùy chọn, lịch do Ponta quản lý và chính sách firewall đã lưu. Khôi phục từng phần, tạo bản sao trước khi phục hồi. Cài lại timer thiếu trước khi phục hồi lịch. Không chứa volume, dữ liệu ứng dụng, khóa NetBird, cache IPsum, cấu hình Nginx hay toàn bộ ruleset. Lưu bản sao ngoài VPS để phòng mất máy.
- Cấu hình và sự kiện tại /var/lib/pontamanager. Bản sao tại /var/backups/pontamanager và /var/backups/ponta-console. Tác vụ đang chạy tại /run/pontamanager. Trình xử lý tại /usr/local/lib/pontamanager. Plugin không mở cổng web riêng.
- Gỡ plugin trong aaPanel mặc định giữ CLI và lịch. Muốn gỡ cả hai, trước khi xóa plugin hãy vào Cài đặt → Tùy chọn khi gỡ plugin → Gỡ CLI và lịch bảo trì. Xem danh sách và xác nhận. Thao tác này tạo bản sao cấu hình, gỡ lịch Ponta đang quản lý cùng lịch khôi phục IPsum liên quan và xóa tệp CLI. Cache, nhật ký, cấu hình và bản sao được giữ lại. Khi còn hook Docker hay firewall của Ponta, hãy giữ CLI. Kiểm tra riêng các script ngoài plugin đang dùng lệnh này.

## Phạm vi kiểm thử

Đã kiểm tra mã Python, JavaScript, bộ kiểm thử logic và Chromium với dữ liệu mô phỏng. Chưa xác nhận trên aaPanel thật. Phiên bản panel cần hỗ trợ adapter Flask, phiên login và endpoint /plugin?action=a&name=pontamanager&s=rpc. Nếu lỗi, kiểm tra phiên đăng nhập, quyền root, đường dẫn, phiên bản Python, systemd và nhật ký panel. Không tắt xác thực để khắc phục lỗi.

## GitHub Updater 1.5.0

Trong Cài đặt → Cập nhật phần mềm, chọn Kiểm tra cập nhật. Kênh Stable dùng HTTPS và không cần khóa ký. Chỉ cài từ repo chính thức do bạn tin cậy. Nếu từng cài gói thử nghiệm yêu cầu khóa, hãy import lại ZIP phát hành chính thức một lần.

Timer pontamanager-check.timer chỉ đọc metadata công khai từ ngotuananh101/ponta-manager sau khoảng một phút và mỗi 24 giờ. Nếu timer không hoạt động, dùng Kiểm tra cập nhật. Chỉ cài khi quản trị viên xác nhận. Plugin kiểm tra SHA-256 của ZIP với tệp SHA256SUMS và giá trị digest của cả hai tệp từ GitHub, phiên bản, tên tệp và kích thước trước khi thay mã. Không thực thi install.sh tải về. Nếu kiểm tra CLI hoặc backend sau khi ghi thất bại, plugin thử khôi phục tệp cũ. Mất điện giữa lúc ghi có thể cần import lại.

Sau một lần cập nhật qua giao diện, có thể quay về bản ngay trước từ /var/lib/pontamanager/previous.zip. Quay lại chỉ khôi phục mã, giữ cấu hình hiện tại. Tải lại trang aaPanel sau khi cài hoặc quay về bản trước. Gỡ plugin cũng bỏ timer kiểm tra phiên bản. Hướng dẫn phát hành tại https://github.com/ngotuananh101/ponta-manager.
