# Ponta Manager

Plugin aaPanel quản trị một VPS. Bao gồm dọn Docker, kiểm tra mạng, firewall IPv4/IPv6, IPsum, Cloudflare Real IP, NetBird, lịch chạy, nhật ký và sao lưu cấu hình.

## Cài đặt

1. Tải [pontamanager.zip](https://github.com/ngotuananh101/ponta-manager/releases/latest/download/pontamanager.zip) trong Assets. Không dùng ZIP mã nguồn do GitHub tạo tự động.
2. Mở aaPanel → App Store → Third-party Plug-ins → Import plugins. Plugin tự cài CLI. Cần Debian hoặc Ubuntu, systemd và Python 3.10 trở lên.
3. Mở Cài đặt để kiểm tra phiên bản. Đọc [hướng dẫn vận hành và hoàn tác](pontamanager/README.md) trước khi chỉnh firewall hoặc dọn dữ liệu.

## Cập nhật

Từ v1.5.0, Ponta Manager kiểm tra bản phát hành công khai mỗi 24 giờ. Có thể kiểm tra ngay trong Cài đặt → Cập nhật phần mềm. Chỉ cài sau khi quản trị viên xác nhận. Gói thử nghiệm có bước nhập khóa cần import lại ZIP chính thức một lần.

Phiên bản này không dùng chữ ký riêng hoặc token GitHub trên VPS. Trình cập nhật chỉ tải từ repo cố định qua HTTPS, đối chiếu SHA-256 với SHA256SUMS và digest của cả hai tệp từ GitHub. Nếu thiếu digest, trình cập nhật dừng. Cơ chế này phụ thuộc vào quyền kiểm soát repo GitHub. Bảo vệ nhánh main, nhánh release và các tag phát hành. Giới hạn quyền ghi workflow cho người tin cậy.

Sau khi nâng cấp qua giao diện, có thể quay lại một phiên bản trước. Mã và CLI được phục hồi cùng nhau. Cấu hình được giữ nguyên. Khi kiểm tra sau cài thất bại, trình cập nhật thử khôi phục mã đã sao lưu. Tải lại aaPanel để nhận giao diện mới.

### Chuyển từ phiên bản dùng thư mục khóa chung

Mã mới đặt khóa CLI và plugin trong `/run/ponta-console-locks` (chỉ tài khoản chạy dịch vụ được truy cập; trên VPS phải là root). Khi nâng cấp hoặc quay lui qua ranh giới này, hai phiên bản không chia sẻ khóa. Cần một cửa sổ bảo trì: kết thúc các lần thử firewall/NetBird, tạm dừng các lịch bảo trì và thao tác cập nhật tự động, chờ các tác vụ đang chạy hoàn tất, đóng các phiên CLI cũ, rồi cập nhật đồng thời plugin và CLI. Sau khi kiểm tra thành công, bật lại các lịch đã tạm dừng. Không chạy song song CLI hoặc script bảo trì cũ với bản mới. Trước khi phát hành bản chuyển đổi, kiểm thử quy trình nâng cấp và quay lui trên VPS thử nghiệm.

## Phát triển và phát hành

Cần Linux, Bash, Python 3.10+, pexpect, systemd-analyze và Node.js. Chạy từ thư mục gốc dưới tài khoản thường.

```bash
bash scripts/test.sh
python3 scripts/build.py v1.5.0
```

Gói cài và SHA256SUMS nằm trong dist. CI kiểm thử trên nhánh chính và pull request. Khi có thay đổi mới trên main, đẩy tag mới theo mẫu vX.Y.Z. Ví dụ cho bản tiếp theo.

```bash
git tag v1.5.1
git push origin v1.5.1
```

GitHub Actions chạy kiểm thử, đóng gói theo phiên bản tag và tạo Release với hai tệp. Có thể dùng nhánh release/vX.Y.Z trỏ đúng HEAD của main nếu chưa có tag để workflow tự tạo tag. Nếu có releases/vX.Y.Z.md thì dùng tệp đó làm ghi chú, nếu không sẽ tạo tự động. Không cần khai báo signing secret. Tài khoản chạy workflow cần quyền contents write để tạo Release. Không di chuyển tag đã phát hành.

Bản cập nhật trực tiếp giữ cấu trúc chín tệp của v1.5.0. Khi thay cấu trúc hoặc thêm phụ thuộc hệ thống, cần bản chuyển tiếp hoặc import ZIP thủ công.
