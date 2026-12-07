# Ubuntu IP Finder

在 Windows 上通过可信的 SSH 主机指纹查找 Ubuntu 当前的 IPv4 地址。适用于目标电脑使用 DHCP、地址可能变化的场景。

## 在 Ubuntu 上编译 Windows EXE

需要 **Go 1.24 或更新版本**。用 `go version` 确认版本。Windows 界面使用 Fyne，交叉编译 Windows x64 需要启用 CGO 并安装 MinGW-w64 工具链：

```bash
sudo apt update && sudo apt install -y gcc-mingw-w64-x86-64 g++-mingw-w64-x86-64
```

在包含 `go.mod` 的项目目录执行：

```bash
go mod tidy && \
CGO_ENABLED=1 GOOS=windows GOARCH=amd64 \
CC=x86_64-w64-mingw32-gcc CXX=x86_64-w64-mingw32-g++ \
go build -trimpath -ldflags="-H=windowsgui" -o FindUbuntu.exe .
```

将生成的 `FindUbuntu.exe` 复制到 Windows，双击打开界面。EXE 所在目录需要可写，以便程序保存指纹。如果同目录里还留有旧版本的 `FindUbuntu.exe.manifest`，请移除该旧文件。

## 填写 IPv4 范围

在界面顶部的「IPv4 范围」输入允许查找的地址，每行一项。可以混合填写以下格式：

| 要查找的地址 | 填写示例 |
| --- | --- |
| 一个已知 IP | `192.168.76.133` |
| 一段 IP，包含起止地址 | `192.168.76.100-192.168.76.150` |
| 整个 /24 网段 | `192.168.76.0/24` |

如果目标 Ubuntu 之前的 IP 是 `192.168.76.133`，且确认子网掩码是 `255.255.255.0`，就在「IPv4 范围」填 `192.168.76.0/24`，在「历史 IP（可选）」填 `192.168.76.133`。程序会先检查这个历史地址，匹配失败后继续检查范围内的其他地址。

`192.168.76.0/24` 会检查 `192.168.76.1` 到 `192.168.76.254`。单独填 `192.168.76.254` 只会检查这一个地址。请按实际子网掩码填写 CIDR。最多支持 4096 个去重后的 IPv4 地址。

## 获取并填写 SSH 主机指纹

在**目标 Ubuntu 本机**执行：

```bash
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub -E sha256
```

在输出中复制从 `SHA256:` 开始到下一个空格为止的完整字段，填入「可信 SSH 主机指纹」，「密钥类型」选 `ED25519`。输出中的位数、注释和末尾的 `(ED25519)` 都无需填写。

如果目标 SSH 服务使用 RSA 主机密钥，将命令中的公钥路径改为 `/etc/ssh/ssh_host_rsa_key.pub`，界面选 `RSA`。如果目标重装系统或重新生成了 SSH 主机密钥，请在目标机上重新获取可信指纹。

开始查找或正常关闭窗口时，程序会将有效指纹和密钥类型保存到 EXE 同目录的 `FindUbuntu.json`，下次打开自动填入。把 EXE 移到其他目录时，可以把这个 JSON 一起复制过去。

## 使用注意点

- 目标 Ubuntu 需要运行 SSH 服务。可在目标机上用 `systemctl is-active ssh` 检查。SSH 默认端口是 `22`，使用自定义端口时，在界面填实际端口。
- Clash 接入内网后，Windows 需要能通过系统网络连接访问目标网段的 SSH 端口。仅开启浏览器或系统 HTTP 代理时，需要另外确认目标网段的 TCP 连接是否已经通过 TUN 或其他系统路由接入。若已知一个待测地址，可以用 PowerShell 执行 `Test-NetConnection 192.168.76.133 -Port 22`，查看 `TcpTestSucceeded`。
- 默认找到匹配项后停止查找，进度条停在实际完成的位置。勾选「继续查找所有匹配 IP」会检查剩余地址。若多个 IP 返回相同指纹，需要在目标机上核实是否存在克隆系统共用主机密钥的情况。
- 「拒绝连接」通常表示该地址的 SSH 端口未监听或连接被拒绝。「超时」时检查目标网段路由、防火墙和端口。未找到匹配项时，还应核对指纹和密钥类型。
