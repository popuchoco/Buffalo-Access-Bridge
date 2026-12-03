# Buffalo Access Bridge

[English](README.md) | [繁體中文](README.zh-TW.md)

以 Python 撰寫的 **非官方** Buffalo NAS ACP 工具，提供診斷，以及依精確 profile 控制 SSH/Telnet 服務生命週期的功能。

> **重要：** 本專案與 Buffalo 無關，也未獲 Buffalo 認可或支援。透過 ACP 開啟 SSH/Telnet 屬非官方存取方式。韌體更新、重設或重新啟動可能改變或移除通道，也可能妨礙復原。使用者須自行承擔風險。

## 支援狀態

相容性由 `profiles/` 中的精確產品識別字串與韌體條件定義。目前只有一份已驗證 profile：**LS520DE 韌體 4.54**。不可將該 profile 當成其他型號、韌體版本或硬體批次的範本；Linux Kernel 或 CPU 相同不代表相容。

## 功能

- 透過 ACP 探索及診斷使用者指定的單一 NAS，不掃描子網。
- 使用固定且經審閱的 profile 命令；設備或預期狀態不符時停止，不猜測操作方式。
- 可檢查本機 Debian 套件，並將 static ARMHF BusyBox 暫存至 NAS 的 `/tmp`，供相符流程使用；不安裝套件，也不修改開機常駐設定。
- 提供明確的 SSH/Telnet 啟停流程與有限 TTL，另有獨立的實驗性 SSH root 空密碼流程。
- 將 profile、ACP 協定、通道生命週期、SSH/PAM 復原及 Telnet 復原分為不同模組。

## 安全與復原

- **SSH 空 root 密碼風險極高。** 流程會暫時設定 `PermitEmptyPasswords`；有效 `UsePAM=yes` 時，還可能透過 sshd 專用 PAM 副本接受空密碼。任何可連到 TCP 22 的主機都可能嘗試 root 登入。`PermitEmptyPasswords` 是 sshd 全域設定，因此工具會先檢查是否有其他空密碼帳號。
- **Telnet 是明文協定。** 任何可連到 TCP 23 的主機都可能監聽登入資料或嘗試存取。不可對網際網路或不可信任 LAN 開放。
- ACP discovery 是未認證 UDP；ACP 也沒有現代 TLS 傳輸保護。只在可信任、隔離的管理網路操作。Discovery 輸出（包含 JSON）可能含設備識別資料與 ACP key，請視為敏感資訊。
- 預設不清空 root 密碼。一般流程會備份並嘗試透過 TTL/手動方式復原；`--keep-root-password-empty` 可依明確選擇保留空密碼及其復原備份。
- TTL 計時器及 NAS watchdog 都是 **best-effort，不是安全邊界**。斷電、重開機、網路中斷、程序被終止、儲存故障或韌體差異，都可能使自動復原失敗。每次操作後都要確認服務及登入狀態。

## 安裝

需要 Python 3.10 或更新版本。執行時只依賴 Python 標準函式庫。

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -e .
babb --help
```

也可以在 repository 根目錄直接執行：

```powershell
$env:PYTHONPATH = "src"
python -m buffalo_access_bridge --help
```

## 快速開始

請將 `192.0.2.10` 與範例 MAC 換成已核對的單一 NAS 位址。`192.0.2.0/24` 是文件專用保留網段，不是實機範例。

```text
babb discover --target 192.0.2.10 --mac aa:bb:cc:dd:ee:ff
babb doctor --target 192.0.2.10 --mac aa:bb:cc:dd:ee:ff
babb diagnose --target 192.0.2.10 --mac aa:bb:cc:dd:ee:ff
```

`diagnose` 只執行固定唯讀探測，並以隱藏提示要求 ACP 管理員密碼。不要將密碼放在命令列。實際寫入前，請核對回報的產品與韌體是否符合所選 profile。`--mac` 僅供 discovery 相容性使用，不是認證方式。

### 暫存 BusyBox

請準備來自可信來源的 ARMHF static BusyBox Debian 套件，並獨立核對 SHA-256。使用本機傳輸時可不提供雜湊，但強烈建議提供；鏡像模式則強制要求雜湊。

```powershell
babb stage-busybox `
  --target 192.0.2.10 `
  --mac aa:bb:cc:dd:ee:ff `
  --deb .\busybox-static.deb `
  --expected-sha256 <DEB_SHA256> `
  --apply
```

本機傳輸模式會啟動短效、只提供單一檔案的 HTTP server，由 NAS 拉取 binary 至 `/tmp/busybox`。傳輸未加密，請使用隔離網路。`--via-nas-mirror` 可改用程式內固定鏡像網址，且必須指定 `--expected-sha256`。工具會驗證套件/binary 並執行 smoke test；不會安裝 Debian 套件或啟動 Telnet。

### 開通與關閉通道

```text
babb enable ssh --target 192.0.2.10 --profile profiles/LS520DE-fw4.54.json --ttl-minutes 15 --apply
babb disable ssh --target 192.0.2.10 --profile profiles/LS520DE-fw4.54.json --apply
```

目前已驗證 profile 的 Telnet 標示為 experimental，必須明確 opt-in。它需要已暫存且含 `telnetd` applet 的 BusyBox，並且仍是未加密服務：

```text
babb enable telnet --target 192.0.2.10 --profile profiles/LS520DE-fw4.54.json --ttl-minutes 10 --allow-experimental --apply
babb disable telnet --target 192.0.2.10 --profile profiles/LS520DE-fw4.54.json --apply
```

### 暫時允許空密碼 root SSH

SSH TCP 22 必須已開啟。此實驗性操作預設使用有限 TTL，並要求明確 opt-in 及互動式風險確認：

```text
babb reset-ssh-root --target 192.0.2.10 --profile profiles/LS520DE-fw4.54.json --ttl-minutes 5 --allow-experimental --allow-sshd-pam-nullok --apply
```

有效 `UsePAM=yes` 時，工具會核對 profile 宣告的 PAM 版型，建立 sshd 專用認證副本，只修改副本、不改寫共用 auth stack。`--allow-sshd-pam-nullok` 與額外確認表示操作者同意這項暫時放寬。root 密碼流程復原後，SSH 服務本身可能仍在執行；若不再需要，需另外關閉。

手動還原既有登入備份（Telnet 必須先停止）：

```text
babb restore-login --target 192.0.2.10 --profile profiles/LS520DE-fw4.54.json --apply
```

除非已有明確復原計畫，請避免使用 `--no-auto-shutdown`、`--no-auto-restore` 及 `--keep-root-password-empty`。完整操作與復原步驟請見操作手冊。

## 文件

- [操作手冊](docs/OPERATIONS.md) — 繁體中文
- [產品架構與系統設計](docs/ARCHITECTURE.md) — 繁體中文
- [去識別化實機驗證紀錄](docs/VALIDATION.md) — 繁體中文；列出驗證範圍及未測項目
- [第三方致謝](THIRD_PARTY.md)
- [版本紀錄](CHANGELOG.md)

## 開發

```powershell
python -m pip install -e .
python -m unittest discover -s tests -v
```

請從 repository 根目錄執行。若未使用 editable install，先設定 `PYTHONPATH=src`。

## 授權

本專案採 **GPL-2.0-only** 授權。授權文字與上游來源請見 [LICENSE](LICENSE)、[LICENSES](LICENSES/) 及 [THIRD_PARTY.md](THIRD_PARTY.md)。本 repository 未附 ACP Commander Java 原始碼或 JAR。
