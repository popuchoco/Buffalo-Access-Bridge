# Buffalo Access Bridge 操作手冊

本手冊說明管理端安裝、目標核對、BusyBox 暫存、SSH/Telnet 開通及復原流程。命令範例使用文件保留位址與假 MAC；請替換為**單一、已授權 NAS** 的資料，不要把設備識別資料或診斷輸出貼回 issue、聊天或公開日誌。

## 0. 先讀：操作邊界與風險

- 目前公開 profile 的驗證範圍有限；只可用與 ACP 回報的產品字串及韌體版本精確相符的 profile。未匹配時停止，不要複製或放寬 profile 條件。
- Buffalo 官方韌體並未認可本工具所開啟的 SSH/Telnet 通道。韌體更新、重設或重開機可能改變服務、帳號或可復原性；官方支援與保固不因使用本工具而成立。
- ACP discovery 是未認證 UDP；ACP 也不是 TLS 保護的安全管理通道。只在可信任、隔離的管理網段操作。工具不掃描子網，只向 `--target` 指定的 IPv4 發送封包。
- Telnet 是明文通道。任何可到 NAS TCP 23 的主機都可能讀取登入資料或嘗試登入；不得將它暴露至網際網路或不可信任 LAN。
- `reset-ssh-root` 會暫時清空 root 密碼並設定 `PermitEmptyPasswords yes`。當有效 `UsePAM=yes` 時，經額外同意後會為 sshd 暫時使用含 `nullok` 的專用 PAM 副本。任何可到 TCP 22 的主機都可能以空密碼嘗試取得 root。不要在未隔離的網路執行。
- TTL、管理端計時器與 NAS watchdog 都是 best-effort，不是安全邊界。斷電、重開機、網路中斷、程序被強制終止、檔案系統故障或韌體差異都可能令服務、空密碼或 PAM 設定未如期復原。操作期間保持管理連線，結束後親自確認狀態。
- 避免 `--no-auto-shutdown`、`--no-auto-restore` 及 `--keep-root-password-empty`。若確實使用，操作者必須負責手動關閉通道與還原登入狀態。

## 1. 安裝與命令列

需求：管理端 Python 3.10 或更新版本；可路由至 NAS 的管理網路；ACP UDP 22936 可達。使用本機 HTTP 傳送 BusyBox 時，NAS 還需要能連回管理端的暫時 HTTP 埠，且管理端防火牆必須允許該連線。

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -e .
babb --help
```

不安裝套件也可在 repository 根目錄執行：

```powershell
$env:PYTHONPATH = "src"
python -m buffalo_access_bridge --help
```

不要把管理密碼放在命令列、批次檔、環境變數、shell history 或 profile。需要認證的命令使用隱藏提示取得密碼。

## 2. 目標核對與唯讀診斷

先從 NAS 管理頁、路由器或機身標籤確認目標 IP/MAC，再只對該 IP 探索：

```powershell
babb discover --target 192.0.2.10 --mac aa:bb:cc:dd:ee:ff
babb doctor --target 192.0.2.10 --mac aa:bb:cc:dd:ee:ff
babb diagnose --target 192.0.2.10 --mac aa:bb:cc:dd:ee:ff
```

`--mac` 是部分韌體 discovery 相容選項，不是身份驗證。必須人工核對回覆的產品字串與韌體版本，確認 profile 的 `match` 完全符合。`diagnose` 只跑固定唯讀探測，但輸出可能包含主機名、MAC、產品/韌體資訊及本機路徑；請勿未去識別化就分享。`discover --json` 會包含 ACP 裝置 key，除非確有需要，避免輸出、保存或分享 JSON。

`doctor` 顯示 TCP 22/23 是否可連。開通 SSH root 前，TCP 22 必須已開；若未開，先按「啟動 SSH 服務」處理。

## 3. 暫存 BusyBox（非套件安裝）

本功能適用於目標缺少所需 applet、但有已驗證的 static ARMHF BusyBox 可用時。NAS 不需要預先有 BusyBox、Bash、`sudo`、編輯器或 `ipkg`。工具在管理端讀取 `.deb`，檢查 Debian 架構與 ELF 格式，只抽出 `bin/busybox`，並將 binary 暫存至 `/tmp/busybox`。不會執行套件安裝、不會寫入開機設定、不會 remount rootfs，也不會啟動 Telnet。

準備好從可信來源取得的 BusyBox `.deb`，並先核對套件 SHA-256。使用本機 HTTP 傳輸：

```powershell
babb stage-busybox `
  --target 192.0.2.10 `
  --mac aa:bb:cc:dd:ee:ff `
  --deb .\busybox-static.deb `
  --expected-sha256 <DEB_SHA256> `
  --apply
```

管理端會啟動只提供單一隨機 URL 的短效 HTTP server，NAS 以 `wget` 拉取；這是未加密的區域網路傳輸，請使用隔離網段。若管理端入站防火牆不允許，可明確選擇文件所述固定鏡像流程：

```powershell
babb stage-busybox `
  --target 192.0.2.10 `
  --mac aa:bb:cc:dd:ee:ff `
  --deb .\busybox-static.deb `
  --expected-sha256 <DEB_SHA256> `
  --via-nas-mirror `
  --apply
```

鏡像模式使用程式內固定網址，不接受任意 URL，且強制要求套件 SHA-256。雜湊須來自可信的獨立來源；雜湊只證明內容與預期值相符，不證明來源本身可信。操作前先用不帶 `--apply` 的呼叫檢視計畫。成功後工具會對 `/tmp/busybox` 執行 smoke test，並回報 binary 雜湊。若路徑已存在非空檔案，工具拒絕覆寫。

`extract-busybox` 可在管理端單獨抽出並檢查 binary，但不會傳到 NAS：

```powershell
babb extract-busybox --deb .\busybox-static.deb --output .\babb-busybox --expected-sha256 <DEB_SHA256>
```

`/tmp` 通常是暫存位置；不要把檔案存在性視為重開機後持續保證。此 CLI 沒有通用遠端 shell 或強制刪檔指令；若要移除暫存 binary，使用已授權且可稽核的管理方式。

## 4. 啟動 SSH 服務

若 TCP 22 已開，略過本節。若尚未開，最容易與後續空密碼 root SSH 流程配合的方式，是在第一個終端機啟動有限 TTL，並讓這個命令保持執行：

```powershell
babb enable ssh --target 192.0.2.10 --mac aa:bb:cc:dd:ee:ff `
  --profile profiles/LS520DE-fw4.54.json --ttl-minutes 15 --apply
```

它會在 15 分鐘後嘗試關閉 SSH。開通後另開第二個終端機，於服務仍開啟期間執行下一節的 root 流程。確認使用中的 profile 已與實機完全匹配；不可將範例 profile 用於其他機型或韌體。

若不使用雙終端機有限 TTL，亦可明確選 `--no-auto-shutdown`；這會要求額外 IP 綁定確認並需手動 `babb disable ssh ... --apply`。不建議長時間保持通道開啟。

## 5. 暫時允許空密碼 root SSH

先確認 TCP 22 已開啟、網路已隔離、沒有其他空密碼帳號，且有可用的 ACP 管理員登入方式。執行時必須使用實際匹配的 profile：

```powershell
babb reset-ssh-root `
  --target 192.0.2.10 `
  --mac aa:bb:cc:dd:ee:ff `
  --profile profiles/LS520DE-fw4.54.json `
  --ttl-minutes 5 `
  --allow-experimental `
  --allow-sshd-pam-nullok `
  --apply
```

預設為 dry-run；寫入前需輸入 ACP 管理員密碼、兩個風險確認字串及目標 IP。對含 PAM 相容設定的 profile，CLI 會要求 `--allow-sshd-pam-nullok`，即使當次有效 `UsePAM` 最後為關閉也一樣；只有檢測到有效 `UsePAM=yes` 才會實際準備專用 PAM 副本。工具會先備份必要狀態、排定管理端計時器及裝置端 watchdog，再變更 root 密碼與 sshd 設定。任何版型/狀態與 profile 不符即拒絕繼續。

有限 TTL 到期或按 `Ctrl+C` 時，工具會嘗試還原 sshd/PAM 與原 root 密碼。排程完成後，SSH 服務本身仍可能保持運行；若本次只為臨時處理，接著停止 SSH：

```powershell
babb disable ssh --target 192.0.2.10 --mac aa:bb:cc:dd:ee:ff `
  --profile profiles/LS520DE-fw4.54.json --apply
```

即使選擇 `--keep-root-password-empty`，TTL 復原仍會嘗試還原 sshd/PAM 限制，但保留原 root 密碼備份；需另用 `restore-login` 還原原密碼。`--no-auto-restore` 不安排任何計時復原，僅可搭配 keep-empty 選項並且風險極高；應避免使用。

## 6. 啟動 Telnet

Telnet 只適用於已匹配 profile、`/tmp/busybox` 有 `telnetd` applet、`/bin/login` 與 pseudo-terminal 條件通過的設備。預設會建立有限 TTL，最短 1 分鐘、最長 120 分鐘：

```powershell
babb enable telnet --target 192.0.2.10 --mac aa:bb:cc:dd:ee:ff `
  --profile profiles/LS520DE-fw4.54.json --ttl-minutes 10 `
  --allow-experimental --apply
```

Telnet 明文傳輸，任何可連到 TCP 23 的主機都能觀察登入流量；僅應在隔離的維護網段短時間使用。有限 TTL 中保持管理端命令執行，NAS 另排定 best-effort watchdog。

若經過風險評估仍需清空 root 密碼，必須另外明確加上 `--allow-empty-root-password`。需要在 Telnet 停止後仍保留空密碼時，再加 `--keep-root-password-empty`；此時停用服務不會自動還原 root 密碼，需執行 `restore-login`。避免同時使用無自動關閉與保留空密碼。

手動停用及檢查：

```powershell
babb disable telnet --target 192.0.2.10 --mac aa:bb:cc:dd:ee:ff `
  --profile profiles/LS520DE-fw4.54.json --apply
babb doctor --target 192.0.2.10 --mac aa:bb:cc:dd:ee:ff
```

## 7. 復原與結束檢查

如選擇保留空 root 密碼，或需明確處理既有登入備份，先確認 Telnet 已停止，再執行：

```powershell
babb restore-login --target 192.0.2.10 --mac aa:bb:cc:dd:ee:ff `
  --profile profiles/LS520DE-fw4.54.json --apply
```

此命令會還原存在的 SSH/PAM 與 Telnet 登入備份；Telnet 尚開啟時會拒絕還原其登入檔案。復原後以 `doctor` 確認 TCP 23 關閉；若不需要 SSH，再用 `disable ssh` 關閉 TCP 22。不要只因命令顯示成功就假設 root 密碼或服務狀態正確；使用唯讀診斷或設備管理介面交叉核對。

若工具報告還原失敗、備份路徑已存在或只有部分備份檔：停止重試，不要手動刪除 `.babb-*` 檔案；保留備份並使用受控的本機/廠商復原方式檢查。重開機、強制結束程序及 firmware upgrade 不保證會清除暫存或恢復狀態。

## 8. 常見阻礙

| 現象 | 處理方向 |
|---|---|
| Discovery 無回覆 | 核對單一目標 IP、管理網路路由及 UDP 22936；部分韌體需提供實際 MAC。不要改成子網掃描。 |
| Profile 不匹配 | 停止操作，重新確認 ACP 回報的產品字串/韌體；不要放寬 regex 以繞過拒絕。 |
| SSH root reset 說 TCP 22 未開 | 先依第 4 節啟動 SSH，再回到第二個終端機執行 root reset。 |
| BusyBox 傳送失敗 | 本機 HTTP 模式檢查主機防火牆及 NAS 至管理端路由；鏡像模式確認 NAS 出站連線、`wget`、`dpkg-deb`、`sha256sum` 與套件雜湊。 |
| PAM 版型不符或復原檔路徑已被佔用 | 這是 fail-closed 保護。不要覆寫/刪除現有檔案；先人工核對其來源與狀態。 |
| 自動復原沒有完成 | 透過仍可用的 ACP 管理方式或本機 console 執行 `restore-login`；核對 SSH/Telnet 埠與登入狀態。若 ACP 也不可用，依設備廠商支援/本機復原程序處理。 |

## 9. 操作資料與隱私

ACP 輸出、JSON discovery、終端機畫面和 SSH host-key 記錄可能包含設備身份或機密。除非任務必要，不要提交原始輸出；分享前去除 IP、MAC、主機名、序號、憑證、ACP key、路徑及任何韌體分析內容。公開 profile 只保留相容性所需的最小型號/韌體識別資料。
