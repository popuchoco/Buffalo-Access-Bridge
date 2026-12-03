# Buffalo Access Bridge

Buffalo NAS 的 ACP 維護工具，使用 Python 3.10+ 在管理端執行。工具以**精確相符的機型/韌體 profile** 探索設備、執行固定診斷、暫存相容的 BusyBox，並由使用者明確決定是否啟動 SSH/Telnet。

詳細文件：[操作手冊](docs/OPERATIONS.md)｜[產品架構與系統設計](docs/ARCHITECTURE.md)｜[去識別化實機驗證紀錄](docs/VALIDATION.md)。

> **官方韌體與支援範圍：** Buffalo 官方下載與產品文件描述其正式支援的韌體、功能及使用方式；本工具透過 ACP 啟動 SSH/Telnet 不屬官方操作流程，也不是 Buffalo 支援或認可的功能。官方韌體可能限制、停止、重設或移除這些通道；更新、還原原廠設定或重新啟動後，服務與登入設定可能改變。官方文件未保證此工具適用、資料安全、保固或售後支援。操作者須自行承擔開通後的存取、資料、設備、支援及復原後果。

以 LS520D 系列為例，請先查看 [Buffalo 官方支援下載頁](https://www.buffalo.jp/support/download/list/?item_code=LS520D)與[官方韌體 4.54 頁面](https://www.buffalo.jp/support/download/detail/?dl_contents_id=60830)。這些頁面列出的正式下載/功能不構成 SSH/Telnet 的官方支援。**不要將某一機型或韌體的 profile 套用到其他型號或版本。**

## 保守預設與明確風險選項

* 預設只產生 dry-run 計畫；實際寫入需 `--apply`、NAS ACP 管理員驗證、風險確認及再次輸入目標 IP。
* profile 必須與 ACP 回報的產品字串及韌體版本精確相符。沒有 profile、profile 未驗證、必要程式/路徑/檔案狀態不符時，工具拒絕猜測或繼續。
* ACP discovery 是未認證的 UDP 協議，回覆本身不是設備身份證明；工具只向使用者指定的 `--target` 發送 discovery，不做子網掃描。任何寫入動作仍須 ACP 管理員驗證及目標 IP 互動確認。
* SSH/Telnet 預設於 TTL 到期後嘗試停用；SSH 預設 15 分鐘，Telnet 為 1–120 分鐘。只有明確帶 `--no-auto-shutdown` 才不排定自動關閉；使用者必須手動停用。此選項不建立開機常駐服務，也不保證重新啟動後的狀態。
* root 密碼預設不清空。Telnet 可在明確加上 `--allow-empty-root-password` 時暫時清空；SSH 的空 root 密碼採獨立 experimental 流程，會暫時備份並修改 sshd 設定以允許空密碼。兩種流程的有限 TTL 預設都會嘗試還原原始登入狀態；`--keep-root-password-empty` 會保留密碼備份，供 `babb restore-login` 手動還原。
* Telnet 是未加密的明文協定。任何可連到 NAS TCP 23 的主機都可能監聽認證內容或嘗試取得 root 權限。不要對網際網路公開，也不要在不可信 LAN 使用。
* 不會假設 NAS 有 BusyBox、Bash、`sudo`、編輯器或 `ipkg`；不 remount 唯讀 rootfs、不寫開機啟動項、不掃描子網、不提供任意 ACP 命令或未授權繞過。
* 自動復原是 best-effort。NAS 當機、斷電、韌體行為不同、檔案系統故障或網路中斷時，服務/登入狀態可能未如預期回復。操作者須確認實際狀態並對後果負責。

## 安裝

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -e .
babb --help
```

不安裝亦可在 repository 根目錄使用 `PYTHONPATH=src python -m buffalo_access_bridge ...`。

## 探索與診斷

```text
babb discover --target 192.0.2.10 --mac aa:bb:cc:dd:ee:ff
babb doctor --target 192.0.2.10 --mac aa:bb:cc:dd:ee:ff
babb diagnose --target 192.0.2.10 --mac aa:bb:cc:dd:ee:ff
```

請以實際 NAS 位址取代文件中的 TEST-NET 範例 `192.0.2.10`。`diagnose` 只執行固定唯讀探測；ACP 管理員密碼以隱藏提示輸入，不接受命令列密碼，也不寫入設定檔。

## BusyBox 暫存

`extract-busybox` 在管理端解析本機 Debian `.deb`，只抽出 static ARM BusyBox；`stage-busybox` 會在 NAS `/tmp` 暫存並 smoke-test，不會安裝套件或啟動服務。可使用本機 HTTP 傳輸或明確選擇 `--via-nas-mirror`。須釘選已驗證的套件 SHA-256；下載的 `.deb` 與解壓暫存檔在驗證後清除。

```powershell
babb extract-busybox --deb .\busybox-static.deb --output .\babb-busybox --expected-sha256 <DEB_SHA256>
babb stage-busybox --target 192.0.2.10 --mac aa:bb:cc:dd:ee:ff --deb .\busybox-static.deb --expected-sha256 <DEB_SHA256> --via-nas-mirror --apply
```

`--via-nas-mirror` 使用程式內固定的教育網 Debian 歷史鏡像網址，不提供任意 URL 參數；執行時必須指定套件 SHA-256。若要使用其他來源，請先在管理端取得並核對 `.deb`，再走本機 HTTP 傳輸模式。直接下載只適用於 profile/韌體已確認具有 `wget`、`dpkg-deb`、`sha256sum` 及可寫 `/tmp` 的情況。請不要在不核對來源與雜湊時執行第三方二進位檔。

## 啟動與停用

預設有 TTL；Telnet 的 experimental profile 必須明確 opt-in。沒有授權旗標或風險確認時不會改變設備：

```text
babb enable ssh --target 192.0.2.10 --profile profiles/LS520DE-fw4.54.json --ttl-minutes 15 --apply
babb enable telnet --target 192.0.2.10 --profile profiles/LS520DE-fw4.54.json --ttl-minutes 15 --allow-experimental --apply
babb disable telnet --target 192.0.2.10 --profile profiles/LS520DE-fw4.54.json --apply
```

若管理者明確選擇不自動關閉，需改用 `--no-auto-shutdown`；工具會要求輸入含目標 IP 的風險確認字串：

```text
babb enable ssh --target 192.0.2.10 --profile profiles/LS520DE-fw4.54.json --no-auto-shutdown --apply
babb disable ssh --target 192.0.2.10 --profile profiles/LS520DE-fw4.54.json --apply
```

如需 Telnet 空 root 密碼，先備份登入檔案並額外確認；有限 TTL 到期時會嘗試停服務及還原。預設不保留空密碼：

```text
babb enable telnet --target 192.0.2.10 --profile profiles/LS520DE-fw4.54.json --ttl-minutes 15 --allow-experimental --allow-empty-root-password --apply
```

只有使用者明確選擇承擔持續空密碼風險，才加上 `--keep-root-password-empty`。配合 `--no-auto-shutdown` 時，Telnet 保持運行且空 root 密碼不會在停用時自動恢復；此模式必須手動處理：

```text
babb enable telnet --target 192.0.2.10 --profile profiles/LS520DE-fw4.54.json --no-auto-shutdown --allow-experimental --allow-empty-root-password --keep-root-password-empty --apply
babb disable telnet --target 192.0.2.10 --profile profiles/LS520DE-fw4.54.json --apply
babb restore-login --target 192.0.2.10 --profile profiles/LS520DE-fw4.54.json --apply
```

`disable` 在「保留空 root」模式只會停止 Telnet 並回復必要的 terminal 設定，不會還原 root 密碼；`restore-login` 會在確認 Telnet 已停止後，使用保留的備份還原 `/etc/shadow` 與 `/etc/securetty`。若復原備份不存在或檔案狀態不符，請停止操作並先人工檢查，不要刪除備份。

### 暫時允許空密碼 SSH root 登入

`reset-ssh-root` 將 root 密碼設為空，並暫時設定 `PermitEmptyPasswords yes`；只限相符 profile，且需明確 opt-in。SSH 服務保持執行。預設 15 分鐘後由管理端及 NAS 端 watchdog 嘗試還原原始 sshd 設定與 root 密碼：

```text
babb reset-ssh-root --target 192.0.2.10 --profile profiles/LS520DE-fw4.54.json --ttl-minutes 15 --allow-experimental --allow-sshd-pam-nullok --apply
```

`PermitEmptyPasswords` 是 sshd 全域設定，不限 root；工具會先檢查並拒絕仍有其他空密碼帳號的狀態。若有效 `UsePAM=yes`，profile 會核對已知 PAM 版型，複製共用 `common-auth` 成 sshd 專用副本，只在副本中將 `nullok_secure` 改成 `nullok`，再暫時讓 sshd include 該副本；不會修改共用 PAM stack。此操作需 `--allow-sshd-pam-nullok` 及獨立的 IP 綁定風險確認。復原時先還原 sshd PAM service 檔，並刪除副本；裝置端 watchdog 也會嘗試還原。若版型不符或恢復備份路徑已存在，流程會拒絕覆寫。

**重大風險：** 空 root 密碼加上 `PermitEmptyPasswords yes` 和 PAM `nullok`，會讓任何可連到 NAS SSH TCP 22 的主機嘗試以空密碼取得 root 權限。請先以防火牆/VLAN 隔離、只在可信任管理網段使用，並保持管理端連線。TTL/Watchdog 是 best-effort，不是安全邊界；斷電、重開機、網路中斷、程序被終止、韌體差異或備份損壞，都可能使通道或 PAM 放寬未如期還原。官方韌體可能封鎖/覆蓋這些非官方存取方式，工具不保證支援或可復原。此功能標記為 experimental；開通後果由操作者自行承擔。

`--keep-root-password-empty` 會在 TTL 到期後保留空 root 密碼備份，但會還原 sshd/PAM 的臨時放寬；`--no-auto-restore` 則不安排自動復原，必須搭配 `--keep-root-password-empty`，並由操作者手動執行 `babb restore-login`。即使選擇保留空 root 密碼，工具仍會嘗試還原 sshd/PAM 限制。復原仍是 best-effort。

SSH 流程只備份與還原 root 的 `/etc/shadow` 記錄，不回寫整份 shadow 檔，以免覆蓋 TTL 期間其他帳號的密碼變更。

## Profile 與支援範圍

`profiles/` 中的每個設定只適用其 `match` 欄位所列的精確產品字串與韌體 regex。profile 是固定 argv/路徑，不接受遠端傳入任意 shell 文字。新增或修改 profile 前，須由操作者在目標機型驗證服務啟停、登入限制、rollback、TTL、重新啟動後狀態及可復原性。實測細節應留在受控環境；公開 profile 僅保留可執行所需的最少相容性資訊。目前公開的已驗證 profile 僅有 LS520DE FW 4.54；其他機型/韌體不在已驗證範圍，工具會拒絕開通。

## 開發與測試

```powershell
python -m pip install -e .
python -m unittest discover -s tests -v
```

請從 repository 根目錄執行；editable install 會把 `src/` 加入 Python 套件路徑。若不安裝，需先設定 `PYTHONPATH=src`。

授權與參考來源見 [LICENSE](LICENSE)、[LICENSES](LICENSES/) 及 [THIRD_PARTY.md](THIRD_PARTY.md)。
版本變更見 [CHANGELOG.md](CHANGELOG.md)。
