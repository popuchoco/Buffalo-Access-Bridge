# Buffalo Access Bridge 產品架構與系統設計

## 1. 文件目的與目前成熟度

Buffalo Access Bridge（BABB）是管理端 Python CLI，用於在**明確指定且 profile 精確匹配**的 Buffalo NAS 上，執行 ACP discovery/診斷、短期 BusyBox 暫存，以及受 TTL 與人工確認保護的 SSH/Telnet 管道管理。它不修改韌體、不常駐 NAS、不安裝套件，也不承諾官方支援或持久化。

目前版本為 0.3.x 原型/實機驗證基線，不是通用 NAS 管理平台。公開驗證只涵蓋 repository 中明列的 profile；不能從 CPU 架構、Linux kernel、共用機種名稱或相似韌體推論其他設備相容。此文件整理現有設計，並把後續產品化建議與現有實作分開描述。

## 2. 產品目標與非目標

### 目標

1. 讓操作人員能對單一目標完成 discovery、唯讀診斷與 TCP 通道狀態檢查。
2. 以固定、審閱過的 profile 描述機型/韌體相容性，不依通用 Linux 假設猜測 NAS 命令或路徑。
3. 以本機套件解析和 SHA-256 核對，將靜態 ARM BusyBox 暫存到 `/tmp`，支援無 BusyBox 的目標環境。
4. 將 SSH/Telnet 開通、空 root 密碼、PAM 調整和復原拆成顯式操作，預設 dry-run、限時及 fail-closed。
5. 盡量保留可復原資料，將密碼、設備識別資料和 firmware 觀察從公開 profile/日誌分離。

### 非目標

- 任意遠端 shell、ACP 命令執行器、掃描器、暴力破解或認證繞過工具。
- 修改只讀 rootfs、remount 根檔案系統、安裝 `ipkg`/Debian 套件、修改開機持久化設定或自動安裝 BusyBox。
- 成為 Buffalo 官方維護方式、修補韌體或替代廠商管理介面。
- 把一次機型實測推廣成整個產品系列支援。
- 將不可靠的網路計時器視為安全控制或保證復原。

## 3. 系統上下文與信任邊界

```mermaid
flowchart LR
  Op[操作人員]
  Host[管理端<br/>BABB CLI / Python]
  Profile[本地 JSON profile]
  NAS[Buffalo NAS<br/>ACP service / 固定 profile 命令]
  SSH[SSH client]
  TEL[Telnet client]
  Deb[本機 Debian .deb]

  Op -->|目標、旗標、確認| Host
  Host -->|讀取、匹配| Profile
  Deb -->|本機解析 / ELF 與 SHA-256 檢查| Host
  Host <-->|ACP discovery / 管理員驗證 / 固定命令<br/>UDP 22936| NAS
  NAS -->|只在傳檔期間拉取單一物件<br/>本機短效 HTTP| Host
  SSH -->|SSH TCP 22| NAS
  TEL -->|未加密 Telnet TCP 23| NAS
```

信任邊界：

| 邊界 | 輸入/流量 | 設計假設與風險 |
|---|---|---|
| 操作者 → 管理端 | 目標、profile、明確旗標、ACP 密碼 | 密碼由隱藏提示取得，不以命令列參數或設定檔保存；操作者需核對目標和 profile。 |
| 管理端 → NAS ACP | Discovery、驗證封包、固定命令，UDP 22936 | Discovery 不認證；ACP 不提供現代 TLS 傳輸保護。只可在可信任隔離管理網段使用。 |
| NAS → 管理端 HTTP | BusyBox binary，僅限單一短期 URL | HTTP 未加密；隨機路徑只是減少偶然曝光，不是認證或加密。主機防火牆只應放行必要的管理介面/埠。 |
| NAS → 公開鏡像 | 僅在明確選擇鏡像模式時下載 `.deb` | 使用固定 URL，先核對使用者提供的 archive SHA-256，再解壓至暫存目錄；hash 不取代對來源的信任判斷。 |
| 用戶端 → SSH/Telnet | 登入與遠端操作 | SSH 空密碼 root 風險極高；Telnet 明文傳輸。開通後 NAS 上所有網路可達範圍均屬風險範圍。 |

## 4. 元件與責任

```mermaid
flowchart TB
  CLI[cli.py<br/>CLI / dry-run / 確認 / 輸出]
  Client[client.py<br/>UDP ACP transport / auth / diagnostics]
  Protocol[protocol.py<br/>packet framing / discovery parser / legacy transform]
  ProfileData[profile_data.py<br/>schema / exact match]
  Channels[channels.py<br/>SSH/Telnet service lifecycle]
  SSH[ssh.py<br/>SSH root / PAM / rollback]
  Telnet[telnet.py<br/>Telnet login / rollback]
  Login[login_state.py<br/>shared login/TTY probes]
  Facade[profiles.py<br/>compatibility re-exports]
  Deb[deb.py<br/>Debian archive / ARM ELF validation]
  Transfer[transfer.py<br/>single-file HTTP / NAS mirror transfer]
  JSON[profiles/*.json<br/>固定路徑 / argv / capability]
  Tests[tests/<br/>protocol / profile / transfer / CLI tests]

  CLI --> Client
  CLI --> ProfileData
  CLI --> Channels
  CLI --> SSH
  CLI --> Telnet
  CLI --> Deb
  CLI --> Transfer
  Client --> Protocol
  Channels --> Client
  Channels --> ProfileData
  Channels --> Telnet
  Channels --> Login
  SSH --> Client
  SSH --> ProfileData
  SSH --> Login
  Telnet --> Client
  Telnet --> ProfileData
  Telnet --> Login
  ProfileData --> JSON
  Facade -.legacy API.-> ProfileData
  Facade -.legacy API.-> Channels
  Facade -.legacy API.-> SSH
  Facade -.legacy API.-> Telnet
  Transfer --> Client
  Deb --> Transfer
  Tests -.validate.-> CLI
  Tests -.validate.-> Protocol
  Tests -.validate.-> Profiles
  Tests -.validate.-> Transfer
```

| 元件 | 職責 | 重要不變條件 |
|---|---|---|
| `cli.py` | 子命令解析、目標/密碼提示、風險詞句、dry-run 與進度 | 沒有 `--apply` 不做寫入；寫入操作需管理員驗證與再次確認目標。 |
| `client.py` | 指定 IPv4 的 ACP discovery、管理員認證、一次性命令交換、TCP probe | 不做子網掃描；認證資料只存在程式執行記憶體。 |
| `protocol.py` | ACP 封包編碼/解碼、邊界檢查及相容性轉換 | ACP 命令最大 210 ASCII bytes；無效封包/欄位拒絕解析。 |
| `profile_data.py` | profile dataclass、schema 驗證、精確 profile match | 載入期驗證 JSON 型別、路徑、argv 與 profile 條件；不執行 NAS 動作。 |
| `channels.py` | 固定 profile 的 SSH/Telnet start/stop orchestration | 處理前置檢查、TTL、通道狀態驗證及 rollback 呼叫。 |
| `ssh.py` | SSH root password、sshd 設定、PAM overlay、watchdog 與 restore | 先檢查有效設定及備份路徑；未知狀態拒絕繼續。 |
| `telnet.py` | BusyBox applet prerequisite、root/securetty backup 與 Telnet restore | 預設不清 root 密碼；Telnet 須 explicit opt-in 且限時。 |
| `login_state.py` | SSH/Telnet 共用的 root state、devpts/securetty probe 與狀態路徑 | 只包含共用、唯讀狀態探測和固定 marker/path 常數。 |
| `profiles.py` | 舊 API 的相容性 re-export facade | 新的內部程式碼直接依賴職責模組；保留舊 import path 供既有 caller 使用。 |
| `deb.py` | 僅在管理端解析 `.deb`，只提取指定 binary，驗證架構及 ELF | 不在 NAS 執行 `dpkg -i`，不安裝套件。 |
| `transfer.py` | 短效單檔 HTTP、或明確選擇的固定 NAS 鏡像拉取 | 只提供指定 binary；驗證傳送/提取路徑並 smoke-test `/tmp/busybox true`。 |
| `profiles/*.json` | 精確型號/韌體、固定路徑、argv、能力與 rollback 資料 | 不包含憑證、IP/MAC、唯一設備 ID、診斷紀錄或 firmware 逆向分析。 |
| `tests/` | 封包 fixtures、假 ACP client、CLI 限制、命令長度、錯誤復原與 transfer 測試 | 單元測試不能取代同一機型/韌體的受控實機驗證。 |

## 5. 主要資料流程

### 5.1 Discovery / 診斷

1. CLI 驗證 `--target` 是 IPv4 字面值；不隱式解析子網或枚舉鄰居。
2. ACP client 對該 IP 發送 discovery，解析產品字串、韌體和網卡資訊。
3. 需要操作時，載入 profile 並以完整產品字串及韌體 regex 精確匹配。
4. `doctor` 檢查 TCP 22/23；`diagnose` 僅執行固定唯讀命令。
5. 對 profile 未匹配、欄位不完整或韌體不一致，CLI fail closed。

Discovery JSON 會序列化裝置資訊與 ACP key；不應將該輸出放入公開 issue、shell history 或版本控制。

### 5.2 BusyBox 暫存

```mermaid
sequenceDiagram
  participant Op as 操作人員
  participant Host as BABB / 管理端
  participant NAS as NAS
  Op->>Host: 指定本機 .deb、SHA-256、單一目標
  Host->>Host: 檢查 .deb control/armhf 與 ELF static ARM
  Host->>NAS: ACP discovery、管理員驗證、架構及 /tmp/能力檢查
  alt 本機短效 HTTP
    Host->>Host: 啟動只供單檔案的臨時 HTTP server
    NAS->>Host: wget 拉取單一 random-path binary
  else 固定鏡像模式
    NAS->>NAS: wget 固定 archive URL
    NAS->>NAS: 驗證 archive SHA-256、dpkg-deb -x 到暫存目錄
    NAS->>NAS: 複製 binary 到 /tmp/busybox，清理 archive/extract 暫存
  end
  NAS->>NAS: chmod +x；執行 /tmp/busybox true
  Host-->>Op: 回報大小、binary SHA-256、smoke test 結果
```

傳送前後的 SHA-256/ELF 驗證用於完整性與格式檢查；不會安裝第三方套件、不會自動啟動 Telnet。若檔案路徑已有非空內容，拒絕覆寫。`/tmp` 是臨時儲存，不能當作持久部署位置。

### 5.3 SSH root 空密碼與 PAM overlay

必要 preflight：TCP 22 已開、root 狀態可識別、有效 sshd 設定符合 profile 預期、`PermitEmptyPasswords` 原值為 `no`、沒有其他空密碼帳號、備份路徑可用。有效 `UsePAM` 未知時拒絕推測；啟用時需 profile 定義 PAM 版型及 CLI 獨立 opt-in。

```mermaid
stateDiagram-v2
  [*] --> Preflight
  Preflight --> Backup: 機型/設定/密碼狀態皆符合
  Preflight --> Refused: 任一檢查不符
  Backup --> PamCopy: UsePAM=yes 且明確 opt-in
  Backup --> Watchdogs: UsePAM=no
  PamCopy --> Watchdogs: 驗證 PAM service/include/rule；建立原檔備份與專用副本
  Watchdogs --> Mutate: 有限 TTL
  Watchdogs --> Mutate: 明確 no-auto-restore + keep-empty
  Mutate --> Validate: 清 root 密碼；暫設 PermitEmptyPasswords yes
  Validate --> Active: sshd -t、sshd -T 與 reload 通過；PAM 專用 include 生效
  Validate --> Rollback: 驗證/命令失敗
  Active --> Restore: TTL 到期、Ctrl+C 或 restore-login
  Restore --> Done: 還原 PAM service、sshd 設定與原 root shadow entry
  Restore --> KeepEmpty: 明確保留 root 空密碼；仍還原 sshd/PAM 限制
  Rollback --> Done: best-effort 清理
  Active --> RecoveryRequired: 斷電/網路/韌體/檔案故障
```

實作中的恢復順序為：先還原原 PAM service 並清除專用副本，再還原/驗證/reload sshd 設定，最後使用只還原 root shadow entry 的 helper 還原原 root 密碼。有限 TTL 另外安排管理端 timer 與 NAS 端延遲 watchdog；後者分別嘗試還原 PAM、sshd 設定和 root entry。手動 restore 若任何一項失敗，應保留尚存備份並人工檢查，不可當作整體成功。

`--keep-root-password-empty` 只保留 root 密碼狀態與相關還原備份；它不應保留臨時 `PermitEmptyPasswords` 或 PAM 放寬。`--no-auto-restore` 不排定計時復原，只供明確人工維護情境，需手動執行 `restore-login`。

### 5.4 Telnet lifecycle

1. 驗證 profile、TCP 23 尚未開、root 狀態非 locked、工具/登入程式與 staged BusyBox `telnetd` applet 存在。
2. 核對 pseudo-terminal 需要；僅在 profile 明確允許時處理 `devpts`/terminal 權限。
3. 如有登入檔案或空密碼變更，先備份原 root shadow 與 terminal policy；預設不清 root 密碼。
4. 只有明確選項才執行 `passwd -d root`；`--keep-root-password-empty` 需額外確認。
5. 排定有限 TTL/watchdog、執行固定 profile 啟動 argv，並以 TCP 23 探測確認服務。
6. 停用時確認 TCP 23 關閉，再依 keep-empty 選擇還原 shadow/terminal 檔案；保留模式另需 `restore-login`。

Telnet 為未加密協定，不提供 SSH 等價的通訊機密性。它只適用短期、隔離的維護網路。

## 6. Profile 與 NAS 相容性模型

Profile 是版本化 JSON 相容性資料，包含：

- 唯一 profile id、精確 ACP 產品字串與韌體 regex。
- SSH/Telnet 服務固定路徑/argv、埠、experimental/capability 宣告。
- 可選的 SSH root empty-password 流程及 PAM 版型欄位。
- 恢復用備份路徑及驗證/reload 命令。

載入時驗證 JSON 型別、絕對路徑、固定 argv 與 PAM include 規則；執行前會再檢查 NAS 實際檔案、工具、設定與 writable 狀態。Profile 不是跨韌體 shell DSL。不要加入根據 `uname`/kernel 推測出來的通用命令，亦不要把 private test log 或唯一設備資料寫入 profile。

目標可能採用只讀 rootfs、不同的 writable mount、有限 BusyBox applet 集等情況；工具不應假設管理端常見套件存在於 NAS。只允許 profile 定義且執行時確認可用的必要路徑。不得將在一台 NAS 上觀察到的內部檔案佈局或 firmware 行為推廣至其他設備。

## 7. 安全控制與殘餘風險

| 控制 | 現行行為 | 未消除的風險 |
|---|---|---|
| 目標限制 | 必須提供一個 IPv4；不掃描網段 | 目標 IP/MAC/ACP 回覆仍需操作者正確核對。 |
| 型號限制 | Profile 精確匹配產品字串與韌體版本 | Profile 仍是人工作出的相容性聲明；誤標或韌體更新會造成風險。 |
| 寫入授權 | 預設 dry-run；ACP 管理員驗證、風險字串、IP 二次確認 | ACP 協議非 TLS；密碼/命令不應跨不可信任網段。 |
| SSH/Telnet 操作 | TTL、原狀備份、有效設定檢查與 restore path | TTL/watchdog 可因斷電、reboot、程序中止、ACP 不可達等失敗。 |
| PAM | 僅 profile 固定版型；專用副本而不改 shared auth stack；需額外 opt-in | 空密碼登入仍危險，PAM/sshd 解析行為可有韌體差異。 |
| BusyBox | 管理端驗證 armhf/ELF；SHA-256；只放 `/tmp` 並 smoke-test | 傳輸可能未加密；供應鏈信任與所選 hash 來源仍由操作者負責。 |
| 資料保存 | 密碼不寫入設定檔；不在 NAS 建開機常駐項 | 診斷輸出/JSON/host SSH 記錄仍可能含敏感識別資料。 |

### 威脅模型摘要

- **未授權 LAN 主機：** 若能觸達 ACP、SSH 或 Telnet，可能與 NAS 互動；以網段隔離、關閉不需的通道及短 TTL 降低曝險，但不能消除空密碼/明文協定本身風險。
- **錯誤 profile/版本：** 可能改錯服務或無法復原；精確匹配及 fail-closed 檢查是首要防線。
- **復原程序中斷：** 備份/配置可能部分狀態；保留備份、manual restore 與設備本機 recovery 是必要後備，不能宣稱原子性。
- **惡意/錯誤 BusyBox 來源：** 可執行 binary 有高權限；使用可信來源、獨立核對 SHA-256、短期暫存並在維護後清除。
- **韌體更新或管理動作：** 可能覆蓋 profile 假設或設定，工具不管理官方升級並不保證升級後相容。

## 8. 儲存、計時及復原模型

- 管理端：Python 執行時短暫持有 ACP 密碼；BusyBox `.deb` 由使用者指定；本機 HTTP server 僅於傳送期間存在。
- NAS 暫存：BusyBox binary 在 `/tmp`；傳輸中 archive/extract 也使用暫存路徑，正常流程會清理中間檔。
- NAS 登入/服務設定：僅由匹配 profile 明確指定路徑。寫入前檢查原狀與可寫性，建立帶專用 namespace 的 rollback copy；對 root 密碼恢復只回寫 root shadow entry，避免整份 shadow rollback 覆蓋其他帳號更新。
- 管理端 timer：進程存活期間等待 TTL，到期或 Ctrl+C 時嘗試復原/停止服務。
- NAS watchdog：有限 TTL 才排定 delayed shell task；重啟可能清除程序或改變檔案/服務狀態，不視為可靠排程器。
- `--no-auto-*`：不會建立持久排程；也不會自動處理重啟後狀態。

## 9. 原始碼與操作入口

| 路徑 | 內容 |
|---|---|
| `src/buffalo_access_bridge/cli.py` | CLI、互動確認及流程編排 |
| `src/buffalo_access_bridge/client.py` | ACP client、診斷與 TCP probe |
| `src/buffalo_access_bridge/protocol.py` | ACP wire-format/parser |
| `src/buffalo_access_bridge/profile_data.py` | profile schema、dataclass 與 exact match |
| `src/buffalo_access_bridge/channels.py` | SSH/Telnet service start/stop orchestration |
| `src/buffalo_access_bridge/ssh.py` | SSH root/PAM lifecycle 與復原 |
| `src/buffalo_access_bridge/telnet.py` | Telnet login prerequisites 與復原 |
| `src/buffalo_access_bridge/login_state.py` | 共用登入狀態及 terminal probe |
| `src/buffalo_access_bridge/profiles.py` | 相容性 re-export facade；新程式碼應 import 職責模組 |
| `src/buffalo_access_bridge/deb.py` | Debian/ELF 檢查與 binary extraction |
| `src/buffalo_access_bridge/transfer.py` | BusyBox transfer server與 fixed-mirror workflow |
| `profiles/*.json` | profile compatibility data |
| `tests/` | 自動化測試 |
| `THIRD_PARTY.md`, `LICENSES/` | upstream references、attribution 和授權資料 |

日常實機操作請先讀 [操作手冊](OPERATIONS.md)。開發與測試指令見 repository [README](../README.md)。

## 10. 產品化前的建議工作

以下屬於後續設計建議，不代表目前已實作：

1. **Profile 發布治理：** 每次新增 profile 經兩人審核、實機回歸及明確 firmware scope；建立 profile schema migration 與簽章/可信發布流程。
2. **復原演練：** 在隔離測試設備涵蓋斷網、終止管理端、NAS reboot、部分備份存在、restore 命令失敗等情境；為每個 profile 記錄驗收標準，不公開 private firmware analysis。
3. **操作紀錄：** 建立本機可選 audit report，預設遮罩 IP/MAC/hostname/ACP key/密碼/遠端輸出；只記錄操作者、profile id、命令類別、時間、結果與 rollback markers。
4. **風險降級：** 研究以管理員帳號/金鑰、專用防火牆限制取代空密碼 root；未驗證前不要假稱更安全方案可行。
5. **發行管線：** 固定 Python 版本矩陣、CI 測試、可重現 package、簽章與 changelog；版本發布前檢查 LICENSE/THIRD_PARTY 與去識別化。
6. **使用者體驗：** 將兩階段操作（服務通道與登入憑證）表示成有序維護工作，提供 TTL 倒數、復原狀態/失敗清單和「已驗證關閉」摘要；不要把提示改成一鍵、無確認的特權存取。

## 11. 授權與第三方

本專案採 GPL-2.0-only；ACP 封包實作參考公開 ACP Commander 專案並以 Python 重寫，沒有隨附原 Java source/JAR。第三方專案與歷史授權來源見 [THIRD_PARTY.md](../THIRD_PARTY.md) 及 [LICENSES](../LICENSES/)。本文件不把第三方程式碼或歷史 firmware 分析打包為 runtime data。
