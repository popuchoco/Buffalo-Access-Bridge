# 去識別化實機驗證紀錄

## 範圍

- 日期：2026-12-04
- 工具版本：0.3.3（模組化後的工作樹版本）
- profile：符合 repository 公開的 `LS520DE-fw4.54` profile 的單一實體設備。
- 去識別化：未記錄或提交設備 IP、MAC、主機名、序號、帳號密碼、ACP key、終端機原始輸出或個別韌體分析。profile 型號/韌體識別僅保留相容性所需範圍。

## 實測步驟與觀察

1. 以唯讀 ACP 檢查確認設備符合 profile，SSH TCP 22 可達、Telnet TCP 23 未開、root 密碼狀態已設定，且沒有未處理的 BABB 復原檔。
2. 使用模組化 CLI 執行五分鐘 TTL 的 `reset-ssh-root` 流程，明確同意 experimental SSH root 空密碼及 sshd 專用 PAM 相容流程。
3. 在限時窗口內以空密碼建立 root SSH 工作階段；遠端 `id` 回報 `uid=0(root)`。有效 sshd 設定確認暫時允許空密碼；sshd 使用專用 PAM 副本。共用 PAM 檔未被改寫。
4. 在同一窗口對先前已暫存的 BusyBox 執行 `true` smoke test；確認 `telnetd` 與 `login` applet 可見。此步驟驗證既有暫存 binary 可執行，**不是本次重新測試 `.deb` 傳輸**。
5. 在 TTL 到期前以 `Ctrl+C` 觸發應用程式的立即復原路徑。其後由 ACP 唯讀檢查確認 root 密碼狀態已恢復為已設定、`PermitEmptyPasswords` 為關閉、sshd PAM service 已回到原始 include、共用 PAM 原規則保留，且 BABB SSH/PAM 復原檔不存在。TCP 22 維持開啟，TCP 23 仍關閉。

## 結果與限制

- **通過：** 本版本的 profile 載入、CLI、SSH root 空密碼設定、PAM overlay 啟用、實際 root SSH 登入及手動/中斷復原路徑。
- **未在本次實機測試：** 等待五分鐘 TTL 自動到期、NAS 端 watchdog 單獨完成復原、Telnet 開通/登入、BusyBox `.deb` 重新傳輸，以及 reboot/斷電/網路中斷情境。
- 這是對一台符合既有 profile 的設備所做的單次驗證，不代表其他型號、韌體、硬體批次或 firmware 更新後狀態皆相同。單元測試亦不能替代每個 profile 的獨立實機驗收。

## 安全與隱私

測試期間曾短暫允許可達 SSH 網段上的主機以空密碼嘗試 root 登入；只應在隔離的維護網路執行。TTL/watchdog 仍屬 best-effort。此紀錄刻意不包含原始設備輸出、管理憑證、識別欄位或 firmware 逆向分析；分享測試資料前仍須再次去識別化。
