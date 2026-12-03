from __future__ import annotations

import argparse
import getpass
import hashlib
import json
from pathlib import Path
import sys
import time
from dataclasses import asdict

from . import __version__
from .client import AcpClient, AcpTransportError, diagnose, validate_target_ip
from .deb import DebPackageError, extract_busybox_armhf
from .protocol import ACP_PORT, normalize_mac
from .profile_data import ProfileError, find_matching_profile, load_profile
from .channels import disable_channel, enable_channel
from .ssh import reset_ssh_root_password, restore_ssh_root_password
from .telnet import restore_telnet_login
from .transfer import TransferError, stage_busybox_from_nas_mirror, stage_busybox_in_tmp


def _add_target_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--target", required=True, help="單一 Buffalo NAS IPv4 位址")
    parser.add_argument("--mac", help="NAS 實際 MAC；部分韌體不回覆 FF:FF:FF:FF:FF:FF discovery 時使用")
    parser.add_argument("--port", type=int, default=ACP_PORT, help=f"ACP UDP 埠，預設 {ACP_PORT}")
    parser.add_argument("--timeout", type=float, default=3.0, help="每次 ACP 回覆逾時秒數")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="babb",
        description="Buffalo Access Bridge：管理端 ACP 探索與唯讀診斷原型",
    )
    parser.add_argument("--version", action="version", version=f"babb {__version__}")
    subparsers = parser.add_subparsers(dest="action", required=True)

    discover = subparsers.add_parser("discover", help="向指定 NAS 發送 ACP discovery")
    _add_target_options(discover)
    discover.add_argument("--json", action="store_true", help="輸出 JSON")

    doctor = subparsers.add_parser("doctor", help="探索設備並檢查 TCP 22/23")
    _add_target_options(doctor)

    diagnostics = subparsers.add_parser("diagnose", help="登入 ACP 並執行固定唯讀探測")
    _add_target_options(diagnostics)

    ssh_root = subparsers.add_parser(
        "reset-ssh-root", help="限時將 SSH root 密碼設為空並暫時允許空密碼登入"
    )
    _add_target_options(ssh_root)
    ssh_root.add_argument("--profile", help="已驗證機型的 profile JSON；不給時搜尋 profiles/*.json")
    ssh_root_mode = ssh_root.add_mutually_exclusive_group()
    ssh_root_mode.add_argument("--apply", action="store_true", help="執行空 root 密碼 SSH 設定（預設 dry-run）")
    ssh_root_mode.add_argument("--dry-run", action="store_true", help="只列出計畫，不傳送寫入命令")
    ssh_root_ttl = ssh_root.add_mutually_exclusive_group()
    ssh_root_ttl.add_argument("--ttl-minutes", type=int, help="恢復原始 root 密碼與 sshd 設定的時間（預設 15；1–240 分鐘）")
    ssh_root_ttl.add_argument("--no-auto-restore", action="store_true", help="不安排自動復原；需搭配 --keep-root-password-empty 並手動 restore-login")
    ssh_root.add_argument("--keep-root-password-empty", action="store_true", help="TTL 到期後仍保留空 root 密碼與復原備份")
    ssh_root.add_argument("--allow-experimental", action="store_true", help="允許執行 profile 明確標記為 experimental 的 SSH 空密碼流程")
    ssh_root.add_argument(
        "--allow-sshd-pam-nullok",
        action="store_true",
        help="明確允許暫時套用 sshd 專用 PAM nullok 覆寫（只在有效 UsePAM=yes 時）",
    )

    enable = subparsers.add_parser("enable", help="依精確相符機型 profile 開通 SSH/Telnet")
    enable.add_argument("channel", choices=("ssh", "telnet"))
    _add_target_options(enable)
    enable_mode = enable.add_mutually_exclusive_group()
    enable_mode.add_argument("--apply", action="store_true", help="執行 profile 的服務啟動動作（預設為 dry-run）")
    enable_mode.add_argument("--dry-run", action="store_true", help="只列出計畫，不傳送寫入命令")
    enable.add_argument("--profile", help="已驗證機型的 profile JSON；不給時搜尋 profiles/*.json")
    auto_close = enable.add_mutually_exclusive_group()
    auto_close.add_argument("--ttl-minutes", type=int, help="自動關閉時間（預設 15；Telnet 1–120 分鐘）")
    auto_close.add_argument("--no-auto-shutdown", action="store_true", help="不安排自動關閉；需額外確認且必須手動停用")
    enable.add_argument("--allow-experimental", action="store_true", help="允許執行 profile 明確標記為 experimental 的通道")
    enable.add_argument("--allow-empty-root-password", action="store_true", help="明確允許 Telnet 將 root 密碼設為空")
    enable.add_argument("--keep-root-password-empty", action="store_true", help="停用/到期後仍保留空 root 密碼與復原備份；需搭配 --allow-empty-root-password")

    disable = subparsers.add_parser("disable", help="依已驗證機型 profile 關閉服務")
    disable.add_argument("channel", choices=("ssh", "telnet"))
    _add_target_options(disable)
    disable_mode = disable.add_mutually_exclusive_group()
    disable_mode.add_argument("--apply", action="store_true", help="執行 profile 的服務停止動作")
    disable_mode.add_argument("--dry-run", action="store_true", help="只列出計畫，不傳送寫入命令")
    disable.add_argument("--profile", required=True, help="已驗證機型的 profile JSON")

    restore = subparsers.add_parser("restore-login", help="使用先前備份還原 root 密碼、securetty 與 SSH 設定")
    _add_target_options(restore)
    restore_mode = restore.add_mutually_exclusive_group()
    restore_mode.add_argument("--apply", action="store_true", help="將備份還原到 NAS")
    restore_mode.add_argument("--dry-run", action="store_true", help="只檢查目標，不傳送寫入命令")
    restore.add_argument("--profile", required=True, help="與 NAS 精確相符的 profile JSON")

    extract = subparsers.add_parser("extract-busybox", help="在管理端從本機 armhf .deb 安全抽出 static BusyBox")
    extract.add_argument("--deb", required=True, help="本機 Debian .deb 路徑（不會在 NAS 執行 dpkg）")
    extract.add_argument("--output", required=True, help="抽出的 BusyBox 輸出路徑")
    extract.add_argument("--expected-sha256", help="可選：套件檔預期 SHA-256")

    stage = subparsers.add_parser("stage-busybox", help="經 ACP 將驗證過的 BusyBox 放到 NAS /tmp（不會啟動 Telnet）")
    _add_target_options(stage)
    stage.add_argument("--deb", required=True, help="本機 Debian armhf busybox-static .deb 路徑")
    stage.add_argument("--expected-sha256", help="可選：套件檔預期 SHA-256")
    stage.add_argument("--http-port", type=int, default=0, help="管理端 HTTP 監聽埠；0 表示系統自動選擇，可用固定埠設定精確防火牆規則")
    stage.add_argument("--via-nas-mirror", action="store_true", help="NAS 從固定鏡像下載並驗證 .deb；不需要管理端入站防火牆規則")
    stage.add_argument("--apply", action="store_true", help="要求 NAS 以 wget 拉取檔案並放入 /tmp")
    return parser


def _client(args: argparse.Namespace) -> AcpClient:
    target = validate_target_ip(args.target)
    client = AcpClient(target=target, port=args.port, timeout=args.timeout)
    if args.mac:
        client.target_mac = normalize_mac(args.mac)
    return client


def _discover(args: argparse.Namespace) -> int:
    client = _client(args)
    devices = client.discover()
    if args.json:
        print(json.dumps([asdict(device) | {"key": device.key.hex().upper()} for device in devices], indent=2))
    elif not devices:
        print(f"未收到 {client.target_ip}:{client.port} 的 ACP discovery 回覆。")
    else:
        for device in devices:
            print(f"主機名稱：{device.hostname or '(未回報)'}")
            print(f"IP：{device.ip}")
            print(f"MAC：{device.mac}")
            print(f"產品 ID：{device.product_id_string or '(未回報)'} ({device.product_id_raw})")
            print(f"韌體：{device.firmware_version} [raw {device.firmware_raw}]")
    return 0 if devices else 2


def _doctor(args: argparse.Namespace) -> int:
    client = _client(args)
    devices = client.discover()
    if not devices:
        print("ACP discovery：沒有回覆。請確認 NAS 與管理端在可互通的網路，且 UDP 22936 可達。")
    else:
        d = devices[0]
        print(f"ACP discovery：收到回覆 — {d.hostname or 'Buffalo NAS'} / {d.mac} / {d.product_id_string or '未知型號'}")
    for port, service in ((22, "SSH"), (23, "Telnet")):
        state = "可連線" if client.tcp_port_open(client.target_ip, port) else "未開放/無法連線"
        print(f"TCP {port} ({service})：{state}")
    return 0 if devices else 2


def _diagnose(args: argparse.Namespace) -> int:
    client = _client(args)
    devices = client.discover()
    if not devices:
        print("沒有 ACP discovery 回覆，停止診斷。", file=sys.stderr)
        return 2
    device = devices[0]
    print(f"目標：{device.hostname or device.ip} ({device.mac}) / {device.product_id_string or '型號未知'}")
    password = getpass.getpass("NAS 管理員密碼（不會顯示或儲存）：")
    try:
        results = diagnose(client, password)
    except (AcpTransportError, OSError, ValueError) as exc:
        print(f"ACP 診斷失敗：{exc}", file=sys.stderr)
        return 1
    for command, reply in results:
        print(f"\n$ {command}\n[{reply.status_name}]")
        print(reply.output or "(沒有輸出；指令不存在、被拒絕或韌體未回傳內容)")
    return 0


def _enable(args: argparse.Namespace) -> int:
    client = _client(args)
    devices = client.discover()
    if not devices:
        print("沒有 ACP discovery 回覆；未執行任何變更。", file=sys.stderr)
        return 2
    device = devices[0]
    try:
        profile = _resolve_profile(device, args.profile)
    except ProfileError as exc:
        print(f"拒絕開通：{exc}", file=sys.stderr)
        return 3
    if profile is None:
        print("拒絕開通：找不到與此產品 ID/韌體相符的已驗證 profile；沒有任何寫入命令送出。", file=sys.stderr)
        return 3
    spec = profile.channels.get(args.channel)
    if spec is None:
        print(f"拒絕開通：profile {profile.profile_id!r} 沒有 {args.channel} 設定。", file=sys.stderr)
        return 3
    ttl_minutes = _requested_ttl_minutes(args)
    if ttl_minutes < 0 or ttl_minutes > 240:
        print("--ttl-minutes 必須介於 0 到 240。", file=sys.stderr)
        return 2
    if not args.no_auto_shutdown and ttl_minutes == 0:
        print("若不安排自動關閉，請明確使用 --no-auto-shutdown。", file=sys.stderr)
        return 2
    if args.channel == "telnet" and ttl_minutes not in {0} and not 1 <= ttl_minutes <= 120:
        print("Telnet 必須設定 1 到 120 分鐘 TTL，或明確使用 --no-auto-shutdown。", file=sys.stderr)
        return 2
    if args.keep_root_password_empty and not args.allow_empty_root_password:
        print("--keep-root-password-empty 也必須搭配 --allow-empty-root-password。", file=sys.stderr)
        return 2
    if args.allow_empty_root_password and args.channel != "telnet":
        print("SSH 不會由此工具清空 root 密碼；該選項只適用 Telnet。", file=sys.stderr)
        return 2
    if args.allow_empty_root_password and not spec.supports_empty_root_password:
        print("此 profile 未聲明支援 root 空密碼模式。", file=sys.stderr)
        return 3
    if args.no_auto_shutdown and args.allow_empty_root_password and not args.keep_root_password_empty:
        print("無自動關閉且清空 root 密碼時，必須明確選擇 --keep-root-password-empty；否則請使用有限 TTL。", file=sys.stderr)
        return 2
    print(f"目標：{device.ip} / {device.product_id_string or '未知型號'} / 韌體 {device.firmware_version}")
    print(f"要求：開通 {args.channel.upper()}")
    ttl_description = "不自動關閉" if args.no_auto_shutdown else f"{ttl_minutes} 分鐘"
    print(f"Profile：{profile.profile_id}；只驗證 TCP {spec.port}；TTL：{ttl_description}")
    print("官方韌體限制：此 ACP 管理通道不屬 Buffalo 官方支援的使用流程；不保證此機型/韌體提供或持續允許該服務。韌體更新、重設或重開機可能改變狀態；不保證保固、支援或資料完整性。")
    print("一旦通道開啟，連線可達範圍內的主機可能嘗試登入；網路隔離、存取控制、復原與後續影響由操作者自行承擔。")
    if spec.experimental:
        print("狀態：profile 標記為 experimental；須自行確認相符機型與韌體，並承擔實驗性操作後果。")
    if args.channel == "telnet":
        print("Telnet 明文傳輸；可達 TCP 23 的主機可能截取登入內容或嘗試取得 root 權限。")
    if args.allow_empty_root_password:
        print("root 密碼將設為空；符合登入條件的主機可能直接取得 root。預設在停用/TTL 到期後還原原始備份。")
    if args.keep_root_password_empty:
        print("明確選擇保留空 root 密碼：停用服務或 TTL 到期時不還原 /etc/shadow；備份保留供 babb restore-login 手動復原。此狀態可能跨重開機保留。")
    if args.no_auto_shutdown:
        print("已選擇不安排自動關閉；通道將保持到手動 babb disable 或韌體/設備停止服務。")
    if args.apply and spec.experimental and not args.allow_experimental:
        print("拒絕執行：此 channel 標記為 experimental；加上 --allow-experimental 並確認風險後才可執行。", file=sys.stderr)
        return 3
    print(f"啟動動作：{spec.start_command()}")
    if not args.apply:
        print("DRY RUN：未傳送 ACP 寫入命令。確認 profile 後加上 --apply 執行。")
        return 0
    password = getpass.getpass("NAS 管理員密碼（不會顯示或儲存）：")
    try:
        client.authenticate(password)
        if args.channel == "telnet":
            phrase = f"I ACCEPT UNENCRYPTED ROOT TELNET {device.ip}"
            if input(f"輸入 {phrase} 確認明文 root Telnet 風險：").strip() != phrase:
                print("風險確認不符，取消。", file=sys.stderr)
                return 2
        if args.allow_empty_root_password:
            phrase = f"I ACCEPT EMPTY ROOT PASSWORD {device.ip}"
            if input(f"輸入 {phrase} 確認清空 root 密碼：").strip() != phrase:
                print("風險確認不符，取消；未清空 root 密碼。", file=sys.stderr)
                return 2
        if args.keep_root_password_empty:
            phrase = f"I ACCEPT KEEP ROOT PASSWORD EMPTY {device.ip}"
            if input(f"輸入 {phrase} 確認停用後仍保留空 root 密碼：").strip() != phrase:
                print("風險確認不符，取消。", file=sys.stderr)
                return 2
        if args.no_auto_shutdown:
            phrase = f"I ACCEPT NO AUTO-SHUTDOWN {device.ip}"
            if input(f"輸入 {phrase} 確認不設自動關閉：").strip() != phrase:
                print("風險確認不符，取消。", file=sys.stderr)
                return 2
        confirmation = input(f"輸入目標 IP {device.ip} 以確認執行：").strip()
        if confirmation != device.ip:
            print("確認不符，取消；未執行啟動動作。", file=sys.stderr)
            return 2
        enable_channel(
            client,
            profile,
            args.channel,
            allow_experimental=args.allow_experimental,
            allow_empty_root_password=args.allow_empty_root_password,
            keep_root_password_empty=args.keep_root_password_empty,
            ttl_seconds=ttl_minutes * 60,
        )
        print(f"TCP {spec.port} 已開啟。")
        if args.no_auto_shutdown:
            print("不會啟動計時器；請手動執行 babb disable。這不會安裝開機常駐服務。")
            return 0
        deadline = time.monotonic() + ttl_minutes * 60
        print("計時期間請保持此程序執行；到期時會透過 ACP 嘗試關閉服務。")
        try:
            while time.monotonic() < deadline:
                time.sleep(min(1.0, deadline - time.monotonic()))
        except KeyboardInterrupt:
            print("收到中斷，立即嘗試關閉服務。")
        kept_empty = disable_channel(client, profile, args.channel)
        print(f"TCP {spec.port} 已關閉。")
        if kept_empty:
            print("依明確選擇，root 密碼仍為空；如需還原，執行 babb restore-login。")
        return 0
    except (AcpTransportError, OSError, ValueError, ProfileError) as exc:
        print(f"開通/關閉失敗：{exc}", file=sys.stderr)
        return 1


def _requested_ttl_minutes(args: argparse.Namespace) -> int:
    if args.no_auto_shutdown:
        return 0
    return 15 if args.ttl_minutes is None else args.ttl_minutes


def _profile_paths(profile_arg: str | None) -> list[Path]:
    if profile_arg:
        return [Path(profile_arg)]
    candidates = [Path.cwd() / "profiles", Path(__file__).resolve().parents[2] / "profiles"]
    directory = next((path for path in candidates if path.is_dir()), candidates[0])
    return sorted(directory.glob("*.json"))


def _resolve_profile(device, profile_arg: str | None):
    paths = _profile_paths(profile_arg)
    if not paths:
        return None
    if profile_arg:
        profile = load_profile(paths[0])
        if not profile.matches(device):
            raise ProfileError("指定 profile 的產品 ID/韌體條件與 NAS 回報不符")
        return profile
    return find_matching_profile(device, paths)


def _disable(args: argparse.Namespace) -> int:
    client = _client(args)
    devices = client.discover()
    if not devices:
        print("沒有 ACP discovery 回覆；未執行任何變更。", file=sys.stderr)
        return 2
    device = devices[0]
    try:
        profile = _resolve_profile(device, args.profile)
    except ProfileError as exc:
        print(f"拒絕關閉：{exc}", file=sys.stderr)
        return 3
    if profile is None or args.channel not in profile.channels:
        print("指定 profile 不包含符合的設備/通道；沒有任何命令送出。", file=sys.stderr)
        return 3
    spec = profile.channels[args.channel]
    print(f"目標：{device.ip} / profile {profile.profile_id} / 關閉 {args.channel.upper()} (TCP {spec.port})")
    if not args.apply:
        print(f"DRY RUN：停止動作為 {spec.stop_command()}")
        return 0
    password = getpass.getpass("NAS 管理員密碼（不會顯示或儲存）：")
    try:
        client.authenticate(password)
        confirmation = input(f"輸入目標 IP {device.ip} 以確認執行：").strip()
        if confirmation != device.ip:
            print("確認不符，取消；未執行停止動作。", file=sys.stderr)
            return 2
        kept_empty = disable_channel(client, profile, args.channel)
        print(f"TCP {spec.port} 已關閉。")
        if kept_empty:
            print("root 密碼仍為空（依先前明確選擇）；如需還原，執行 babb restore-login。")
        return 0
    except (AcpTransportError, OSError, ValueError, ProfileError) as exc:
        print(f"關閉失敗：{exc}", file=sys.stderr)
        return 1


def _reset_ssh_root(args: argparse.Namespace) -> int:
    client = _client(args)
    devices = client.discover()
    if not devices:
        print("沒有 ACP discovery 回覆；未執行任何變更。", file=sys.stderr)
        return 2
    device = devices[0]
    try:
        profile = _resolve_profile(device, args.profile)
    except ProfileError as exc:
        print(f"拒絕重設：{exc}", file=sys.stderr)
        return 3
    if profile is None or profile.ssh_root_login is None:
        print("拒絕重設：沒有相符且明確支援 SSH root-empty profile；未送出任何寫入命令。", file=sys.stderr)
        return 3
    ttl_minutes = 0 if args.no_auto_restore else (15 if args.ttl_minutes is None else args.ttl_minutes)
    if args.no_auto_restore and not args.keep_root_password_empty:
        print("--no-auto-restore 必須搭配 --keep-root-password-empty。", file=sys.stderr)
        return 2
    if not args.no_auto_restore and not 1 <= ttl_minutes <= 240:
        print("--ttl-minutes 必須介於 1 到 240，或明確使用 --no-auto-restore。", file=sys.stderr)
        return 2
    if profile.ssh_root_login.experimental and not args.allow_experimental:
        print("此 profile 的 SSH 空密碼功能標記為 experimental；須加 --allow-experimental。", file=sys.stderr)
        return 3

    ttl_description = "不自動復原" if args.no_auto_restore else f"{ttl_minutes} 分鐘"
    print(f"目標：{device.ip} / {device.product_id_string or '未知型號'} / 韌體 {device.firmware_version}")
    print(f"Profile：{profile.profile_id}；SSH root 密碼將設為空；TTL：{ttl_description}")
    print("此功能會暫時設定 PermitEmptyPasswords yes；可連到 TCP 22 的主機可能以空密碼直接登入 root。")
    print("PermitEmptyPasswords 是全域 sshd 設定；工具會先拒絕仍有其他空密碼帳號的狀態。")
    if profile.ssh_root_login.pam_empty_password is not None:
        print("若有效 UsePAM=yes，工具會建立 sshd 專用 PAM 副本，僅把 nullok_secure 改為 nullok；不改寫共用 common-auth。")
        print("PAM 放寬與空 root 密碼會讓可連到 SSH 的主機有機會取得 root；需加 --allow-sshd-pam-nullok 並輸入額外風險確認。")
    print("預設於 TTL 到期時還原 sshd 設定與原 root 密碼；自動復原為 best-effort。")
    if args.keep_root_password_empty:
        print("已選擇保留空 root 密碼；有限 TTL 到期後 sshd 設定會還原，但 root 密碼備份保留供 babb restore-login 復原。")
    if args.no_auto_restore:
        print("不安排自動復原；空密碼 root SSH 與 sshd 設定將保持有效，直到手動執行 babb restore-login。")
    if not client.tcp_port_open(client.target_ip, 22):
        print("SSH TCP 22 目前未開啟；請先開通 SSH，再執行此重設流程。", file=sys.stderr)
        return 2
    if not args.apply:
        print("DRY RUN：不會清空 root 密碼或改動 sshd_config。加上 --apply 執行。")
        return 0
    if profile.ssh_root_login.pam_empty_password is not None and not args.allow_sshd_pam_nullok:
        print("此 profile 的 UsePAM 相容流程需明確加上 --allow-sshd-pam-nullok；未執行任何變更。", file=sys.stderr)
        return 2

    password = getpass.getpass("NAS ACP 管理員密碼（不會顯示或儲存）：")
    try:
        client.authenticate(password)
        phrase = f"I ACCEPT EMPTY-PASSWORD ROOT SSH {device.ip}"
        if input(f"輸入 {phrase} 確認暫時允許空密碼 root SSH：").strip() != phrase:
            print("風險確認不符，取消；未變更 root 密碼或 sshd 設定。", file=sys.stderr)
            return 2
        if args.allow_sshd_pam_nullok:
            pam_phrase = f"I ACCEPT SSHD PAM NULL-OK ROOT SSH {device.ip}"
            if input(f"輸入 {pam_phrase} 確認限時 PAM 放寬：").strip() != pam_phrase:
                print("PAM 風險確認不符，取消；未變更 root 密碼或 PAM/sshd 設定。", file=sys.stderr)
                return 2
        if args.keep_root_password_empty:
            keep_phrase = f"I ACCEPT KEEP ROOT PASSWORD EMPTY {device.ip}"
            if input(f"輸入 {keep_phrase} 確認保留空 root 密碼備份：").strip() != keep_phrase:
                print("風險確認不符，取消。", file=sys.stderr)
                return 2
        if args.no_auto_restore:
            no_auto_phrase = f"I ACCEPT NO AUTO-RESTORE {device.ip}"
            if input(f"輸入 {no_auto_phrase} 確認不安排自動復原：").strip() != no_auto_phrase:
                print("風險確認不符，取消。", file=sys.stderr)
                return 2
        confirmation = input(f"輸入目標 IP {device.ip} 以確認執行：").strip()
        if confirmation != device.ip:
            print("確認不符，取消；未執行 SSH root 密碼重設。", file=sys.stderr)
            return 2

        reset_ssh_root_password(
            client,
            profile,
            ttl_seconds=ttl_minutes * 60,
            keep_root_password_empty=args.keep_root_password_empty,
            allow_experimental=args.allow_experimental,
            allow_pam_empty_passwords=args.allow_sshd_pam_nullok,
        )
        print("已暫時啟用空密碼 root SSH；SSH 服務本身保持執行。")
        if profile.ssh_root_login.pam_empty_password is not None and args.allow_sshd_pam_nullok:
            print("若本次 UsePAM=yes，已改用 sshd 專用 nullok PAM 副本；共用 PAM stack 未修改。")
        if args.no_auto_restore:
            print("不會啟動計時器；完成後執行 babb restore-login 還原原始 root 密碼與 sshd 設定。")
            return 0

        deadline = time.monotonic() + ttl_minutes * 60
        print("計時期間請保持此程序執行；NAS 端另排定 watchdog 作為備援，到期時嘗試還原 sshd 設定與 root 密碼。")
        print("斷電、重開機、網路中斷或韌體差異仍可能使自動復原失敗；必要時以 babb restore-login 手動還原。")
        try:
            while time.monotonic() < deadline:
                time.sleep(min(1.0, deadline - time.monotonic()))
        except KeyboardInterrupt:
            print("收到中斷，立即嘗試還原 SSH root 登入設定。")
        restored_password = restore_ssh_root_password(
            client, profile, restore_password=not args.keep_root_password_empty
        )
        print("原始 sshd 設定已還原。")
        if restored_password:
            print("依明確選擇，root 密碼仍為空；如需還原原始密碼，執行 babb restore-login。")
        else:
            print("原始 root 密碼已還原。")
        return 0
    except (AcpTransportError, OSError, ValueError, ProfileError) as exc:
        print(f"SSH root 密碼重設/還原失敗：{exc}", file=sys.stderr)
        return 1


def _restore_login(args: argparse.Namespace) -> int:
    client = _client(args)
    devices = client.discover()
    if not devices:
        print("沒有 ACP discovery 回覆；未執行任何變更。", file=sys.stderr)
        return 2
    device = devices[0]
    try:
        profile = _resolve_profile(device, args.profile)
    except ProfileError as exc:
        print(f"拒絕還原：{exc}", file=sys.stderr)
        return 3
    if profile is None or ("telnet" not in profile.channels and profile.ssh_root_login is None):
        print("指定 profile 不包含可還原的登入設定；沒有任何命令送出。", file=sys.stderr)
        return 3
    print(f"目標：{device.ip} / profile {profile.profile_id} / 還原 root 密碼、securetty 與 SSH 設定備份")
    if not args.apply:
        print("DRY RUN：只會還原已存在的 Telnet/SSH 登入備份；不會套用其他設定。")
        return 0
    password = getpass.getpass("NAS 管理員密碼（不會顯示或儲存）：")
    try:
        client.authenticate(password)
        confirmation = input(f"輸入目標 IP {device.ip} 以確認還原：").strip()
        if confirmation != device.ip:
            print("確認不符，取消；未還原。", file=sys.stderr)
            return 2
        restore_ssh_root_password(client, profile, restore_password=True)
        if "telnet" in profile.channels:
            restore_telnet_login(client)
        print("登入備份已還原（若不存在備份，未更動）。")
        return 0
    except (AcpTransportError, OSError, ValueError, ProfileError) as exc:
        print(f"還原失敗：{exc}", file=sys.stderr)
        return 1


def _extract_busybox(args: argparse.Namespace) -> int:
    try:
        package = Path(args.deb).read_bytes()
        _verify_expected_hash(package, args.expected_sha256)
        payload = extract_busybox_armhf(package)
        output = Path(args.output)
        if output.exists():
            print(f"輸出檔已存在：{output}；為避免覆寫請先手動移走。", file=sys.stderr)
            return 2
        output.write_bytes(payload)
        print(f"已抽出 32-bit little-endian static ARM BusyBox：{len(payload)} bytes")
        print(f"SHA-256：{hashlib.sha256(payload).hexdigest()}")
        print(f"輸出：{output.resolve()}")
        return 0
    except (OSError, DebPackageError) as exc:
        print(f"抽取失敗：{exc}", file=sys.stderr)
        return 1


def _stage_busybox(args: argparse.Namespace) -> int:
    if not 0 <= args.http_port <= 65535:
        print("--http-port 必須為 0 或 1 到 65535。", file=sys.stderr)
        return 2
    try:
        target = validate_target_ip(args.target)
        package = Path(args.deb).read_bytes()
        _verify_expected_hash(package, args.expected_sha256)
        payload = extract_busybox_armhf(package)
        digest = hashlib.sha256(payload).hexdigest()
    except (OSError, ValueError, DebPackageError) as exc:
        print(f"本機套件檢查失敗：{exc}", file=sys.stderr)
        return 1
    client = _client(args)
    devices = client.discover()
    if not devices:
        print("沒有 ACP discovery 回覆；未傳送任何檔案。", file=sys.stderr)
        return 2
    device = devices[0]
    print(f"目標：{device.ip} / {device.product_id_string or '未知型號'} / 韌體 {device.firmware_version}")
    print(f"要放入 /tmp/busybox：{len(payload)} bytes，SHA-256 {digest}")
    print("操作只會寫入暫存 /tmp；不會 remount /、安裝 ipkg、清除 root 密碼或啟動 Telnet。")
    if not args.apply:
        method = "NAS 從固定鏡像下載" if args.via_nas_mirror else "管理端短效 HTTP 伺服器"
        print(f"DRY RUN：加上 --apply 才會以 {method} 傳送檔案。")
        return 0
    if args.via_nas_mirror and not args.expected_sha256:
        print("--via-nas-mirror 需要 --expected-sha256 以釘選下載的 .deb。", file=sys.stderr)
        return 2

    password = getpass.getpass("NAS 管理員密碼（不會顯示或寫入磁碟）：")
    try:
        client.authenticate(password)
        arch_reply = client.command("uname -m")
        arch = arch_reply.output.strip().splitlines()[0] if arch_reply.output.strip() else ""
        if arch not in {"armv7l", "armv8l"}:
            print(f"拒絕傳送：此套件只接受已確認的 ARMv7/ARMv8 32-bit 目標；NAS 回報 {arch or '未知'}。", file=sys.stderr)
            return 3
        for utility in ("wget", "chmod"):
            marker = f"BABB_HAVE_{utility.upper()}=yes"
            reply = client.command(f"command -v {utility} >/dev/null 2>&1 && printf '{marker}\\n'")
            if not reply.ok or marker not in reply.output:
                print(f"NAS 缺少或無法確認 {utility}；停止，未傳送 BusyBox。", file=sys.stderr)
                return 3
        tmp_reply = client.command("test -w /tmp && printf 'BABB_TMP_WRITABLE=yes\\n'")
        if "BABB_TMP_WRITABLE=yes" not in tmp_reply.output:
            print("無法確認 NAS /tmp 可寫；停止，未傳送 BusyBox。", file=sys.stderr)
            return 3
        confirmation = input(f"輸入目標 IP {device.ip} 以確認傳送到 /tmp：").strip()
        if confirmation != device.ip:
            print("確認不符，取消；未傳送檔案。", file=sys.stderr)
            return 2
        if args.via_nas_mirror:
            result = stage_busybox_from_nas_mirror(
                client,
                expected_deb_sha256=args.expected_sha256,
                expected_binary_sha256=digest,
                binary_size=len(payload),
            )
        else:
            result = stage_busybox_in_tmp(client, payload, http_port=args.http_port)
        print(f"已傳送並執行 smoke test：{result.target_path}")
        if result.source == "nas-mirror":
            print(f"大小：{result.size} bytes；SHA-256：{result.sha256}；來源：NAS 固定鏡像直接下載，僅解壓至 /tmp（未安裝套件）。")
        else:
            print(f"大小：{result.size} bytes；SHA-256：{result.sha256}；管理端：{result.host_ip}:{result.host_port}")
        print("下一步仍需一個精確相符且實機驗證過的 Telnet profile；本命令沒有清除 root 密碼或啟動 Telnet。")
        return 0
    except (AcpTransportError, TransferError, OSError, ValueError) as exc:
        print(f"傳送失敗：{exc}", file=sys.stderr)
        return 1


def _verify_expected_hash(data: bytes, expected: str | None) -> None:
    if expected is None:
        return
    normalized = expected.strip().casefold()
    if len(normalized) != 64 or any(char not in "0123456789abcdef" for char in normalized):
        raise ValueError("--expected-sha256 must be 64 hexadecimal characters")
    actual = hashlib.sha256(data).hexdigest()
    if actual != normalized:
        raise ValueError(f"SHA-256 mismatch: expected {normalized}, got {actual}")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.action == "discover":
            return _discover(args)
        if args.action == "doctor":
            return _doctor(args)
        if args.action == "diagnose":
            return _diagnose(args)
        if args.action == "reset-ssh-root":
            return _reset_ssh_root(args)
        if args.action == "enable":
            return _enable(args)
        if args.action == "disable":
            return _disable(args)
        if args.action == "restore-login":
            return _restore_login(args)
        if args.action == "extract-busybox":
            return _extract_busybox(args)
        if args.action == "stage-busybox":
            return _stage_busybox(args)
    except (ValueError, OSError, AcpTransportError) as exc:
        print(f"錯誤：{exc}", file=sys.stderr)
        return 1
    parser.error("未知操作")
    return 2
