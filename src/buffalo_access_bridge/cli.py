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
from .profiles import (
    ProfileError,
    disable_channel,
    enable_channel,
    find_matching_profile,
    load_profile,
)
from .transfer import TransferError, stage_busybox_in_tmp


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

    enable = subparsers.add_parser("enable", help="依已驗證機型 profile 暫時開通服務")
    enable.add_argument("channel", choices=("ssh", "telnet"))
    _add_target_options(enable)
    enable_mode = enable.add_mutually_exclusive_group()
    enable_mode.add_argument("--apply", action="store_true", help="執行 profile 的服務啟動動作（預設為 dry-run）")
    enable_mode.add_argument("--dry-run", action="store_true", help="只列出計畫，不傳送寫入命令")
    enable.add_argument("--profile", help="已驗證機型的 profile JSON；不給時搜尋 profiles/*.json")
    enable.add_argument("--ttl-minutes", type=int, default=15, help="服務運行時間；15 分鐘預設，SSH 可設 0 表示不自動關閉")

    disable = subparsers.add_parser("disable", help="依已驗證機型 profile 關閉服務")
    disable.add_argument("channel", choices=("ssh", "telnet"))
    _add_target_options(disable)
    disable_mode = disable.add_mutually_exclusive_group()
    disable_mode.add_argument("--apply", action="store_true", help="執行 profile 的服務停止動作")
    disable_mode.add_argument("--dry-run", action="store_true", help="只列出計畫，不傳送寫入命令")
    disable.add_argument("--profile", required=True, help="已驗證機型的 profile JSON")

    extract = subparsers.add_parser("extract-busybox", help="在管理端從本機 armhf .deb 安全抽出 static BusyBox")
    extract.add_argument("--deb", required=True, help="本機 Debian .deb 路徑（不會在 NAS 執行 dpkg）")
    extract.add_argument("--output", required=True, help="抽出的 BusyBox 輸出路徑")
    extract.add_argument("--expected-sha256", help="可選：套件檔預期 SHA-256")

    stage = subparsers.add_parser("stage-busybox", help="經 ACP 將驗證過的 BusyBox 放到 NAS /tmp（不會啟動 Telnet）")
    _add_target_options(stage)
    stage.add_argument("--deb", required=True, help="本機 Debian armhf busybox-static .deb 路徑")
    stage.add_argument("--expected-sha256", help="可選：套件檔預期 SHA-256")
    stage.add_argument("--http-port", type=int, default=0, help="管理端 HTTP 監聽埠；0 表示系統自動選擇，可用固定埠設定精確防火牆規則")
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
    if args.ttl_minutes < 0 or args.ttl_minutes > 240:
        print("--ttl-minutes 必須介於 0 到 240。", file=sys.stderr)
        return 2
    if args.channel == "telnet" and not 1 <= args.ttl_minutes <= 120:
        print("Telnet 必須設定 1 到 120 分鐘的自動關閉時間。", file=sys.stderr)
        return 2
    print(f"目標：{device.ip} / {device.product_id_string or '未知型號'} / 韌體 {device.firmware_version}")
    print(f"要求：開通 {args.channel.upper()}")
    print("rootfs 可能是唯讀 SquashFS；不會假設 BusyBox、Bash、sudo、編輯器或 ipkg 存在。")
    print(f"Profile：{profile.profile_id}；只驗證 TCP {spec.port}；TTL：{args.ttl_minutes or '不自動關閉'} 分鐘")
    print(f"啟動動作：{spec.start_command()}")
    if not args.apply:
        print("DRY RUN：未傳送 ACP 寫入命令。確認 profile 後加上 --apply 執行。")
        return 0
    password = getpass.getpass("NAS 管理員密碼（不會顯示或儲存）：")
    try:
        client.authenticate(password)
        confirmation = input(f"輸入目標 IP {device.ip} 以確認執行：").strip()
        if confirmation != device.ip:
            print("確認不符，取消；未執行啟動動作。", file=sys.stderr)
            return 2
        enable_channel(client, profile, args.channel)
        print(f"TCP {spec.port} 已開啟。")
        if args.ttl_minutes == 0:
            print("SSH 將保持啟用直到手動 babb disable 或 NAS 重新開機；不會寫入持久化設定。")
            return 0
        deadline = time.monotonic() + args.ttl_minutes * 60
        print("計時期間請保持此程序執行；到期時會透過 ACP 嘗試關閉服務。")
        try:
            while time.monotonic() < deadline:
                time.sleep(min(1.0, deadline - time.monotonic()))
        except KeyboardInterrupt:
            print("收到中斷，立即嘗試關閉服務。")
        disable_channel(client, profile, args.channel)
        print(f"TCP {spec.port} 已關閉。")
        return 0
    except (AcpTransportError, OSError, ValueError, ProfileError) as exc:
        print(f"開通/關閉失敗：{exc}", file=sys.stderr)
        return 1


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
        disable_channel(client, profile, args.channel)
        print(f"TCP {spec.port} 已關閉。")
        return 0
    except (AcpTransportError, OSError, ValueError, ProfileError) as exc:
        print(f"關閉失敗：{exc}", file=sys.stderr)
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
    print(f"要放入 /tmp/babb-busybox：{len(payload)} bytes，SHA-256 {digest}")
    print("操作只會寫入暫存 /tmp；不會 remount /、安裝 ipkg、清除 root 密碼或啟動 Telnet。")
    if not args.apply:
        print("DRY RUN：加上 --apply 才會以 ACP + NAS wget 傳送檔案。")
        return 0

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
        result = stage_busybox_in_tmp(client, payload, http_port=args.http_port)
        print(f"已傳送並執行 smoke test：{result.target_path}")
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
        if args.action == "enable":
            return _enable(args)
        if args.action == "disable":
            return _disable(args)
        if args.action == "extract-busybox":
            return _extract_busybox(args)
        if args.action == "stage-busybox":
            return _stage_busybox(args)
    except (ValueError, OSError, AcpTransportError) as exc:
        print(f"錯誤：{exc}", file=sys.stderr)
        return 1
    parser.error("未知操作")
    return 2
