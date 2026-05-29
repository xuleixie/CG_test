"""
诊断测试命令行应用
用法:
    python cli.py <script> [script2 ...] [--report] [--output DIR] [--hardware NAME] [--channel N] [--sa ADDR] [--ta ADDR] [-n N] [--stop-on-fail]

示例:
    python cli.py tests/test_security_unlock.py
    python cli.py tests/test_security_unlock.py -r -o ./reports
    python cli.py tests/test_flash_app.py tests/test_flash_cali.py -r
    # 压力测试：刷写脚本重复执行 50 次
    python cli.py tests/test_CG3687_GB6002_flash_app.py -n 50 -r
    python cli.py tests/test_CG3687_GB6002_flash_app.py -n 50 --stop-on-fail -r
"""

import argparse
import sys
import os

# 将当前目录加入路径
_this_dir = os.path.dirname(os.path.abspath(__file__))
if _this_dir not in sys.path:
    sys.path.insert(0, _this_dir)

from loguru import logger

from test_runner import TestRunner
from report_generator import ReportGenerator


def parse_args():
    parser = argparse.ArgumentParser(
        description="诊断测试执行工具 — 运行 UDS 诊断测试脚本并生成报告"
    )
    parser.add_argument(
        "scripts",
        nargs='+',
        help="要执行的 Python 测试脚本路径（支持多个）",
    )
    parser.add_argument(
        "-r", "--report",
        action="store_true",
        default=False,
        help="生成 HTML 测试报告",
    )
    parser.add_argument(
        "-o", "--output",
        default="./reports",
        help="报告输出目录 (默认: ./reports)",
    )
    parser.add_argument(
        "--hardware",
        choices=("vector", "cbox", "zlgcan"),
        default="vector",
        help="CAN 硬件品牌: vector/cbox/zlgcan (默认: vector)",
    )
    parser.add_argument(
        "--channel",
        type=int,
        nargs='+',
        default=[0],
        help="CAN 通道号，可指定多个，如 --channel 0 1 (默认: 0)",
    )
    parser.add_argument(
        "--bitrate",
        type=int,
        default=500000,
        help="CAN 仲裁段波特率 (默认: 500000)",
    )
    parser.add_argument(
        "--can-fd",
        action="store_true",
        default=False,
        help="使用 CAN FD 规则收发诊断报文",
    )
    parser.add_argument(
        "--data-bitrate",
        type=int,
        default=2000000,
        help="CAN FD 数据段波特率 (默认: 2000000)",
    )
    parser.add_argument(
        "--fd-data-length",
        type=int,
        choices=(8, 12, 16, 20, 24, 32, 48, 64),
        default=64,
        help="ISO-TP over CAN FD 单帧 CAN payload 长度 (默认: 64)",
    )
    parser.add_argument(
        "--no-brs",
        action="store_true",
        default=False,
        help="CAN FD 模式下关闭 BRS 波特率切换",
    )
    parser.add_argument(
        "--cbox-ip",
        default="auto",
        help="CBOX 设备 IP 地址 (默认: auto)",
    )
    parser.add_argument(
        "--zlg-device-type",
        default="ZCAN_USBCANFD_200U",
        help="ZLG 设备类型枚举名 (默认: ZCAN_USBCANFD_200U)",
    )
    parser.add_argument(
        "--zlg-libpath",
        default="D:\\testEnv\\zlgLibrary\\library",
        help="ZLG 驱动库目录；也可用环境变量 ZLG_CAN_LIBPATH 配置",
    )
    parser.add_argument(
        "--zlg-resistance",
        type=int,
        choices=(0, 1),
        default=1,
        help="ZLG 终端电阻配置: 1=开启, 0=关闭 (默认: 1)",
    )
    parser.add_argument(
        "--sa",
        type=lambda x: int(x, 0),
        nargs='+',
        default=[0xF1],
        help="源地址列表，与 --channel 一一对应；单值时所有通道共用 (默认: 0xF1)",
    )
    parser.add_argument(
        "--ta",
        type=lambda x: int(x, 0),
        nargs='+',
        default=[0xBE],
        help="目标地址列表，与 --channel 一一对应；单值时所有通道共用 (默认: 0xBE)",
    )
    parser.add_argument(
        "--parallel",
        action="store_true",
        default=False,
        help="多通道并行执行 (默认：串行按通道顺序执行)",
    )
    parser.add_argument(
        "-n", "--repeat",
        type=int,
        default=1,
        help="每个脚本重复执行的次数，用于压力测试 (默认: 1)",
    )
    parser.add_argument(
        "--stop-on-fail",
        action="store_true",
        default=False,
        help="重复执行时遇到失败立即停止 (默认: 继续执行剩余轮次)",
    )
    parser.add_argument(
        "--trace",
        nargs='?',
        const='__auto__',
        default=None,
        help="记录总线报文到文件，根据后缀选格式 (.asc/.blf/.csv/.log/.trc)。"
             "不传参数时默认生成 ./traces/<脚本名>_<时间戳>.asc；"
             "传递路径时多脚本/多轮会自动追加后缀。",
    )
    return parser.parse_args()


def main():
    args = parse_args()

    # 校验脚本文件存在
    for script in args.scripts:
        if not os.path.isfile(script):
            logger.error(f"脚本文件不存在: {script}")
            sys.exit(1)

    if args.repeat < 1:
        logger.error(f"--repeat 必须 >= 1，当前值: {args.repeat}")
        sys.exit(1)

    # --- 规整 channel/sa/ta 为等长列表 ---
    channels = list(args.channel)
    n = len(channels)
    sas = list(args.sa) if len(args.sa) > 1 else list(args.sa) * n
    tas = list(args.ta) if len(args.ta) > 1 else list(args.ta) * n
    if len(sas) != n or len(tas) != n:
        logger.error(f"--sa/--ta 数量必须为 1 或与 --channel 相同；channel={n}, sa={len(sas)}, ta={len(tas)}")
        sys.exit(1)

    chan_descs = [f"ch{c}(SA=0x{s:02X},TA=0x{t:02X})" for c, s, t in zip(channels, sas, tas)]
    mode = "并行" if (args.parallel and n > 1) else "串行"
    logger.info(f"配置: hardware={args.hardware}, 通道={chan_descs}, 模式={mode}")
    if args.can_fd:
        logger.info(
            f"CAN FD: 启用, arbitration={args.bitrate}, data={args.data_bitrate}, "
            f"tx_data_length={args.fd_data_length}, BRS={'关闭' if args.no_brs else '开启'}"
        )
    logger.info(f"将执行 {len(args.scripts)} 个测试脚本，每个重复 {args.repeat} 次")

    # 延迟导入 DiagnosticClient（依赖 python-can / udsoncan / python-isotp）
    try:
        from diagnostic import DiagnosticClient
    except ImportError as e:
        logger.error(f"导入诊断模块失败，请确认依赖已安装 (python-can, udsoncan, python-isotp): {e}")
        sys.exit(1)

    def _build_trace_path(script_path: str, iteration: int, channel: int) -> str:
        """根据 --trace 参数生成本轮 trace 文件路径"""
        import time as _t
        ts = _t.strftime('%Y%m%d_%H%M%S')
        script_stem = os.path.splitext(os.path.basename(script_path))[0]
        parts = []
        if args.repeat > 1:
            parts.append(f"run{iteration}")
        if len(channels) > 1:
            parts.append(f"ch{channel}")
        suffix = ("_" + "_".join(parts)) if parts else ""
        if args.trace == '__auto__':
            return os.path.join('traces', f"{script_stem}_{ts}{suffix}.asc")
        if len(args.scripts) > 1 or args.repeat > 1 or len(channels) > 1:
            base, ext = os.path.splitext(args.trace)
            return f"{base}_{script_stem}{suffix}{ext or '.asc'}"
        return args.trace

    def _run_one_channel(channel: int, sa: int, ta: int):
        """单通道工作单元：建立 client、按脚本/轮次顺序执行，返回 (results, success)"""
        client = DiagnosticClient(
            hardware=args.hardware,
            channel=channel,
            bitrate=args.bitrate,
            source_address=sa,
            target_address=ta,
            cbox_ip=args.cbox_ip,
            can_fd=args.can_fd,
            data_bitrate=args.data_bitrate,
            fd_data_length=args.fd_data_length,
            bitrate_switch=not args.no_brs,
            zlg_device_type=args.zlg_device_type,
            zlg_libpath=args.zlg_libpath,
            zlg_resistance=args.zlg_resistance,
        )
        runner = TestRunner(client)
        ch_results = []
        ch_success = True
        ch_tag = f"ch{channel}"
        for script in args.scripts:
            for iteration in range(1, args.repeat + 1):
                if args.repeat > 1:
                    logger.info(f"========== [{ch_tag}] 执行脚本: {script} (第 {iteration}/{args.repeat} 轮) ==========")
                else:
                    logger.info(f"[{ch_tag}] 执行脚本: {script}")
                if args.trace is not None:
                    client.trace_path = _build_trace_path(script, iteration, channel)
                result = runner.run_script(script)
                # 标注通道与轮次，便于报告区分
                tags = [f"[{ch_tag}]"]
                if args.repeat > 1:
                    tags.append(f"[#{iteration}/{args.repeat}]")
                result.script_name = f"{' '.join(tags)} {script}"
                ch_results.append(result)
                if not result.success:
                    ch_success = False
                    if args.stop_on_fail:
                        logger.warning(f"[{ch_tag}] --stop-on-fail 已启用，第 {iteration} 轮失败，停止后续执行")
                        return ch_results, ch_success
        return ch_results, ch_success

    all_results = []
    all_success = True
    pass_count = 0
    fail_count = 0

    if args.parallel and n > 1:
        from concurrent.futures import ThreadPoolExecutor, as_completed
        with ThreadPoolExecutor(max_workers=n, thread_name_prefix="diag") as ex:
            futures = {
                ex.submit(_run_one_channel, ch, sa, ta): ch
                for ch, sa, ta in zip(channels, sas, tas)
            }
            for fut in as_completed(futures):
                ch = futures[fut]
                try:
                    results, ok = fut.result()
                except Exception as e:
                    logger.error(f"通道 ch{ch} 执行异常: {e}")
                    all_success = False
                    continue
                all_results.extend(results)
                for r in results:
                    if r.success:
                        pass_count += 1
                    else:
                        fail_count += 1
                if not ok:
                    all_success = False
    else:
        for ch, sa, ta in zip(channels, sas, tas):
            results, ok = _run_one_channel(ch, sa, ta)
            all_results.extend(results)
            for r in results:
                if r.success:
                    pass_count += 1
                else:
                    fail_count += 1
            if not ok:
                all_success = False
                if args.stop_on_fail:
                    logger.warning("--stop-on-fail 已启用，跳过剩余通道")
                    break

    # 压力测试汇总
    if args.repeat > 1:
        total_runs = pass_count + fail_count
        logger.info(f"========== 压力测试汇总 ==========")
        logger.info(f"总轮次: {total_runs} | 通过: {pass_count} | 失败: {fail_count}")
        if total_runs > 0:
            logger.info(f"成功率: {pass_count / total_runs * 100:.2f}%")

    # 生成报告（合并所有结果）
    if args.report:
        generator = ReportGenerator()
        for result in all_results:
            report_path = generator.generate(result, args.output)
            logger.success(f"测试报告已生成: {report_path}")

    # 退出码
    sys.exit(0 if all_success else 1)


if __name__ == "__main__":
    main()
