"""
诊断测试命令行应用
用法:
    python cli.py <script> [--report] [--output DIR] [--channel N] [--sa ADDR] [--ta ADDR]

示例:
    python cli.py tests/test_security_unlock.py
    python cli.py tests/test_security_unlock.py -r -o ./reports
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
        "script",
        help="要执行的 Python 测试脚本路径",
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
        "--channel",
        type=int,
        default=0,
        help="CAN 通道号 (默认: 0)",
    )
    parser.add_argument(
        "--sa",
        type=lambda x: int(x, 0),
        default=0xF1,
        help="源地址 (默认: 0xF1)",
    )
    parser.add_argument(
        "--ta",
        type=lambda x: int(x, 0),
        default=0xBE,
        help="目标地址 (默认: 0xBE)",
    )
    return parser.parse_args()


def main():
    args = parse_args()

    # 校验脚本文件存在
    if not os.path.isfile(args.script):
        logger.error(f"脚本文件不存在: {args.script}")
        sys.exit(1)

    logger.info(f"配置: channel={args.channel}, SA=0x{args.sa:02X}, TA=0x{args.ta:02X}")

    # 延迟导入 DiagnosticClient（依赖 python-can / udsoncan / python-isotp）
    try:
        from diagnostic import DiagnosticClient
    except ImportError as e:
        logger.error(f"导入诊断模块失败，请确认依赖已安装 (python-can, udsoncan, python-isotp): {e}")
        sys.exit(1)

    # 创建诊断客户端
    client = DiagnosticClient(
        channel=args.channel,
        source_address=args.sa,
        target_address=args.ta,
    )

    # 创建测试运行器并执行
    runner = TestRunner(client)
    result = runner.run_script(args.script)

    # 生成报告
    if args.report:
        generator = ReportGenerator()
        report_path = generator.generate(result, args.output)
        logger.success(f"测试报告已生成: {report_path}")

    # 退出码
    sys.exit(0 if result.success else 1)


if __name__ == "__main__":
    main()
