"""
CG3388 会话与安全访问测试脚本
测试 ECU 在扩展会话下各安全等级的解锁功能

用法: python cli.py test_cases/test_CG3388_Session_and_Security.py -r
"""

import os
import sys
import time
sys.path.insert(0, '.')
from seedkey_helper import compute_key_via_dll, SEEDKEY_DLL_PATH

# DBC 文件路径
DBC_FILE_PATH = os.environ.get(
    "DBC_FILE_PATH",
    "database/target_ICB.dbc"
)

def format_hex(data: bytes) -> str:
    """格式化字节数据为大写十六进制，字节间用空格分隔，如 FF FF"""
    return data.hex(' ').upper()


# 待测试的安全等级列表（requestSeed 子功能号）
SECURITY_LEVELS = [0x01, 0x03, 0x05, 0x09, 0x0B, 0x0D, 0x11, 0x13, 0x15]


def run_tests(client, runner):
    """
    测试 ECU 各安全等级的解锁功能

    Args:
        client: DiagnosticClient 实例
        runner: TestRunner 实例
    """
    from test_runner import TestStatus

    # 设置测试报告标题
    runner.result.test_title = "CG3388 会话与安全访问测试"

    # 测试内容描述
    runner.result.test_description = (
        "验证 ECU 在扩展会话模式下，各安全等级的解锁功能是否正常。\n"
        "测试流程：依次对每个安全等级执行 进入扩展会话 → 请求种子(27 XX) → 发送密钥(27 XX+1) 的循环，\n"
        f"安全等级列表：{', '.join(f'0x{lv:02X}' for lv in SECURITY_LEVELS)}，\n"
        "最后回到默认会话。期望所有步骤均为肯定响应。"
    )

    # 测试前置条件
    runner.result.preconditions = [
        "ECU 处于默认会话模式，通信正常",
        "CAN 通道已正确配置并连接",
        "安全访问 DLL 已正确配置（DIAG_SEEDKEY_DLL 环境变量）",
        "ECU 供电正常，未处于安全锁定状态",
    ]

        # ================================================
    # 加载 DBC
    # ================================================
    runner.begin_test("加载 DBC 文件", f"加载 {DBC_FILE_PATH}")
    try:
        client.load_dbc(DBC_FILE_PATH)
        runner.end_test(TestStatus.PASS, detail="DBC 文件已加载")
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))
        return

        # 持续发送网管报文
    runner.begin_test("启动 0x638 报文")
    try:
        client.start_cyclic_message(0x638, cycle_ms=1000)
        time.sleep(1)
        runner.end_test(TestStatus.PASS, detail="WCM唤醒")
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))
        return

    for level in SECURITY_LEVELS:
        send_level = level + 1  # sendKey 的子功能号

        # --- 进入扩展会话 ---
        runner.begin_test(
            f"进入扩展会话 (等级 0x{level:02X} 前)",
            "DiagnosticSessionControl 0x03"
        )
        try:
            response = client.change_session(0x03)
            if response and response.positive:
                runner.end_test(TestStatus.PASS, detail="已切换到扩展会话")
            else:
                runner.end_test(TestStatus.FAIL, error_msg="切换扩展会话失败")
                return
        except Exception as e:
            runner.end_test(TestStatus.ERROR, error_msg=str(e))
            return

        # --- 请求安全种子 ---
        runner.begin_test(
            f"请求安全种子 0x{level:02X}",
            f"SecurityAccess RequestSeed 27 {level:02X}"
        )
        seed = None
        try:
            response = client.request_seed(level)
            if response and response.positive:
                seed = response.service_data.seed
                seed_hex = format_hex(seed) if seed else "empty"
                runner.end_test(TestStatus.PASS, detail=f"种子: {seed_hex}")
            else:
                runner.end_test(TestStatus.FAIL, error_msg="请求种子响应非正响应")
                return
        except Exception as e:
            runner.end_test(TestStatus.ERROR, error_msg=str(e))
            return

        # 如果种子全零，说明已解锁，跳过密钥计算和发送
        if seed and all(b == 0 for b in seed):
            runner.add_test_case(
                name=f"安全等级 0x{level:02X} 状态",
                description="检测到全零种子",
                status=TestStatus.PASS,
                detail="ECU 已处于解锁状态，跳过密钥发送",
            )
            continue

        # --- 计算密钥 ---
        runner.begin_test(
            f"计算密钥 0x{level:02X}",
            f"通过 DLL 计算密钥 (level=0x{level:02X})"
        )
        computed_key = None
        try:
            if not SEEDKEY_DLL_PATH:
                runner.end_test(TestStatus.SKIP,
                                detail="未配置 DIAG_SEEDKEY_DLL 环境变量，跳过密钥计算")
                return
            computed_key = compute_key_via_dll(seed, level)
            runner.end_test(TestStatus.PASS, detail=f"密钥: {format_hex(computed_key)}")
        except Exception as e:
            runner.end_test(TestStatus.ERROR, error_msg=str(e))
            return

        # --- 发送密钥 ---
        runner.begin_test(
            f"发送密钥 0x{send_level:02X}",
            f"SecurityAccess SendKey 27 {send_level:02X}"
        )
        try:
            response = client.send_key(send_level, computed_key)
            if response and response.positive:
                runner.end_test(TestStatus.PASS, detail="安全解锁成功")
            else:
                runner.end_test(TestStatus.FAIL, error_msg="发送密钥响应非正响应")
                return
        except Exception as e:
            runner.end_test(TestStatus.ERROR, error_msg=str(e))
            return

    # --- 最后：回到默认会话 ---
    runner.begin_test("回到默认会话", "DiagnosticSessionControl 0x01")
    try:
        response = client.change_session(0x01)
        if response and response.positive:
            runner.end_test(TestStatus.PASS, detail="已切换到默认会话 0x01")
        else:
            runner.end_test(TestStatus.FAIL, error_msg="切换默认会话失败")
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))
