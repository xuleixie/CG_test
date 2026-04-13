"""
GB6002 应用模式切换到 Boot 模式测试脚本
测试 ECU 是否能从应用模式成功切换到 Boot 模式

用法: python cli.py tests/test_CG3687_GB6002_app_to_boot.py -r
"""

import os
import sys
sys.path.insert(0, '.')
from seedkey_helper import compute_key_via_dll, SECURITY_LEVEL, SEEDKEY_DLL_PATH


def format_hex(data: bytes) -> str:
    """格式化字节数据为大写十六进制，字节间用空格分隔，如 FF FF"""
    return data.hex(' ').upper()


# DBC 文件路径
DBC_FILE_PATH = os.environ.get(
    "DBC_FILE_PATH",
    "database/target_ICB.dbc"
)


def run_tests(client, runner):
    """
    测试 ECU 从应用模式切换到 Boot 模式

    Args:
        client: DiagnosticClient 实例
        runner: TestRunner 实例
    """
    from test_runner import TestStatus
    from udsoncan import NegativeResponseException

    # 设置测试报告标题
    runner.result.test_title = "GB6002 ECU Processing Modes 从应用模式切换到Boot模式测试"

    # 用于保存请求到的 key 值
    computed_key = None

    # --- 测试前准备: 加载 DBC 并启动循环消息 ---
    runner.begin_test("加载 DBC 并启动循环消息", "发送 0x638 网管报文和 0x111 报文")
    try:
        import time
        client.load_dbc(DBC_FILE_PATH)
        # 启动 0x111 报文，ISysPwrMd=2 (Run)，周期 30ms
        client.start_cyclic_message(0x111, cycle_ms=30, signals={'ISysPwrMd': 2})
        # 等待 ECU 唤醒
        time.sleep(1)
        runner.end_test(TestStatus.PASS, detail="DBC 已加载，报文发送中")
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))
        return

    # --- 测试 1: 进入扩展会话（功能寻址）---
    runner.begin_test("进入扩展会话", "DiagnosticSessionControl 0x03 (功能寻址)")
    try:
        response = client.change_session_functional(0x03)
        if response and response[0] == 0x50:
            runner.end_test(TestStatus.PASS, detail=f"响应: {format_hex(response)}")
        elif response:
            runner.end_test(TestStatus.FAIL, error_msg=f"意外响应: {format_hex(response)}")
            return
        else:
            runner.end_test(TestStatus.FAIL, error_msg="未收到响应")
            return
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))
        return

    # --- 测试 2: TesterPresent (3E 80) - 功能寻址 ---
    runner.begin_test("TesterPresent", "发送 3E 80 (功能寻址，抱歉正响应)")
    try:
        client.tester_present_functional()
        runner.end_test(TestStatus.PASS, detail="3E 80 已发送")
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))

    # --- 测试 3: 控制 DTC 设置 (85 02) - 功能寻址 ---
    runner.begin_test("控制 DTC 设置", "ControlDTCSetting 0x02 (功能寻址)")
    try:
        response = client.control_dtc_setting_functional(0x02)
        if response and response[0] == 0xC5:
            runner.end_test(TestStatus.PASS, detail=f"响应: {format_hex(response)}")
        elif response:
            runner.end_test(TestStatus.FAIL, error_msg=f"意外响应: {format_hex(response)}")
        else:
            runner.end_test(TestStatus.FAIL, error_msg="未收到响应")
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))

    # --- 测试 4: 关闭通信 (28 03 01) - 功能寻址 ---
    runner.begin_test("关闭通信", "CommunicationControl 0x03 0x01 (功能寻址)")
    try:
        response = client.communication_control_functional(0x03, 0x01)
        if response and response[0] == 0x68:
            runner.end_test(TestStatus.PASS, detail=f"响应: {format_hex(response)}")
        elif response:
            runner.end_test(TestStatus.FAIL, error_msg=f"意外响应: {format_hex(response)}")
        else:
            runner.end_test(TestStatus.FAIL, error_msg="未收到响应")
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))

    # --- 测试 5: 请求安全种子 ---
    runner.begin_test("请求安全种子", f"SecurityAccess RequestSeed level=0x{SECURITY_LEVEL:02X}")
    seed = None
    try:
        response = client.request_seed(SECURITY_LEVEL)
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
            name="安全访问状态",
            description="检测到全零种子",
            status=TestStatus.PASS,
            detail="ECU 已处于解锁状态，跳过密钥发送",
        )
        computed_key = bytes([0x00] * 12)  # 用于后续测试
    else:
        # --- 测试 6: 计算密钥 ---
        runner.begin_test("计算安全密钥", f"通过 DLL 计算密钥 ({SEEDKEY_DLL_PATH})")
        computed_key = None
        try:
            if not SEEDKEY_DLL_PATH:
                runner.end_test(TestStatus.SKIP,
                                detail="未配置 DIAG_SEEDKEY_DLL 环境变量，跳过密钥计算")
                return
            computed_key = compute_key_via_dll(seed, SECURITY_LEVEL)
            runner.end_test(TestStatus.PASS, detail=f"密钥: {format_hex(computed_key)}")
        except Exception as e:
            runner.end_test(TestStatus.ERROR, error_msg=str(e))
            return

        # --- 测试 7: 发送密钥 ---
        send_level = SECURITY_LEVEL + 1
        runner.begin_test("发送安全密钥", f"SecurityAccess SendKey level=0x{send_level:02X}")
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

    # --- 测试 8: 切换到编程会话 ---
    runner.begin_test("切换编程会话", "DiagnosticSessionControl 0x02")
    try:
        response = client.change_session(0x02)
        if response and response.positive:
            runner.end_test(TestStatus.PASS, detail="已切换到编程会话 0x02")
        else:
            runner.end_test(TestStatus.FAIL, error_msg="切换编程会话失败")
            return
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))
        return

    # ========== Boot 模式验证测试 ==========

    # --- 测试 9: 读取 F0F0 确认 Boot 模式 ---
    runner.begin_test("读取 F0F0 确认 Boot 模式", "ReadDataByIdentifier 0xF0F0")
    try:
        data = client.read_data_by_id_raw(0xF0F0)
        if data is not None:
            runner.end_test(TestStatus.PASS, detail=f"F0F0 数据: {format_hex(data)}")
        else:
            runner.end_test(TestStatus.FAIL, error_msg="读取 F0F0 返回空数据")
            return
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))
        return

    # --- 测试 10: 发送 27 02 + 12字节 Key 验证 NRC ---
    runner.begin_test("发送 Key 验证 NRC", "SecurityAccess SendKey 27 02 + 12字节 Key，期望 NRC12 或 NRC7F")
    try:
        # 使用 12 字节的 key 值
        key_to_send = computed_key if computed_key else bytes([0x00] * 12)
        # 发送 Security Access SendKey (level 0x02)
        response = client.send_key(0x02, key_to_send)
        # 如果收到正响应则不符合预期
        runner.end_test(TestStatus.FAIL, error_msg="预期 NRC12 或 NRC7F，但收到正响应")
    except NegativeResponseException as e:
        nrc = e.response.code
        if nrc in (0x12, 0x7F):  # subFunctionNotSupported 或 serviceNotSupportedInActiveSession
            runner.end_test(TestStatus.PASS, detail=f"收到预期 NRC: 0x{nrc:02X}")
        else:
            runner.end_test(TestStatus.FAIL, error_msg=f"收到非预期 NRC: 0x{nrc:02X}")
    except Exception as e:
        # 检查是否是否定响应
        error_str = str(e)
        if "0x12" in error_str or "0x7F" in error_str or "subFunctionNotSupported" in error_str:
            runner.end_test(TestStatus.PASS, detail=f"收到预期 NRC: {error_str}")
        else:
            runner.end_test(TestStatus.ERROR, error_msg=str(e))
