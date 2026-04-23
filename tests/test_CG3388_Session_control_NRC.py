"""
CG3388 会话控制 NRC 测试脚本
测试 ECU 在不同前置条件下，扩展会话中安全解锁后切换编程会话的 NRC 响应

用法: python cli.py test_cases/test_CG3388_Session_control_NRC.py -r
"""

import os
import sys
import time
sys.path.insert(0, '.')
from seedkey_helper import compute_key_via_dll, SECURITY_LEVEL, SEEDKEY_DLL_PATH


def format_hex(data: bytes) -> str:
    """格式化字节数据为大写十六进制，字节间用空格分隔"""
    return data.hex(' ').upper()


# DBC 文件路径
DBC_FILE_PATH = os.environ.get(
    "DBC_FILE_PATH",
    "database/target_ICB.dbc"
)


def _security_unlock(client, runner, TestStatus):
    """
    在当前会话下执行 27 01 / 27 02 安全解锁

    Returns:
        True 解锁成功, False 失败（测试已记录）
    """
    # --- 请求安全种子 27 01 ---
    runner.begin_test("请求安全种子", "SecurityAccess RequestSeed 27 01")
    seed = None
    try:
        response = client.request_seed(0x01)
        if response and response.positive:
            seed = response.service_data.seed
            seed_hex = format_hex(seed) if seed else "empty"
            runner.end_test(TestStatus.PASS, detail=f"种子: {seed_hex}")
        else:
            runner.end_test(TestStatus.FAIL, error_msg="请求种子响应非正响应")
            return False
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))
        return False

    # 全零种子表示已解锁
    if seed and all(b == 0 for b in seed):
        runner.add_test_case(
            name="安全访问状态",
            description="检测到全零种子",
            status=TestStatus.PASS,
            detail="ECU 已处于解锁状态，跳过密钥发送",
        )
        return True

    # --- 计算密钥 ---
    runner.begin_test("计算安全密钥", f"通过 DLL 计算密钥 (level=0x01)")
    computed_key = None
    try:
        if not SEEDKEY_DLL_PATH:
            runner.end_test(TestStatus.SKIP, detail="未配置 DIAG_SEEDKEY_DLL 环境变量")
            return False
        computed_key = compute_key_via_dll(seed, 0x01)
        runner.end_test(TestStatus.PASS, detail=f"密钥: {format_hex(computed_key)}")
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))
        return False

    # --- 发送密钥 27 02 ---
    runner.begin_test("发送安全密钥", "SecurityAccess SendKey 27 02")
    try:
        response = client.send_key(0x02, computed_key)
        if response and response.positive:
            runner.end_test(TestStatus.PASS, detail="安全解锁成功")
            return True
        else:
            runner.end_test(TestStatus.FAIL, error_msg="发送密钥响应非正响应")
            return False
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))
        return False


def _test_session_switch_expect_nrc22(client, runner, TestStatus, NegativeResponseException, label):
    """
    发送 10 02 和 10 82，期望 NRC 0x22 (conditionsNotCorrect)

    Args:
        label: 测试标签前缀
    """
    # --- 发送 10 02，期望 7F 10 22 ---
    runner.begin_test(
        f"{label} - 发送 10 02 切换编程会话",
        "DiagnosticSessionControl 0x02，期望 NRC 0x22"
    )
    try:
        response = client.change_session(0x02)
        # 收到正响应 -> 不符合预期
        runner.end_test(TestStatus.FAIL, error_msg="预期 NRC 0x22，但收到正响应")
    except NegativeResponseException as e:
        nrc = e.response.code
        if nrc == 0x22:
            runner.end_test(TestStatus.PASS, detail=f"收到预期 NRC: 0x{nrc:02X} (conditionsNotCorrect)")
        else:
            runner.end_test(TestStatus.FAIL, error_msg=f"预期 NRC 0x22，实际 NRC: 0x{nrc:02X}")
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))

    # --- 发送 10 82，期望 7F 10 22 ---
    runner.begin_test(
        f"{label} - 发送 10 82 切换编程会话(抑制正响应)",
        "DiagnosticSessionControl 0x82，期望 NRC 0x22"
    )
    try:
        # 10 82 = 编程会话 + suppressPositiveResponse，使用原始发送
        client.connection.send(bytes([0x10, 0x82]))
        response = client.connection.wait_frame(timeout=5)
        if response and len(response) >= 3 and response[0] == 0x7F and response[1] == 0x10:
            nrc = response[2]
            if nrc == 0x22:
                runner.end_test(TestStatus.PASS, detail=f"收到预期 NRC: 0x{nrc:02X} (conditionsNotCorrect)")
            else:
                runner.end_test(TestStatus.FAIL, error_msg=f"预期 NRC 0x22，实际 NRC: 0x{nrc:02X}")
        elif response and len(response) >= 1 and response[0] == 0x50:
            runner.end_test(TestStatus.FAIL, error_msg="预期 NRC 0x22，但收到正响应")
        elif response is None:
            # 10 82 带抑制位，否定响应仍应返回；无响应可能也算通过（抑制成功但被拒绝）
            runner.end_test(TestStatus.FAIL, error_msg="未收到任何响应")
        else:
            runner.end_test(TestStatus.FAIL, error_msg=f"未预期的响应: {format_hex(response)}")
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))


def _test_session_switch_expect_nrc_multiple(client, runner, TestStatus, NegativeResponseException, label):
    """
    在默认会话下发送 10 02 和 10 82，期望 NRC 0x22 / 0x7E / 0x33

    Args:
        label: 测试标签前缀
    """
    expected_nrcs = {0x22, 0x7E, 0x33}
    expected_desc = "NRC 0x22/0x7E/0x33"

    # --- 发送 10 02 ---
    runner.begin_test(
        f"{label} - 默认会话发送 10 02",
        f"DiagnosticSessionControl 0x02，期望 {expected_desc}"
    )
    try:
        response = client.change_session(0x02)
        runner.end_test(TestStatus.FAIL, error_msg=f"预期 {expected_desc}，但收到正响应")
    except NegativeResponseException as e:
        nrc = e.response.code
        if nrc in expected_nrcs:
            runner.end_test(TestStatus.PASS, detail=f"收到预期 NRC: 0x{nrc:02X}")
        else:
            runner.end_test(TestStatus.FAIL, error_msg=f"预期 {expected_desc}，实际 NRC: 0x{nrc:02X}")
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))

    # --- 发送 10 82 ---
    runner.begin_test(
        f"{label} - 默认会话发送 10 82",
        f"DiagnosticSessionControl 0x82，期望 {expected_desc}"
    )
    try:
        client.connection.send(bytes([0x10, 0x82]))
        response = client.connection.wait_frame(timeout=5)
        if response and len(response) >= 3 and response[0] == 0x7F and response[1] == 0x10:
            nrc = response[2]
            if nrc in expected_nrcs:
                runner.end_test(TestStatus.PASS, detail=f"收到预期 NRC: 0x{nrc:02X}")
            else:
                runner.end_test(TestStatus.FAIL, error_msg=f"预期 {expected_desc}，实际 NRC: 0x{nrc:02X}")
        elif response and len(response) >= 1 and response[0] == 0x50:
            runner.end_test(TestStatus.FAIL, error_msg=f"预期 {expected_desc}，但收到正响应")
        elif response is None:
            runner.end_test(TestStatus.FAIL, error_msg="未收到任何响应")
        else:
            runner.end_test(TestStatus.FAIL, error_msg=f"未预期的响应: {format_hex(response)}")
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))


def run_tests(client, runner):
    """
    测试 ECU 在不同前置条件下，扩展会话中安全解锁后切换编程会话的 NRC 响应

    Args:
        client: DiagnosticClient 实例
        runner: TestRunner 实例
    """
    from test_runner import TestStatus
    from udsoncan import NegativeResponseException

    runner.result.test_title = "CG3388 会话控制 NRC 测试"

    runner.result.test_description = (
        "验证 ECU 在扩展会话下完成安全解锁后，切换编程会话（10 02 / 10 82）时返回正确的 NRC。\n"
        "三组前置条件分别为：\n"
        "  前置条件一：power mode=OFF，关闭DTC，打开正常通信\n"
        "  前置条件二：power mode=OFF，打开DTC，关闭正常通信\n"
        "  前置条件三：power mode!=OFF（Run），打开DTC，关闭正常通信\n"
        "每组前置条件下在扩展会话中解锁后发送 10 02 / 10 82，期望 NRC 0x22。\n"
        "前置条件三额外回到默认会话后再发送 10 02 / 10 82，期望 NRC 0x22/0x7E/0x33。"
    )

    runner.result.preconditions = [
        "ECU 处于默认会话模式，通信正常",
        "CAN 通道已正确配置并连接",
        "安全访问 DLL 已正确配置（DIAG_SEEDKEY_DLL 环境变量）",
        "DBC 文件已配置（DBC_FILE_PATH 环境变量）",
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
    
       # ================================================================
    # 首先发送网络管理报文
    # ================================================================
    runner.add_test_case(
        name="==========  ==========",
        description="power mode=OFF，关闭DTC，打开正常通信",
        status=TestStatus.PASS, detail=""
    )

    # 持续发送网管报文
    runner.begin_test("启动 0x638 报文")
    try:
        client.start_cyclic_message(0x638, cycle_ms=1000)
        time.sleep(1)
        runner.end_test(TestStatus.PASS, detail="WCM唤醒")
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))
        return

    # ================================================================
    # 前置条件一：power mode=OFF，关闭DTC，打开正常通信
    # ================================================================
    runner.add_test_case(
        name="========== 前置条件一 ==========",
        description="power mode=OFF，关闭DTC，打开正常通信",
        status=TestStatus.PASS, detail=""
    )

    # 设置 power mode = OFF (ISysPwrMd=0)
    runner.begin_test("设置 Power Mode = OFF", "启动 0x111 报文，ISysPwrMd=0")
    try:
        client.start_cyclic_message(0x111, cycle_ms=30, signals={'ISysPwrMd': 0})
        time.sleep(1)
        runner.end_test(TestStatus.PASS, detail="ISysPwrMd=0 (OFF)")
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))
        return

    # 进入扩展会话
    runner.begin_test("进入扩展会话", "DiagnosticSessionControl 0x03")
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

    # 启动 TesterPresent 保活 (3E 80, 每 2s)
    runner.begin_test("启动 TesterPresent 保活", "3E 80，每 2s 发送一次")
    try:
        runner.start_tester_present(interval=2.0)
        runner.end_test(TestStatus.PASS, detail="TesterPresent 保活已启动")
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))

    # 关闭 DTC (85 02)
    runner.begin_test("关闭 DTC", "ControlDTCSetting 0x02 (功能寻址)")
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

    # 打开正常通信 (28 00 01)
    runner.begin_test("打开正常通信", "CommunicationControl 0x00 0x01 (功能寻址)")
    try:
        response = client.communication_control_functional(0x00, 0x01)
        if response and response[0] == 0x68:
            runner.end_test(TestStatus.PASS, detail=f"响应: {format_hex(response)}")
        elif response:
            runner.end_test(TestStatus.FAIL, error_msg=f"意外响应: {format_hex(response)}")
        else:
            runner.end_test(TestStatus.FAIL, error_msg="未收到响应")
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))

    # 安全解锁 27 01 / 27 02
    if not _security_unlock(client, runner, TestStatus):
        runner.stop_tester_present()
        return

    # 发送 10 02 / 10 82，期望 NRC 0x22
    _test_session_switch_expect_nrc22(client, runner, TestStatus, NegativeResponseException, "前置条件一")

    

    # ================================================================
    # 前置条件二：power mode=OFF，打开DTC，关闭正常通信
    # （保持扩展会话，不回到默认会话）
    # ================================================================
    runner.add_test_case(
        name="========== 前置条件二 ==========",
        description="power mode=OFF，打开DTC，关闭正常通信",
        status=TestStatus.PASS, detail=""
    )

    # power mode 保持 OFF
    runner.begin_test("确认 Power Mode = OFF", "ISysPwrMd=0 维持")
    try:
        client.update_signal(0x111, 'ISysPwrMd', 0)
        runner.end_test(TestStatus.PASS, detail="ISysPwrMd=0 (OFF)")
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))

        runner.begin_test("回到默认会话", "DiagnosticSessionControl 0x01")
    try:
        response = client.change_session(0x01)
        if response and response.positive:
            runner.end_test(TestStatus.PASS, detail="已切换到默认会话")
        else:
            runner.end_test(TestStatus.FAIL, error_msg="切换默认会话失败")
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))
    
    time.sleep(1)

  # 进入扩展会话
    runner.begin_test("进入扩展会话", "DiagnosticSessionControl 0x03")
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

    # 启动 TesterPresent 保活 (3E 80, 每 2s)
    runner.begin_test("启动 TesterPresent 保活", "3E 80，每 2s 发送一次")
    try:
        runner.start_tester_present(interval=2.0)
        runner.end_test(TestStatus.PASS, detail="TesterPresent 保活已启动")
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))


    # 打开 DTC (85 01)
    runner.begin_test("打开 DTC", "ControlDTCSetting 0x01 (功能寻址)")
    try:
        response = client.control_dtc_setting_functional(0x01)
        if response and response[0] == 0xC5:
            runner.end_test(TestStatus.PASS, detail=f"响应: {format_hex(response)}")
        elif response:
            runner.end_test(TestStatus.FAIL, error_msg=f"意外响应: {format_hex(response)}")
        else:
            runner.end_test(TestStatus.FAIL, error_msg="未收到响应")
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))

    # 关闭正常通信 (28 03 01)
    runner.begin_test("关闭正常通信", "CommunicationControl 0x03 0x01 (功能寻址)")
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

    # 安全解锁 27 01 / 27 02
    if not _security_unlock(client, runner, TestStatus):
        runner.stop_tester_present()
        return

    # 发送 10 02 / 10 82，期望 NRC 0x22
    _test_session_switch_expect_nrc22(client, runner, TestStatus, NegativeResponseException, "前置条件二")

    # ================================================================
    # 前置条件三：power mode!=OFF (Run)，打开DTC，关闭正常通信
    # （保持扩展会话，不回到默认会话）
    # ================================================================
    runner.add_test_case(
        name="========== 前置条件三 ==========",
        description="power mode!=OFF (Run)，打开DTC，关闭正常通信",
        status=TestStatus.PASS, detail=""
    )

    # 设置 power mode = Run (ISysPwrMd=2)
    runner.begin_test("设置 Power Mode = Run", "ISysPwrMd=2")
    try:
        client.update_signal(0x111, 'ISysPwrMd', 2)
        time.sleep(1)
        runner.end_test(TestStatus.PASS, detail="ISysPwrMd=2 (Run)")
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))

    runner.begin_test("回到默认会话", "DiagnosticSessionControl 0x01")
    try:
        response = client.change_session(0x01)
        if response and response.positive:
            runner.end_test(TestStatus.PASS, detail="已切换到默认会话")
        else:
            runner.end_test(TestStatus.FAIL, error_msg="切换默认会话失败")
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))

    time.sleep(1)
  # 进入扩展会话
    runner.begin_test("进入扩展会话", "DiagnosticSessionControl 0x03")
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

    # 启动 TesterPresent 保活 (3E 80, 每 2s)
    runner.begin_test("启动 TesterPresent 保活", "3E 80，每 2s 发送一次")
    try:
        runner.start_tester_present(interval=2.0)
        runner.end_test(TestStatus.PASS, detail="TesterPresent 保活已启动")
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))


    # 打开 DTC (85 01)
    runner.begin_test("打开 DTC", "ControlDTCSetting 0x01 (功能寻址)")
    try:
        response = client.control_dtc_setting_functional(0x01)
        if response and response[0] == 0xC5:
            runner.end_test(TestStatus.PASS, detail=f"响应: {format_hex(response)}")
        elif response:
            runner.end_test(TestStatus.FAIL, error_msg=f"意外响应: {format_hex(response)}")
        else:
            runner.end_test(TestStatus.FAIL, error_msg="未收到响应")
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))

    # 关闭正常通信 (28 03 01)
    runner.begin_test("关闭正常通信", "CommunicationControl 0x03 0x01 (功能寻址)")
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

    # 安全解锁 27 01 / 27 02
    if not _security_unlock(client, runner, TestStatus):
        runner.stop_tester_present()
        return

    # 发送 10 02 / 10 82，期望 NRC 0x22
    _test_session_switch_expect_nrc22(client, runner, TestStatus, NegativeResponseException, "前置条件三")

    # 回到默认会话
    runner.stop_tester_present()
    runner.begin_test("前置条件三 - 回到默认会话", "DiagnosticSessionControl 0x01")
    try:
        response = client.change_session(0x01)
        if response and response.positive:
            runner.end_test(TestStatus.PASS, detail="已切换到默认会话")
        else:
            runner.end_test(TestStatus.FAIL, error_msg="切换默认会话失败")
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))

    time.sleep(1)

    # 在默认会话下发送 10 02 / 10 82，期望 NRC 0x22/0x7E/0x33
    _test_session_switch_expect_nrc_multiple(client, runner, TestStatus, NegativeResponseException, "前置条件三")

    # ================================================================
    # 清理：停止循环消息
    # ================================================================
    runner.begin_test("清理 - 停止循环消息", "停止所有循环 CAN 消息")
    try:
        client.stop_all_cyclic_messages()
        runner.end_test(TestStatus.PASS, detail="循环消息已停止")
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))
