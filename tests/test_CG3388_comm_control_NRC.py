"""
CG3388 通信控制 NRC 测试脚本
测试 ECU 在扩展会话下，通信控制（$28）服务在不同条件下的 NRC 响应

客户端使用 autosdk.diag.uds.UdsClient（DiagResult 返回模型），
通过 conftest.py 中的 client fixture 注入。

用法:
  pytest tests/fanya_test_cases/test_CG3388_comm_control_NRC.py -v
"""

import os
import sys
import time
from pathlib import Path

sys.path.insert(0, os.path.dirname(__file__))

import can
import cantools

# ──── DBC 加载（用于信号编码） ────────────────────────────────────────────
_SDK_ROOT = Path(__file__).resolve().parents[2]
# DBC 文件路径
DBC_FILE_PATH = os.environ.get(
    "DBC_FILE_PATH",
    "database/target_ICB.dbc"
)
_dbc = cantools.database.load_file(str(DBC_FILE_PATH))
_MSG_0x111 = _dbc.get_message_by_frame_id(0x111)

# 功能寻址 ID（29-bit，来自 oem_fanya.yaml）
FUNC_TX_ID = int(os.environ.get("CB_FUNC_TX_ID", "0x10DBFEF1"), 0)


def format_hex(data: bytes) -> str:
    """格式化字节数据为大写十六进制，字节间用空格分隔"""
    return data.hex(' ').upper()


def _encode_0x111(signals: dict) -> bytes:
    """用 DBC 编码 0x111 报文（ISysPwrMd 等）"""
    return _MSG_0x111.encode(signals, strict=False)


def _send_functional_raw(bus, raw_request: bytes, timeout: float = 2.0):
    """通过功能寻址 CAN ID 发送原始 UDS 请求并接收响应

    功能寻址使用独立 CAN ID（0x10DBFEF1），直接在总线上收发单帧。

    Returns:
        bytes | None: 原始响应字节，超时返回 None
    """
    msg = can.Message(
        arbitration_id=FUNC_TX_ID,
        data=raw_request + b'\x00' * (8 - len(raw_request)),
        is_extended_id=True,
        is_fd=True,
    )
    bus.send(msg)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        rx = bus.recv(timeout=max(0.01, deadline - time.monotonic()))
        if rx is None:
            continue
        # 过滤：仅接收物理响应（ECU→工具 0x14DAF1BE）
        if rx.arbitration_id == 0x14DAF1BE and len(rx.data) >= 1:
            # 去除 ISO-TP 单帧头 (PCI byte)
            pci = rx.data[0]
            if (pci & 0xF0) == 0x00:  # 单帧
                length = pci & 0x0F
                return bytes(rx.data[1:1 + length])
            # 非单帧直接返回完整 data
            return bytes(rx.data)
    return None


def _check_nrc(result, expected_nrc, runner, TestStatus):
    """统一检查 DiagResult 是否为预期 NRC"""
    if not result.positive and result.nrc == expected_nrc:
        runner.end_test(
            TestStatus.PASS,
            detail=f"收到预期 NRC: 0x{result.nrc:02X} (conditionsNotCorrect)",
        )
    elif result.positive:
        runner.end_test(TestStatus.FAIL, error_msg=f"预期 NRC 0x{expected_nrc:02X}，但收到正响应")
    elif result.nrc == 0 and not result.positive:
        runner.end_test(
            TestStatus.FAIL,
            error_msg=f"预期 NRC 0x{expected_nrc:02X}，但未收到响应或发生错误: {result.details}",
        )
    else:
        runner.end_test(
            TestStatus.FAIL,
            error_msg=f"预期 NRC 0x{expected_nrc:02X}，实际 NRC: 0x{result.nrc:02X}",
        )


def _check_nrc_raw(response, expected_nrc, expected_sid, runner, TestStatus):
    """统一检查原始字节响应是否为预期 NRC"""
    if response and len(response) >= 3 and response[0] == 0x7F and response[1] == expected_sid:
        nrc = response[2]
        if nrc == expected_nrc:
            runner.end_test(TestStatus.PASS, detail=f"收到预期 NRC: 0x{nrc:02X} (conditionsNotCorrect)")
        else:
            runner.end_test(TestStatus.FAIL, error_msg=f"预期 NRC 0x{expected_nrc:02X}，实际 NRC: 0x{nrc:02X}")
    elif response and response[0] == (expected_sid + 0x40):
        runner.end_test(TestStatus.FAIL, error_msg=f"预期 NRC 0x{expected_nrc:02X}，但收到正响应")
    elif response is None:
        runner.end_test(TestStatus.FAIL, error_msg="未收到任何响应")
    else:
        runner.end_test(TestStatus.FAIL, error_msg=f"未预期的响应: {format_hex(response)}")


def run_tests(client, runner):
    """
    测试 ECU 在扩展会话下，通信控制（$28）服务在不同条件下的 NRC 响应

    Args:
        client: autosdk.diag.uds.UdsClient 实例（物理寻址）
        runner: TestRunner 实例
    """
    bus = client.bus
    from test_runner import TestStatus

    runner.result.test_title = "CG3388 通信控制 NRC 测试"

    runner.result.test_description = (
        "验证 ECU 在扩展会话下，通信控制（$28）服务返回正确的 NRC。\n"
        "测试步骤：\n"
        "  1. 物理寻址进入扩展会话\n"
        "  2. 功能寻址发送 28 00 01（enableRxAndTx），期望 NRC 0x22\n"
        "  3. 物理寻址发送 28 03 01（disableRxAndTx），期望 NRC 0x22\n"
        "  4. 将 power mode 置为非 OFF\n"
        "  5. 物理寻址发送 28 03 01，期望 NRC 0x22\n"
        "  6. 发送 28 83 01（抑制正响应），期望 NRC 0x22\n"
        "  7. 将 power mode 置为 OFF\n"
        "  8. 发送 28 00 01，期望 NRC 0x22"
    )

    runner.result.preconditions = [
        "ECU 处于默认会话模式，通信正常",
        "CAN 通道已正确配置并连接",
        "ECU 供电正常",
    ]

    cyclic_task = None  # python-can 周期发送任务

    # ================================================
    # 设置 power mode = OFF (ISysPwrMd=0)
    # ================================================
    # runner.begin_test("设置 Power Mode = OFF", "启动 0x111 报文，ISysPwrMd=0")
    # try:
    #     data = _encode_0x111({'ISysPwrMd': 0})
    #     msg = can.Message(arbitration_id=0x111, data=data, is_fd=True)
    #     cyclic_task = bus.send_periodic(msg, period=0.03)
    #     time.sleep(1)
    #     runner.end_test(TestStatus.PASS, detail="ISysPwrMd=0 (OFF)")
    # except Exception as e:
    #     runner.end_test(TestStatus.ERROR, error_msg=str(e))
    #     return

    # ================================================
    # 步骤1：物理寻址进入扩展会话
    # ================================================
    runner.begin_test("物理寻址进入扩展会话", "DiagnosticSessionControl 0x03")
    try:
        result = client.change_session(0x03)
        if result.positive:
            runner.end_test(TestStatus.PASS, detail="已切换到扩展会话")
        else:
            runner.end_test(TestStatus.FAIL, error_msg=f"切换扩展会话失败 (NRC=0x{result.nrc:02X})")
            return
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))
        return

    # ================================================
    # 步骤2：功能寻址发送 28 00 01，期望 NRC 0x22
    # ================================================
    runner.begin_test(
        "功能寻址发送 28 00 01",
        "CommunicationControl enableRxAndTx (功能寻址)，期望 NRC 0x22"
    )
    try:
        response = _send_functional_raw(bus, bytes([0x28, 0x00, 0x01]))
        _check_nrc_raw(response, 0x22, 0x28, runner, TestStatus)
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))

    # ================================================
    # 步骤3：物理寻址发送 28 03 01，期望 NRC 0x22
    # ================================================
    runner.begin_test(
        "物理寻址发送 28 03 01",
        "CommunicationControl disableRxAndTx (物理寻址)，期望 NRC 0x22"
    )
    try:
        result = client.communication_control(0x03, 0x01)
        _check_nrc(result, 0x22, runner, TestStatus)
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))

    # ================================================
    # 步骤4：将 power mode 置为非 OFF (ISysPwrMd=2, Run)
    # ================================================
    runner.begin_test("设置 Power Mode = Run", "ISysPwrMd=2")
    try:
        if cyclic_task is not None:
            cyclic_task.stop()
        data = _encode_0x111({'ISysPwrMd': 2})
        msg = can.Message(arbitration_id=0x111, data=data, is_fd=True)
        cyclic_task = bus.send_periodic(msg, period=0.03)
        time.sleep(1)
        runner.end_test(TestStatus.PASS, detail="ISysPwrMd=2 (Run)")
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))

    # ================================================
    # 步骤5：物理寻址发送 28 03 01，期望 NRC 0x22
    # ================================================
    runner.begin_test(
        "Power Mode 非 OFF - 物理寻址发送 28 03 01",
        "CommunicationControl disableRxAndTx (物理寻址)，期望 NRC 0x22"
    )
    try:
        result = client.communication_control(0x03, 0x01)
        _check_nrc(result, 0x22, runner, TestStatus)
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))

    # ================================================
    # 步骤6：发送 28 83 01（抑制正响应），期望 NRC 0x22
    # ================================================
    runner.begin_test(
        "发送 28 83 01（抑制正响应位）",
        "CommunicationControl 0x83 0x01，期望 NRC 0x22"
    )
    try:
        result = client.communicate_(bytes([0x28, 0x83, 0x01]), "CommCtrl_Suppress")
        if not result.positive and result.nrc == 0x22:
            runner.end_test(TestStatus.PASS, detail=f"收到预期 NRC: 0x{result.nrc:02X} (conditionsNotCorrect)")
        elif result.positive:
            runner.end_test(TestStatus.FAIL, error_msg="预期 NRC 0x22，但收到正响应")
        elif result.nrc == 0:
            runner.end_test(TestStatus.FAIL, error_msg=f"未收到响应或超时: {result.details}")
        else:
            runner.end_test(TestStatus.FAIL, error_msg=f"预期 NRC 0x22，实际 NRC: 0x{result.nrc:02X}")
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))

    # ================================================
    # 步骤7：将 power mode 置为 OFF (ISysPwrMd=0)
    # ================================================
    # runner.begin_test("设置 Power Mode = OFF", "ISysPwrMd=0")
    # try:
    #     if cyclic_task is not None:
    #         cyclic_task.stop()
    #     data = _encode_0x111({'ISysPwrMd': 0})
    #     msg = can.Message(arbitration_id=0x111, data=data, is_fd=True)
    #     cyclic_task = bus.send_periodic(msg, period=0.03)
    #     time.sleep(1)
    #     runner.end_test(TestStatus.PASS, detail="ISysPwrMd=0 (OFF)")
    # except Exception as e:
    #     runner.end_test(TestStatus.ERROR, error_msg=str(e))

    # ================================================
    # 步骤8：发送 28 00 01，期望 NRC 0x22
    # ================================================
    runner.begin_test(
        "Power Mode OFF - 物理寻址发送 28 00 01",
        "CommunicationControl enableRxAndTx (物理寻址)，期望 NRC 0x22"
    )
    try:
        result = client.communication_control(0x00, 0x01)
        _check_nrc(result, 0x22, runner, TestStatus)
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))

    # ================================================
    # 清理
    # ================================================
    runner.begin_test("清理 - 停止循环消息", "停止所有循环 CAN 消息")
    try:
        if cyclic_task is not None:
            cyclic_task.stop()
        runner.end_test(TestStatus.PASS, detail="循环消息已停止")
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))


# ── pytest 入口 ─────────────────────────────────────

def test_CG3388_comm_control_NRC(client, runner, raw_bus):
    """pytest 入口：CG3388 通信控制 NRC 测试

    Args:
        client: autosdk.diag.uds.UdsClient（由 conftest.py 提供）
        runner: TestRunner（由 conftest.py 提供）
        raw_bus: (bus, notifier) 元组（由 conftest.py 提供）
    """
    bus, _notifier = raw_bus
    run_tests(client, runner)
    print("\n" + runner.summary())
    assert runner.all_passed, (
        f"测试未全部通过: {runner.passed}/{runner.total} passed, "
        f"{runner.failed} failed, {runner.errors} errors"
    )
