"""
GB6002 通用引导需求测试脚本 - 擦除指定分区
擦除指定分区，分区编号可通过全局变量配置

用法: python cli.py tests/test_CG3687_GB6002_erase_partition.py -r

分区编号说明:
  0x01 - APP 分区
  0x02 - 标定分区 (Calibration)
"""

import os
import subprocess

# ==================== 分区配置 ====================
# 修改此值以擦除不同分区
# 0x01 = APP, 0x02 = Calibration
PARTITION_ID = 0x02  # 默认擦除 APP 分区

# 分区名称映射
PARTITION_NAMES = {
    0x01: "APP",
    0x02: "标定 (Calibration)",
}
# ================================================


def format_hex(data: bytes) -> str:
    """格式化字节数据为大写十六进制，字节间用空格分隔，如 FF FF"""
    return data.hex(' ').upper()


# 安全访问级别和 DLL 路径
SECURITY_LEVEL = int(os.environ.get("DIAG_SECURITY_LEVEL", "0x01"), 0)
SEEDKEY_DLL_PATH = os.environ.get("DIAG_SEEDKEY_DLL", r"C:\Users\Administrator\Desktop\SecurityDLL.dll")
SEEDKEY_FUNC_NAME = os.environ.get("DIAG_SEEDKEY_FUNC", "GenerateKeyExOpt")
PYTHON32_PATH = os.environ.get("DIAG_PYTHON32", r"C:\Users\Administrator\AppData\Local\Programs\Python\Python311-32\python.exe")

# DBC 文件路径
DBC_FILE_PATH = os.environ.get(
    "DBC_FILE_PATH",
    "database/target_ICB.dbc"
)

# 擦除分区的 Routine ID
ERASE_ROUTINE_ID = int(os.environ.get("ERASE_ROUTINE_ID", "0xFF00"), 0)


def compute_key_via_dll(seed: bytes, security_level: int) -> bytes:
    """通过 seedkey_helper.py 调用 32 位 DLL 计算密钥"""
    helper_path = os.path.join(os.path.dirname(__file__), "..", "seedkey_helper.py")
    helper_path = os.path.normpath(helper_path)

    cmd = [
        PYTHON32_PATH, helper_path,
        SEEDKEY_DLL_PATH,
        seed.hex(),
        str(security_level),
        SEEDKEY_FUNC_NAME,
    ]

    result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
    output = result.stdout.strip()

    if output.startswith("KEY:"):
        return bytes.fromhex(output[4:])

    error = output if output.startswith("ERROR:") else result.stderr.strip()
    raise RuntimeError(f"密钥计算失败: {error}")


def run_tests(client, runner):
    """
    GB6002 擦除指定分区测试入口
    
    测试流程：
    1. 前置步骤（加载 DBC、确认 Boot 模式、进入扩展会话、安全解锁等）
    2. 切换到编程会话
    3. 擦除指定分区
    4. 回到默认会话

    Args:
        client: DiagnosticClient 实例
        runner: TestRunner 实例
    """
    from test_runner import TestStatus
    from udsoncan import NegativeResponseException

    partition_name = PARTITION_NAMES.get(PARTITION_ID, f"未知分区 0x{PARTITION_ID:02X}")

    runner.add_test_case(
        name=f"========== 擦除 {partition_name} 分区 ==========",
        description=f"分区编号: 0x{PARTITION_ID:02X}",
        status=TestStatus.PASS,
        detail=""
    )

    # --- 测试前准备: 加载 DBC 并启动循环消息 ---
    runner.begin_test("加载 DBC 并启动循环消息", "发送 0x638 网管报文和 0x111 报文")
    try:
        import time
        client.load_dbc(DBC_FILE_PATH)
        # 启动 0x111 报文，ISysPwrMd=2 (Run)，周期 30ms
        client.start_cyclic_message(0x111, cycle_ms=30, signals={'ISysPwrMd': 2})
        # 等待 ECU 唤醒
        time.sleep(2)
        runner.end_test(TestStatus.PASS, detail="DBC 已加载，0x638 和 0x111 报文发送中")
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))
        return

    # --- 确认 Boot 模式 ---
    runner.begin_test("确认 Boot 模式", "读取 DID 0xF0F0")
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

    # --- 进入扩展会话（功能寻址） ---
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

    # --- TesterPresent（功能寻址，抱歉正响应） ---
    runner.begin_test("TesterPresent", "发送 3E 80 (功能寻址，抱歉正响应)")
    try:
        client.tester_present_functional()
        runner.end_test(TestStatus.PASS, detail="3E 80 已发送")
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))

    # --- 控制 DTC 设置（功能寻址） ---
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

    # --- 关闭通信（功能寻址） ---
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

    # --- 请求安全种子 ---
    runner.begin_test("请求安全种子", "SecurityAccess RequestSeed level=0x01")
    seed = None
    need_unlock = False
    try:
        response = client.request_seed(SECURITY_LEVEL)
        if response and response.positive:
            seed = response.service_data.seed
            seed_hex = format_hex(seed) if seed else "empty"
            # 检查种子是否为全0（已解锁状态）
            if seed and all(b == 0 for b in seed):
                runner.end_test(TestStatus.PASS, detail=f"ECU 已解锁，种子: {seed_hex}")
                need_unlock = False
            elif seed and len(seed) == 31:
                runner.end_test(TestStatus.PASS, detail=f"ECU 存在 APP，种子: {seed_hex}")
                need_unlock = True
            else:
                runner.end_test(TestStatus.FAIL, error_msg=f"种子长度不符合预期 (期望 31 字节)，实际: {len(seed) if seed else 0} 字节")
                return
        else:
            runner.end_test(TestStatus.FAIL, error_msg="请求种子响应非正响应")
            return
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))
        return

    # --- 如果需要解锁，计算密钥并发送 27 02 ---
    if need_unlock:
        # 计算密钥
        runner.begin_test("计算安全密钥", f"通过 DLL 计算密钥")
        key = None
        try:
            if not SEEDKEY_DLL_PATH:
                runner.end_test(TestStatus.SKIP,
                                detail="未配置 DIAG_SEEDKEY_DLL 环境变量，跳过密钥计算")
                return

            key = compute_key_via_dll(seed, SECURITY_LEVEL)
            runner.end_test(TestStatus.PASS, detail=f"密钥: {format_hex(key)}")
        except Exception as e:
            runner.end_test(TestStatus.ERROR, error_msg=str(e))
            return

        # 发送密钥 (27 02)
        send_level = SECURITY_LEVEL + 1  # 0x01 + 1 = 0x02
        runner.begin_test("发送安全密钥", f"SecurityAccess SendKey level=0x{send_level:02X}")
        try:
            response = client.send_key(send_level, key)
            if response and response.positive:
                runner.end_test(TestStatus.PASS, detail="安全解锁成功")
            else:
                runner.end_test(TestStatus.FAIL, error_msg="发送密钥响应非正响应")
                return
        except Exception as e:
            runner.end_test(TestStatus.ERROR, error_msg=str(e))
            return

    # --- 切换到编程会话 ---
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

    # --- 编程会话中请求种子确认解锁状态 ---
    runner.begin_test("编程会话安全种子", "SecurityAccess RequestSeed level=0x01 (编程会话)")
    try:
        response = client.request_seed(0x01)
        if response and response.positive:
            seed = response.service_data.seed
            seed_hex = format_hex(seed) if seed else "empty"
            if seed and all(b == 0 for b in seed):
                runner.end_test(TestStatus.PASS, detail=f"编程会话已解锁，种子: {seed_hex}")
            else:
                runner.end_test(TestStatus.FAIL, 
                              error_msg=f"编程会话未解锁，需要发送密钥。种子: {seed_hex}")
                return
        else:
            runner.end_test(TestStatus.FAIL, error_msg="请求种子响应非正响应")
            return
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))
        return

    # ========== 擦除分区 ==========
    runner.begin_test(f"擦除 {partition_name} 分区", f"RoutineControl 31 01 FF 00 {PARTITION_ID:02X}")
    try:
        response = client.start_routine(ERASE_ROUTINE_ID, data=bytes([PARTITION_ID]))
        if response and response.positive:
            runner.end_test(TestStatus.PASS, detail=f"{partition_name} 分区擦除成功")
        else:
            runner.end_test(TestStatus.FAIL, error_msg=f"擦除 {partition_name} 分区失败")
            return
    except NegativeResponseException as e:
        nrc = e.response.code
        runner.end_test(TestStatus.FAIL, error_msg=f"擦除失败，NRC: 7F 31 {nrc:02X}")
        return
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))
        return

    # ========== 回到默认会话 ==========
    runner.begin_test("回到默认会话", "DiagnosticSessionControl 0x01")
    try:
        response = client.change_session(0x01)
        if response and response.positive:
            runner.end_test(TestStatus.PASS, detail="已切换到默认会话 0x01")
        else:
            runner.end_test(TestStatus.FAIL, error_msg="切换默认会话失败")
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))

    runner.add_test_case(
        name="========== 擦除完成 ==========",
        description=f"{partition_name} 分区擦除完成",
        status=TestStatus.PASS,
        detail=f"分区 0x{PARTITION_ID:02X} 擦除成功，已回到默认会话"
    )
