"""
GB6002 通用引导需求测试脚本 - 无 APP 时请求下载标定数据失败验证
测试 ECU 在擦除 APP 分区后直接请求下载标定数据，期望返回 NRC 7F 34 xx，然后执行重试策略

用法: python cli.py tests/test_CG3687_GB6002_flash_cali_no_app.py -r
"""

import os
import subprocess
from typing import List, Tuple


def format_hex(data: bytes) -> str:
    """格式化字节数据为大写十六进制，字节间用空格分隔，如 FF FF"""
    return data.hex(' ').upper()


# 安全访问级别和 DLL 路径
SECURITY_LEVEL = int(os.environ.get("DIAG_SECURITY_LEVEL", "0x01"), 0)
SEEDKEY_DLL_PATH = os.environ.get("DIAG_SEEDKEY_DLL", r"C:\Users\Administrator\Desktop\SecurityDLL.dll")
SEEDKEY_FUNC_NAME = os.environ.get("DIAG_SEEDKEY_FUNC", "GenerateKeyExOpt")
PYTHON32_PATH = os.environ.get("DIAG_PYTHON32", r"C:\Users\Administrator\AppData\Local\Programs\Python\Python311-32\python.exe")

# APP 文件路径（可通过环境变量配置）
APP_FILE_PATH = os.environ.get(
    "APP_FILE_PATH",
    "mot_files/DemoAppl_sign.mot"
)

# 标定文件路径（可通过环境变量配置）
CAL_FILE_PATH = os.environ.get(
    "CAL_FILE_PATH",
    "mot_files/cal1_sign.mot"
)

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


def parse_mot_file(file_path: str) -> List[Tuple[int, bytes]]:
    """
    解析 Motorola S-Record (MOT) 文件

    Args:
        file_path: MOT 文件路径

    Returns:
        列表，每个元素为 (地址, 数据) 元组
    """
    records = []

    with open(file_path, 'r') as f:
        for line in f:
            line = line.strip()
            if not line or not line.startswith('S'):
                continue

            record_type = line[1]
            if record_type not in ('1', '2', '3'):
                continue

            addr_len = {'1': 2, '2': 3, '3': 4}[record_type]
            byte_count = int(line[2:4], 16)
            addr_start = 4
            addr_end = addr_start + addr_len * 2
            address = int(line[addr_start:addr_end], 16)
            data_start = addr_end
            data_end = 4 + (byte_count - 1) * 2
            data_hex = line[data_start:data_end]

            if data_hex:
                data = bytes.fromhex(data_hex)
                records.append((address, data))

    return records


def print_progress_bar(current: int, total: int, partition_name: str, bar_length: int = 40):
    """打印刷写进度条"""
    import sys
    percent = current / total
    filled_length = int(bar_length * percent)
    bar = '█' * filled_length + '░' * (bar_length - filled_length)
    sys.stdout.write(f'\r刷写 {partition_name}: [{bar}] {percent*100:5.1f}% ({current}/{total})')
    sys.stdout.flush()
    if current == total:
        print()  # 完成后换行


def merge_records(records: List[Tuple[int, bytes]]) -> List[Tuple[int, bytes]]:
    """合并连续的数据记录"""
    if not records:
        return []

    sorted_records = sorted(records, key=lambda x: x[0])
    merged = []
    current_addr, current_data = sorted_records[0]
    current_data = bytearray(current_data)

    for addr, data in sorted_records[1:]:
        expected_next = current_addr + len(current_data)
        if addr == expected_next:
            current_data.extend(data)
        else:
            merged.append((current_addr, bytes(current_data)))
            current_addr = addr
            current_data = bytearray(data)

    merged.append((current_addr, bytes(current_data)))
    return merged


def flash_data(client, runner, file_path: str, partition_id: int, partition_name: str):
    """
    通用刷写函数

    Args:
        client: DiagnosticClient 实例
        runner: TestRunner 实例
        file_path: MOT 文件路径
        partition_id: 分区编号 (01=APP, 02=CAL)
        partition_name: 分区名称（用于日志）

    Returns:
        bool: 刷写是否成功
    """
    from test_runner import TestStatus

    # 擦除分区
    runner.begin_test(f"擦除{partition_name}分区", f"RoutineControl 31 01 FF 00 {partition_id:02X}")
    try:
        response = client.start_routine(ERASE_ROUTINE_ID, data=bytes([partition_id]))
        if response and response.positive:
            runner.end_test(TestStatus.PASS, detail=f"{partition_name}分区擦除成功")
        else:
            runner.end_test(TestStatus.FAIL, error_msg=f"擦除{partition_name}分区失败")
            return False
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))
        return False

    # 解析 MOT 文件
    runner.begin_test(f"请求下载{partition_name}", f"解析 MOT 文件并发送 RequestDownload")
    try:
        if not os.path.exists(file_path):
            runner.end_test(TestStatus.ERROR, error_msg=f"{partition_name}文件不存在: {file_path}")
            return False

        records = parse_mot_file(file_path)
        merged_records = merge_records(records)

        if not merged_records:
            runner.end_test(TestStatus.ERROR, error_msg="MOT 文件解析失败或无数据")
            return False

        total_size = sum(len(data) for _, data in merged_records)
        start_address = merged_records[0][0]

        response = client.request_download(start_address, total_size)
        if response and response.positive:
            max_block = response.service_data.max_length
            runner.end_test(TestStatus.PASS,
                          detail=f"下载请求成功，地址: 0x{start_address:08X}, "
                                 f"大小: {total_size} 字节, 最大块: {max_block}")
        else:
            runner.end_test(TestStatus.FAIL, error_msg="请求下载响应非正响应")
            return False
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))
        return False

    # 传输数据
    runner.begin_test(f"传输{partition_name}数据", "TransferData 发送所有数据块")
    try:
        max_block_length = response.service_data.max_length - 2
        block_seq = 1

        # 计算总数据块数
        total_blocks = sum(
            (len(data) + max_block_length - 1) // max_block_length
            for _, data in merged_records
        )
        current_block = 0

        for addr, data in merged_records:
            offset = 0
            while offset < len(data):
                chunk = data[offset:offset + max_block_length]
                transfer_response = client.transfer_data(block_seq, chunk)
                if not (transfer_response and transfer_response.positive):
                    print()  # 换行以避免进度条被覆盖
                    runner.end_test(TestStatus.FAIL,
                                  error_msg=f"数据块 {block_seq} 传输失败")
                    return False
                block_seq = (block_seq % 255) + 1
                offset += max_block_length
                current_block += 1
                print_progress_bar(current_block, total_blocks, partition_name)

        runner.end_test(TestStatus.PASS,
                      detail=f"所有{partition_name}数据传输完成，共 {block_seq - 1} 个数据块")
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))
        return False

    # 请求传输退出
    runner.begin_test(f"请求传输退出({partition_name})", "RequestTransferExit")
    try:
        response = client.request_transfer_exit()
        if response and response.positive:
            runner.end_test(TestStatus.PASS, detail="传输退出成功")
        else:
            runner.end_test(TestStatus.FAIL, error_msg="传输退出失败")
            return False
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))
        return False

    # 读取 Programming Error Code
    runner.begin_test(f"读取 Programming Error Code ({partition_name})", "读取 DID 0xF0F1")
    try:
        data = client.read_data_by_id_raw(0xF0F1)
        if data is not None:
            expected = bytes([0x00, 0x00])
            if data == expected:
                runner.end_test(TestStatus.PASS, detail=f"Programming Error Code: {format_hex(data)} (符合预期)")
            else:
                runner.end_test(TestStatus.FAIL,
                              error_msg=f"Programming Error Code 不符合预期，"
                                        f"期望: 0000, 实际: {format_hex(data)}")
                return False
        else:
            runner.end_test(TestStatus.FAIL, error_msg="读取 F0F1 返回空数据")
            return False
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))
        return False

    return True


def flash_calibration_expect_fail(client, runner, file_path: str):
    """
    请求下载标定数据，期望失败（返回 7F 34 xx）

    Args:
        client: DiagnosticClient 实例
        runner: TestRunner 实例
        file_path: MOT 文件路径

    Returns:
        bool: 如果收到预期的 NRC 则返回 True
    """
    from test_runner import TestStatus
    from udsoncan import NegativeResponseException

    # 解析 MOT 文件并请求下载（期望失败）
    runner.begin_test("请求下载标定数据（期望 NRC 7F 34 xx）", "解析 MOT 文件并发送 RequestDownload，期望失败")
    try:
        if not os.path.exists(file_path):
            runner.end_test(TestStatus.ERROR, error_msg=f"标定文件不存在: {file_path}")
            return False

        records = parse_mot_file(file_path)
        merged_records = merge_records(records)

        if not merged_records:
            runner.end_test(TestStatus.ERROR, error_msg="MOT 文件解析失败或无数据")
            return False

        total_size = sum(len(data) for _, data in merged_records)
        start_address = merged_records[0][0]

        try:
            response = client.request_download(start_address, total_size)
            if response and response.positive:
                # 收到正响应，说明测试失败
                runner.end_test(TestStatus.FAIL,
                              error_msg=f"预期请求下载失败返回 NRC，但收到正响应，"
                                        f"地址: 0x{start_address:08X}, 大小: {total_size} 字节")
                return False
            else:
                # 收到非正响应但不是异常
                runner.end_test(TestStatus.PASS,
                              detail=f"请求下载失败（符合预期）")
                return True
        except NegativeResponseException as e:
            nrc = e.response.code
            runner.end_test(TestStatus.PASS,
                          detail=f"收到预期 NRC: 7F 34 {nrc:02X}")
            return True
        except Exception as e:
            error_str = str(e)
            if "7F 34" in error_str or "7f 34" in error_str.lower():
                runner.end_test(TestStatus.PASS,
                              detail=f"收到预期 NRC: {error_str}")
                return True
            raise

    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))
        return False


def run_tests(client, runner):
    """
    GB6002 无 APP 时请求下载标定数据测试入口
    
    测试流程：
    1. 前置步骤（与其他测试相同）
    2. 擦除 APP 分区
    3. 请求下载标定数据（期望失败，返回 7F 34 xx）
    4. 重试策略：依次刷写 APP 和标定数据

    Args:
        client: DiagnosticClient 实例
        runner: TestRunner 实例
    """
    from test_runner import TestStatus
    from udsoncan import NegativeResponseException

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

    # ========== 擦除 APP 分区 ==========
    runner.add_test_case(
        name="========== 擦除 APP 分区后刷写标定数据测试 ==========",
        description="擦除 APP 分区，然后尝试刷写标定数据，期望返回 NRC",
        status=TestStatus.PASS,
        detail=""
    )

    # 擦除 APP 分区
    runner.begin_test("擦除 APP 分区", "RoutineControl 31 01 FF 00 01")
    try:
        response = client.start_routine(ERASE_ROUTINE_ID, data=bytes([0x01]))
        if response and response.positive:
            runner.end_test(TestStatus.PASS, detail="APP 分区擦除成功")
        else:
            runner.end_test(TestStatus.FAIL, error_msg="擦除 APP 分区失败")
            return
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))
        return

    # ========== 尝试刷写标定数据（期望失败） ==========
    runner.add_test_case(
        name="========== 尝试请求下载标定数据（期望失败） ==========",
        description="在无 APP 的情况下请求下载标定数据，期望返回 7F 34 xx",
        status=TestStatus.PASS,
        detail=""
    )

    if not flash_calibration_expect_fail(client, runner, CAL_FILE_PATH):
        runner.add_test_case(
            name="请求下载标定数据失败验证",
            description="期望收到 NRC 但测试未通过",
            status=TestStatus.FAIL,
            detail="未能验证请求下载标定数据失败的 NRC"
        )
        return

    # ========== 重试策略：依次刷写 APP 和标定数据 ==========
    runner.add_test_case(
        name="========== 执行重试策略 ==========",
        description="依次刷写 APP 和标定数据",
        status=TestStatus.PASS,
        detail=""
    )

    # 刷写 APP
    runner.add_test_case(
        name="---------- 开始刷写 APP ----------",
        description="",
        status=TestStatus.PASS,
        detail=""
    )

    if not flash_data(client, runner, APP_FILE_PATH, 0x01, "APP"):
        return

    # 刷写标定数据
    runner.add_test_case(
        name="---------- 开始刷写标定数据 ----------",
        description="",
        status=TestStatus.PASS,
        detail=""
    )

    if not flash_data(client, runner, CAL_FILE_PATH, 0x02, "标定"):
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
        name="========== 测试完成 ==========",
        description="无 APP 请求下载标定数据失败验证及重试策略测试完成",
        status=TestStatus.PASS,
        detail="验证了无 APP 时请求下载标定数据返回 NRC，重试后 APP 和标定数据刷写成功"
    )
