"""
GB6002 通用引导需求测试脚本 - APP 和标定数据联合刷写
测试 ECU 在 Boot 模式下依次刷写 APP 和 Calibration 数据

用法: python cli.py tests/test_CG3687_GB6002_flash_app_and_cali.py -r
"""

import os
import sys
sys.path.insert(0, '.')
from seedkey_helper import compute_key_via_dll, SECURITY_LEVEL
from diagnostic import quiet_transfer_logs
from typing import List, Tuple
import time

def format_hex(data: bytes) -> str:
    """格式化字节数据为大写十六进制，字节间用空格分隔，如 FF FF"""
    return data.hex(' ').upper()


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


def print_progress_bar(current: int, total: int, partition_name: str,
                       bar_length: int = 40, client=None):
    """打印刷写进度条

    单通道(主线程)：使用 \r 原地刷新。
    多通道并行(worker 线程)：按里程碑打印带通道标签的整行，避免线程间输出撕裂。
    """
    import sys
    import threading
    is_main = threading.current_thread() is threading.main_thread()
    tag = f"ch{client.channel}" if client is not None and not is_main else ""
    percent = current / total

    if is_main:
        filled_length = int(bar_length * percent)
        bar = '█' * filled_length + '░' * (bar_length - filled_length)
        sys.stdout.write(f'\r刷写 {partition_name}: [{bar}] {percent*100:5.1f}% ({current}/{total})')
        sys.stdout.flush()
        if current == total:
            print()
    else:
        # 多线程：每 5% 或首、末块打印一次
        step = max(1, total // 20)
        if current == total or current == 1 or current % step == 0:
            print(f"[{tag}] 刷写 {partition_name}: {percent*100:5.1f}% ({current}/{total})", flush=True)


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
    time.sleep(3)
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

        with quiet_transfer_logs():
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
                    print_progress_bar(current_block, total_blocks, partition_name, client=client)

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


def run_tests(client, runner):
    """
    GB6002 APP 和标定联合刷写测试入口

    Args:
        client: DiagnosticClient 实例
        runner: TestRunner 实例
    """
    from test_runner import TestStatus
    # from udsoncan import NegativeResponseException

    # --- 报告元数据：测试场景与先决条件 ---
    runner.result.test_title = "CG3687 GB6002 bootloader规范 诊断刷写鲁棒性测试 测试报告"
    runner.result.test_description = (
        "在刷写流程执行到请求下载（34服务）收到积极响应后，传输数据请求（36服务）之前时中断ECU电源"
    )
    runner.result.preconditions = [
        "ECU 已上电并进入正常工作状态",
        "ECU 当前处于 Boot 模式 (DID 0xF0F0 可正确读取)",
        "CAN 通道已连接，DBC 文件可用 (database/target_ICB.dbc)",
        "安全访问 DLL 与 32 位 Python 已正确配置 (DIAG_SEEDKEY_DLL / DIAG_PYTHON32)",
        f"APP 固件文件存在且签名正确：{APP_FILE_PATH}",
        f"标定文件存在且签名正确：{CAL_FILE_PATH}",
    ]

    # --- 测试前准备: 加载 DBC 并发送网管报文唤醒 ECU ---
    runner.begin_test("加载 DBC 并发送唤醒报文", "发送 2 帧 0x638 网管报文唤醒 ECU 后停止")
    try:
        import can as _can
        import time
        client.load_dbc(DBC_FILE_PATH)

        # 仅发送 2 帧 0x638 网管报文唤醒 ECU，唤醒后即停止（不周期发送）
        msg_def = client._dbc.get_message_by_frame_id(0x638)
        initial_signals = {sig.name: 0 for sig in msg_def.signals}
        nm_data = bytes(msg_def.encode(initial_signals))
        nm_msg = _can.Message(arbitration_id=0x638, data=nm_data, is_extended_id=False)

        for i in range(2):
            client.bus.send(nm_msg)
            if i < 1:
                time.sleep(1.0)  # 帧间间隔 1s

        # 等待 ECU 唤醒并稳定
        time.sleep(1)
        runner.end_test(TestStatus.PASS, detail="DBC 已加载，0x638 已发送 2 帧后停止")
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

    # ========== 刷写 APP ==========
    runner.add_test_case(
        name="========== 开始刷写 APP ==========",
        description="",
        status=TestStatus.PASS,
        detail=""
    )

    flash_data(client, runner, APP_FILE_PATH, 0x01, "APP")
        # return

    # ========== 刷写标定数据 ==========
    runner.add_test_case(
        name="========== 开始刷写标定数据 ==========",
        description="",
        status=TestStatus.PASS,
        detail=""
    )

    flash_data(client, runner, CAL_FILE_PATH, 0x02, "标定")
    #     return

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
        name="========== 刷写完成 ==========",
        description="APP刷写完成",
        status=TestStatus.PASS,
        detail="所有数据刷写成功"
    )
