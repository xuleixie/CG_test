"""
GB6002 通用引导需求测试脚本
测试 ECU 在 Boot 模式下的编程流程

用法: python cli.py tests/test_GB6002_Gen_Boot_Req.py -r
"""

import os
import sys
sys.path.insert(0, '.')
from diagnostic import quiet_transfer_logs
from typing import List, Tuple


def format_hex(data: bytes) -> str:
    """格式化字节数据为大写十六进制，字节间用空格分隔，如 FF FF"""
    return data.hex(' ').upper()


# APP 文件路径（可通过环境变量配置）
APP_FILE_PATH = os.environ.get(
    "APP_FILE_PATH",
    "mot_files/DemoAppl_sign.mot"
)

# DBC 文件路径
DBC_FILE_PATH = os.environ.get(
    "DBC_FILE_PATH",
    "database/target_ICB.dbc"
)

# 擦除 APP 分区的 Routine ID（根据实际配置调整）
ERASE_APP_ROUTINE_ID = int(os.environ.get("ERASE_APP_ROUTINE_ID", "0xFF00"), 0)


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
                # S0: 头部, S5/S6: 计数, S7/S8/S9: 结束 - 跳过
                continue

            # 计算地址长度：S1=2字节, S2=3字节, S3=4字节
            addr_len = {'1': 2, '2': 3, '3': 4}[record_type]

            # 解析字节数（不含类型字符）
            byte_count = int(line[2:4], 16)

            # 解析地址
            addr_start = 4
            addr_end = addr_start + addr_len * 2
            address = int(line[addr_start:addr_end], 16)

            # 解析数据（排除地址和校验和）
            data_start = addr_end
            data_end = 4 + (byte_count - 1) * 2  # -1 是校验和
            data_hex = line[data_start:data_end]

            if data_hex:
                data = bytes.fromhex(data_hex)
                records.append((address, data))

    return records


def print_progress_bar(current: int, total: int, partition_name: str = "APP",
                       bar_length: int = 40, client=None):
    """打印刷写进度条（多通道安全）"""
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
        step = max(1, total // 20)
        if current == total or current == 1 or current % step == 0:
            print(f"[{tag}] 刷写 {partition_name}: {percent*100:5.1f}% ({current}/{total})", flush=True)


def merge_records(records: List[Tuple[int, bytes]]) -> List[Tuple[int, bytes]]:
    """
    合并连续的数据记录

    Args:
        records: 解析后的记录列表

    Returns:
        合并后的记录列表
    """
    if not records:
        return []

    # 按地址排序
    sorted_records = sorted(records, key=lambda x: x[0])
    merged = []

    current_addr, current_data = sorted_records[0]
    current_data = bytearray(current_data)

    for addr, data in sorted_records[1:]:
        expected_next = current_addr + len(current_data)
        if addr == expected_next:
            # 连续，合并
            current_data.extend(data)
        else:
            # 不连续，保存当前块并开始新块
            merged.append((current_addr, bytes(current_data)))
            current_addr = addr
            current_data = bytearray(data)

    merged.append((current_addr, bytes(current_data)))
    return merged


def run_tests(client, runner):
    """
    GB6002 通用引导需求测试入口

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
        # 启动 0x638 网管报文，周期 1000ms，用于唤醒 ECU
        client.start_cyclic_message(0x638, cycle_ms=1000)
        # 启动 0x111 报文，ISysPwrMd=2 (Run)，周期 30ms
        client.start_cyclic_message(0x111, cycle_ms=30, signals={'ISysPwrMd': 2})
        # 等待 ECU 唤醒
        time.sleep(2)
        runner.end_test(TestStatus.PASS, detail="DBC 已加载，0x638 和 0x111 报文发送中")
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))
        return
    
    time.sleep(3)  # 确保循环消息稳定发送后再进行后续测试

    # --- 测试 1: 读取 F0F0 DID 确认 Boot 模式 ---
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

    # --- 测试 2: 直接发送 Key 验证 NRC ---
    runner.begin_test("直接发送 Key 验证 NRC", "未请求种子直接发送 12 字节有效 Key")
    try:
        # 发送 12 字节的有效 key（随机填充，实际应该被拒绝）
        fake_key = bytes([0x00] * 12)
        # 使用 send_key，Security Access Level 02
        response = client.send_key(0x02, fake_key)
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

    # --- 测试 3: 编程前准备 ---
    # 3.1 进入扩展会话（功能寻址）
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

    # 3.2 TesterPresent (3E 80) - 功能寻址，抱歉正响应
    runner.begin_test("TesterPresent", "发送 3E 80 (功能寻址，抱歉正响应)")
    try:
        client.tester_present_functional()
        runner.end_test(TestStatus.PASS, detail="3E 80 已发送")
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))

    # 3.3 控制 DTC 设置 (85 02) - 功能寻址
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

    # 3.4 关闭通信 (28 03 01) - 功能寻址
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

    # --- 测试 4: 请求种子 ---
    runner.begin_test("请求安全种子", "SecurityAccess RequestSeed level=0x01")
    seed = None
    try:
        response = client.request_seed(0x01)
        if response and response.positive:
            seed = response.service_data.seed
            seed_hex = format_hex(seed) if seed else "empty"

            # 验证种子为 31 字节全 00
            expected_seed = bytes([0x00] * 31)
            if seed == expected_seed:
                runner.end_test(TestStatus.PASS, detail=f"种子为 31 字节全 00: {seed_hex}")
            else:
                runner.end_test(TestStatus.FAIL,
                              error_msg=f"种子不符合预期，实际: {seed_hex}")
        else:
            runner.end_test(TestStatus.FAIL, error_msg="请求种子响应非正响应")
            return
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))
        return

    # --- 测试 5: 切换到编程会话 ---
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

    # --- 测试 5.1: 编程会话中请求种子确认解锁状态 ---
    runner.begin_test("编程会话安全种子", "SecurityAccess RequestSeed level=0x01 (编程会话)")
    try:
        response = client.request_seed(0x01)
        if response and response.positive:
            seed = response.service_data.seed
            seed_hex = format_hex(seed) if seed else "empty"
            # 种子全 00 表示已解锁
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

    # --- 测试 6: 擦除 APP 分区 ---
    runner.begin_test("擦除 APP 分区", "RoutineControl StartRoutine 31 01 FF 00 01")
    try:
        # 发送 31 01 FF 00 01
        response = client.start_routine(0xFF00, data=bytes([0x01]))
        if response and response.positive:
            runner.end_test(TestStatus.PASS, detail="APP 分区擦除成功")
        else:
            runner.end_test(TestStatus.FAIL, error_msg="擦除 APP 分区失败")
            return
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))
        return

    # --- 测试 7: 请求下载 ---
    runner.begin_test("请求下载", f"解析 MOT 文件并发送 RequestDownload")
    try:
        # 解析 MOT 文件
        if not os.path.exists(APP_FILE_PATH):
            runner.end_test(TestStatus.ERROR, error_msg=f"APP 文件不存在: {APP_FILE_PATH}")
            return

        records = parse_mot_file(APP_FILE_PATH)
        merged_records = merge_records(records)

        if not merged_records:
            runner.end_test(TestStatus.ERROR, error_msg="MOT 文件解析失败或无数据")
            return

        # 获取第一个数据块的地址和总大小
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
            return
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))
        return

    # --- 测试 8: 传输数据 ---
    runner.begin_test("传输数据", "TransferData 发送所有数据块")
    try:
        max_block_length = response.service_data.max_length - 2  # 减去服务 ID 和块序列号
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
                        return
                    block_seq = (block_seq % 255) + 1
                    offset += max_block_length
                    current_block += 1
                    print_progress_bar(current_block, total_blocks, "APP", client=client)

        runner.end_test(TestStatus.PASS,
                      detail=f"所有数据传输完成，共 {block_seq - 1} 个数据块")
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))
        return

    # --- 测试 9: 请求传输退出 ---
    runner.begin_test("请求传输退出", "RequestTransferExit")
    try:
        response = client.request_transfer_exit()
        if response and response.positive:
            runner.end_test(TestStatus.PASS, detail="传输退出成功")
        else:
            runner.end_test(TestStatus.FAIL, error_msg="传输退出失败")
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))

    # --- 测试 10: 读取 Programming Error Code (APP) ---
    runner.begin_test("读取 Programming Error Code (APP)", "读取 DID 0xF0F1")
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
        else:
            runner.end_test(TestStatus.FAIL, error_msg="读取 F0F1 返回空数据")
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))