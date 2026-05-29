"""
单通道自发自收 (Loopback) 性能测试
适用于 cbox / vector / zlgcan 等 python-can 后端，需要后端支持 receive_own_messages。

使用方式：
    python tests/cbox_performance_test.py                          # 默认 cbox ch6
    python tests/cbox_performance_test.py --hardware vector --channel 0
    python tests/cbox_performance_test.py --count 50000 --payload 8

测试指标：
    1. 发送速率 (fps)
    2. 接收速率与丢帧率（按 4 字节序号校验）
    3. 端到端延迟 P50/P95/P99/Max
    4. 周期发送抖动（可选）

注意：
    - 单通道自收测的是 本机 TX → 控制器 → RX 链路，不经过外部 ECU。
    - 必须接 120Ω 终端电阻或挂在真实总线上，否则部分硬件无法成功发出帧。
    - cbox / 某些 Vector 配置不真正支持 receive_own_messages；若收不到任何帧，
      请改用双通道短接方案。
"""

import argparse
import statistics
import sys
import threading
import time
import asyncio
from can.listener import Listener
from can.notifier import Notifier
import can
# CAN FD 合法 DLC 对应的字节长度
_FD_VALID_LENGTHS = (0, 1, 2, 3, 4, 5, 6, 7, 8, 12, 16, 20, 24, 32, 48, 64)


def _normalize_fd_length(length: int) -> int:
    """将任意长度向上取整到 CAN FD 合法 DLC 字节数"""
    for valid in _FD_VALID_LENGTHS:
        if length <= valid:
            return valid
    return 64


def build_bus(hardware: str, channel: int, bitrate: int, data_bitrate: int, cbox_ip: str,
              fd: bool = False):
    """按硬件类型构建 can.Bus，启用 receive_own_messages"""
    hardware = hardware.lower()
    if hardware == 'cbox':
        return can.interface.Bus(
            interface='cbox',
            channel=channel,
            bitrate=bitrate,
            ip=cbox_ip,
            fd=fd,
            # receive_own_messages=True,
            data_bitrate=data_bitrate
        )
    if hardware == 'vector':
        return can.interface.Bus(
            interface='vector',
            channel=int(channel),
            app_name='CANoe',
            bitrate=bitrate,
            fd=fd,
            data_bitrate=data_bitrate,
            receive_own_messages=True,
        )
    if hardware == 'zlgcan':
        return can.interface.Bus(
            interface='zlgcan',
            channel=int(channel),
            bitrate=bitrate,
            receive_own_messages=True,
        )
    raise ValueError(f"不支持的 hardware: {hardware}")


def drain(bus, timeout: float = 0.05):
    """清空接收缓冲"""
    while bus.recv(timeout=timeout) is not None:
        pass



def run_jitter_test(bus, period_ms: float, duration_s: float, can_id: int,
                    payload_len: int, fd: bool = False, brs: bool = False):
    """周期发送，测接收时间戳间隔抖动。recv_bus 不为 None 时用独立通道接收。"""
    mode = f"FD{'+BRS' if brs else ''}" if fd else 'CAN2.0'
    rx_label = '单通道发送'
    print(f"\n[3] 周期抖动测试({rx_label}): 周期={period_ms} ms, 持续={duration_s} s, {mode}")
    period = period_ms / 1000.0
    end = time.perf_counter() + duration_s
    rx_ts = []
    next_send = time.perf_counter()
    idx = 0
    sent = 0
    pad = b'\x55' * (payload_len - 4) if payload_len > 4 else b''

        # 单通道模式：原有逻辑（receive_own_messages）
    send_bus = bus
    while time.perf_counter() < end:
            now = time.perf_counter()
            if now >= next_send:
                send_bus.send(can.Message(arbitration_id=can_id,
                                         data=idx.to_bytes(4, 'big') + pad,
                                         is_extended_id=False,
                                         is_fd=fd,
                                         bitrate_switch=brs))
                idx += 1
                sent += 1
                next_send += period

    if len(rx_ts) < 3:
        print(f"    已发送 {sent} 帧，收到 {len(rx_ts)} 帧，样本不足，跳过抖动统计")
        return
    intervals = [(rx_ts[i+1] - rx_ts[i]) * 1000 for i in range(len(rx_ts) - 1)]
    print(f"    收到 {len(rx_ts)} 帧, 平均间隔={statistics.mean(intervals):.3f} ms, "
          f"StdDev={statistics.pstdev(intervals):.3f} ms, "
          f"Min={min(intervals):.3f} Max={max(intervals):.3f}")
    
class BusChannelListener(Listener):
        
    def on_message_received(self, msg):
        print(f"收到帧: ID=0x{msg.arbitration_id:X}  frame_type={'FD' if msg.is_fd else 'CAN2.0'}  len={len(msg.data)}  Data={msg.data.hex(' ').upper()}  Timestamp={msg.timestamp:.6f}")




# def run_receive(busList):
#     """持续接收并打印帧，用于手动测试 receive_own_messages 是否生效"""
#     print("\n[4] 持续接收测试: 打印收到的帧，按 Ctrl+C 停止")
#     loop = asyncio.get_event_loop()
#     notifier = can.Notifier(busList, [BusChannelListener()], loop=loop)


def main():
    parser = argparse.ArgumentParser(description="单通道自发自收性能测试")
    parser.add_argument('--hardware', default='cbox', choices=('cbox', 'vector', 'zlgcan'))
    parser.add_argument('--first-channel', default=6, help="第一个通道号 (cbox 默认 6)")
    parser.add_argument('--second-channel', default=1, help="第二个通道号 (cbox 默认 1)")
    parser.add_argument('--bitrate', type=int, default=500000)
    parser.add_argument('--data-bitrate', type=int, default=2000000, help="CAN FD 数据段波特率")
    parser.add_argument('--cbox-ip', default='auto')
    parser.add_argument('--count', type=int, default=10000, help="吞吐测试帧数")
    parser.add_argument('--latency-count', type=int, default=1000, help="延迟测试次数")
    parser.add_argument('--payload', type=int, default=8, help="payload 长度 (4~64; CAN2.0 最多 8)")
    parser.add_argument('--can-id', type=lambda x: int(x, 0), default=0x123)
    parser.add_argument('--jitter-period-ms', type=float, default=50.0)
    parser.add_argument('--jitter-duration-s', type=float, default=5.0)
    parser.add_argument('--skip-jitter', action='store_true')
    parser.add_argument('--fd', action='store_true', help="以 CAN FD 帧发送（支持 payload>8）")
    parser.add_argument('--no-brs', action='store_true', help="FD 模式下关闭波特率切换")
    parser.add_argument('--live', action='store_true', help="启用并发收发模式（边收边发）")
    parser.add_argument('--live-duration-s', type=float, default=10.0, help="并发收发持续时间")
    parser.add_argument('--send-period-ms', type=float, default=2.0, help="并发收发发送周期")
    parser.add_argument('--recv-only', action='store_true', help="仅接收打印（手动验证）")
    args = parser.parse_args()

    if args.payload < 4:
        print("payload 至少 4 字节（前 4 字节用作序号）")
        sys.exit(1)
    if not args.fd and args.payload > 8:
        print("payload>8 需要加 --fd 使用 CAN FD 帧")
        sys.exit(1)
    if args.payload > 64:
        print("CAN FD payload 最大 64 字节")
        sys.exit(1)
    if args.fd:
        norm = _normalize_fd_length(args.payload)
        if norm != args.payload:
            print(f"payload {args.payload} 非 CAN FD 合法 DLC，自动补齐为 {norm}")
            args.payload = norm

    print(f"硬件: {args.hardware}  第一个通道编号: {args.first_channel}  第二个通道编号: {args.second_channel}  波特率: {args.bitrate}")
    if args.fd:
        print(f"CAN FD: 启用  数据段波特率: {args.data_bitrate}  BRS: {'关闭' if args.no_brs else '开启'}")
    bus1 = build_bus(args.hardware, args.first_channel, args.bitrate, args.data_bitrate,
                    args.cbox_ip, fd=args.fd)
    bus2 = build_bus(args.hardware, args.second_channel, args.bitrate, args.data_bitrate,
                    args.cbox_ip, fd=args.fd)
    loop = asyncio.get_event_loop()
    notifier = Notifier([bus1, bus2], [BusChannelListener()], loop=loop)
    
    if args.recv_only:
        try:
            # while True:
                time.sleep(60)
                # msg = bus2.recv(timeout=1)  # 阻塞等待帧到来，打印在 Listener 中
                # if msg is not None:
                    # print(f"收到帧: ID=0x{msg.arbitration_id:X}  frame_type={'FD' if msg.is_fd else 'CAN2.0'}  len={len(msg.data)}  Data={msg.data.hex(' ').upper()}  Timestamp={msg.timestamp:.6f}")
        except KeyboardInterrupt:
            print("停止接收")
        finally:
            notifier.stop()
            bus1.shutdown()
            bus2.shutdown()

if __name__ == '__main__':
    main()
