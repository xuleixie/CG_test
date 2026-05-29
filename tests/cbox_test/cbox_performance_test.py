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

import can

# CAN FD 合法 DLC 对应的字节长度
_FD_VALID_LENGTHS = (0, 1, 2, 3, 4, 5, 6, 7, 8, 12, 16, 20, 24, 32, 48, 64)


def _normalize_fd_length(length: int) -> int:
    """将任意长度向上取整到 CAN FD 合法 DLC 字节数"""
    for valid in _FD_VALID_LENGTHS:
        if length <= valid:
            return valid
    return 64


def build_bus(hardware: str, channel, bitrate: int, data_bitrate: int, cbox_ip: str,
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


def run_throughput_test(bus, count: int, payload_len: int, can_id: int,
                        fd: bool = False, brs: bool = False):
    """连续发送 count 帧，序号编码在 payload 前 4 字节，统计 TX/RX 速率与丢帧"""
    mode = f"FD{'+BRS' if brs else ''}" if fd else 'CAN2.0'
    print(f"\n[1] 吞吐 & 丢帧测试: {count} 帧, payload={payload_len}B, ID=0x{can_id:X}, {mode}")
    pad = bytes(payload_len - 4) if payload_len > 4 else b''

    t_tx0 = time.perf_counter()
    for i in range(count):
        data = i.to_bytes(4, 'big') + pad
        bus.send(can.Message(arbitration_id=can_id, data=data, is_extended_id=False,
                             is_fd=fd, bitrate_switch=brs))
    t_tx1 = time.perf_counter()
    tx_dur = t_tx1 - t_tx0
    print(f"    TX 耗时: {tx_dur*1000:.1f} ms,  TX 速率: {count/tx_dur:.0f} fps")

    received = 0
    seen = [False] * count
    last_rx = time.perf_counter()
    deadline = time.perf_counter() + 5.0
    while received < count and time.perf_counter() < deadline:
        msg = bus.recv(timeout=0.2)
        if msg is None:
            if time.perf_counter() - last_rx > 1.0:
                break
            continue
        if msg.arbitration_id != can_id or len(msg.data) < 4:
            continue
        idx = int.from_bytes(bytes(msg.data[:4]), 'big')
        if 0 <= idx < count and not seen[idx]:
            seen[idx] = True
            received += 1
        last_rx = time.perf_counter()

    rx_dur = last_rx - t_tx0
    missing = count - received
    print(f"    RX 完成: {received}/{count},  丢帧: {missing} ({missing/count*100:.2f}%)")
    if rx_dur > 0:
        print(f"    RX 速率: {received/rx_dur:.0f} fps (含等待)")
    drain(bus)


def run_latency_test(bus, count: int, can_id: int):
    """逐帧发-收，统计端到端延迟"""
    print(f"\n[2] 端到端延迟测试: {count} 次, ID=0x{can_id:X}")
    latencies = []
    lost = 0
    for i in range(count):
        data = i.to_bytes(4, 'big') + b'\x00\x00\x00\x00'
        t0 = time.perf_counter()
        bus.send(can.Message(arbitration_id=can_id, data=data, is_extended_id=False))
        got = False
        deadline = time.perf_counter() + 0.1
        while time.perf_counter() < deadline:
            msg = bus.recv(timeout=0.05)
            if msg is None:
                continue
            if (msg.arbitration_id == can_id and len(msg.data) >= 4
                    and int.from_bytes(bytes(msg.data[:4]), 'big') == i):
                latencies.append((time.perf_counter() - t0) * 1000)
                got = True
                break
        if not got:
            lost += 1

    if not latencies:
        print("    未收到任何回环帧（硬件可能不支持 receive_own_messages）")
        return

    latencies.sort()
    p50 = latencies[len(latencies)//2]
    p95 = latencies[int(len(latencies)*0.95)]
    p99 = latencies[int(len(latencies)*0.99)] if len(latencies) >= 100 else latencies[-1]
    print(f"    样本: {len(latencies)},  丢失: {lost}")
    print(f"    P50={p50:.3f} ms  P95={p95:.3f} ms  P99={p99:.3f} ms  "
          f"Max={max(latencies):.3f} ms  Mean={statistics.mean(latencies):.3f} ms")


def run_jitter_test(buslist, period_ms: float, duration_s: float, can_id: int,
                    payload_len: int, fd: bool = False, brs: bool = False):
    """周期发送，测接收时间戳间隔抖动。recv_bus 不为 None 时用独立通道接收。"""
    mode = f"FD{'+BRS' if brs else ''}" if fd else 'CAN2.0'
    rx_label = '双通道' if len(buslist) > 1 else '单通道自环'
    print(f"\n[3] 周期抖动测试({rx_label}): 周期={period_ms} ms, 持续={duration_s} s, {mode}")
    period = period_ms / 1000.0
    end = time.perf_counter() + duration_s
    rx_ts = []
    next_send = time.perf_counter()
    idx = 0
    sent = 0
    pad = b'\x55' * (payload_len - 4) if payload_len > 4 else b''

        # 单通道模式：原有逻辑（receive_own_messages）
    send_bus = buslist[0]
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
            wait = max(0.0, min(0.005, next_send - time.perf_counter()))
            msg = send_bus.recv(timeout=wait)
            if msg is not None and msg.arbitration_id == can_id:
                rx_ts.append(msg.timestamp)

    if len(rx_ts) < 3:
        print(f"    已发送 {sent} 帧，收到 {len(rx_ts)} 帧，样本不足，跳过抖动统计")
        return
    intervals = [(rx_ts[i+1] - rx_ts[i]) * 1000 for i in range(len(rx_ts) - 1)]
    print(f"    收到 {len(rx_ts)} 帧, 平均间隔={statistics.mean(intervals):.3f} ms, "
          f"StdDev={statistics.pstdev(intervals):.3f} ms, "
          f"Min={min(intervals):.3f} Max={max(intervals):.3f}")



def run_receive(busList):
    """持续接收并打印帧，用于手动测试 receive_own_messages 是否生效"""
    print("\n[4] 持续接收测试: 打印收到的帧，按 Ctrl+C 停止")
    try:
        while True:
            for bus in busList:
                msg = bus.recv(timeout=1.0)
                if msg is not None:
                    print(f"收到帧: ID=0x{msg.arbitration_id:X}  frame_type={'FD' if msg.is_fd else 'CAN2.0'}  len={len(msg.data)}  Data={msg.data.hex(' ').upper()}  Timestamp={msg.timestamp:.6f}")
    except KeyboardInterrupt:
        print("停止接收测试")


def main():
    parser = argparse.ArgumentParser(description="单通道自发自收性能测试")
    parser.add_argument('--hardware', default='cbox', choices=('cbox', 'vector', 'zlgcan'))
    parser.add_argument('--channel1', default=0, help="第一个通道 (cbox 默认 0)")
    parser.add_argument('--channel2', default=1, help="第二个通道 (cbox 默认 1)")
    parser.add_argument('--bitrate', type=int, default=500000)
    parser.add_argument('--data-bitrate', type=int, default=2000000, help="CAN FD 数据段波特率")
    parser.add_argument('--cbox-ip', default='auto')
    parser.add_argument('--count', type=int, default=10000, help="吞吐测试帧数")
    parser.add_argument('--latency-count', type=int, default=1000, help="延迟测试次数")
    parser.add_argument('--payload', type=int, default=8, help="payload 长度 (4~64; CAN2.0 最多 8)")
    parser.add_argument('--can-id', type=lambda x: int(x, 0), default=0x123)
    parser.add_argument('--jitter-period-ms', type=float, default=10.0)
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

    print(f"硬件: {args.hardware}  第一个通道: {args.channel1}  第二个通道: {args.channel2}  波特率: {args.bitrate}")
    if args.fd:
        print(f"CAN FD: 启用  数据段波特率: {args.data_bitrate}  BRS: {'关闭' if args.no_brs else '开启'}")
    bus1 = build_bus(args.hardware, args.channel1, args.bitrate, args.data_bitrate,
                    args.cbox_ip, fd=args.fd)
    bus2 = build_bus(args.hardware, args.channel2, args.bitrate, args.data_bitrate,
                    args.cbox_ip, fd=args.fd)
    try:
        drain(bus1)
        drain(bus2)
        if args.recv_only:
            run_receive([bus1, bus2])
            return

        # run_throughput_test(bus1, args.count, args.payload, args.can_id,
                            # fd=args.fd, brs=args.fd and not args.no_brs)
        # run_latency_test(bus1, args.latency_count, args.can_id)

        # if args.live:
        #     run_live_tx_rx(bus1, bus2, args.can_id, args.payload,
        #                    args.live_duration_s, args.send_period_ms,
        #                    fd=args.fd, brs=args.fd and not args.no_brs)

        # if not args.skip_jitter:
        #     run_jitter_test(bus1, args.jitter_period_ms, args.jitter_duration_s, args.can_id,
        #                     args.payload, fd=args.fd, brs=args.fd and not args.no_brs,
        #                     recv_bus=bus2 if args.live else None)
    finally:
        try:
            bus1.shutdown()
        except Exception:
            pass
        try:
            bus2.shutdown()
        except Exception:
            pass


if __name__ == '__main__':
    main()
