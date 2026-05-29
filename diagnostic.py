"""
诊断客户端
基于 udsoncan 库提供高层诊断功能接口
"""

import os
import time
import logging
import threading
import importlib
from contextlib import contextmanager
from typing import Optional, List, Dict, Any
from loguru import logger
import can
import cantools
from udsoncan.client import Client
from udsoncan.typing import ClientConfig
from udsoncan.connections import PythonIsoTpConnection
from udsoncan import services
from udsoncan.common.MemoryLocation import MemoryLocation

from isotp import Address, NotifierBasedCanStack, AddressingMode
import queue


@contextmanager
def quiet_transfer_logs():
    """临时抑制 udsoncan / isotp / diagnostic 模块的日志输出。

    用于刷写过程中数据块传输循环，避免每个块都打印日志，
    保持控制台只显示进度条。

    线程安全：使用引用计数，多通道并行刷写时只在最外层进入/退出时
    切换 logger 级别，避免内层退出把外层正在使用的抑制状态还原。
    """
    with _quiet_lock:
        global _quiet_depth, _quiet_saved
        if _quiet_depth == 0:
            uds_logger = logging.getLogger("udsoncan")
            isotp_logger = logging.getLogger("isotp")
            _quiet_saved = (uds_logger.level, isotp_logger.level)
            uds_logger.setLevel(logging.WARNING)
            isotp_logger.setLevel(logging.WARNING)
            logger.disable("diagnostic")
        _quiet_depth += 1
    try:
        yield
    finally:
        with _quiet_lock:
            _quiet_depth -= 1
            if _quiet_depth == 0 and _quiet_saved is not None:
                old_uds_level, old_isotp_level = _quiet_saved
                logging.getLogger("udsoncan").setLevel(old_uds_level)
                logging.getLogger("isotp").setLevel(old_isotp_level)
                logger.enable("diagnostic")
                _quiet_saved = None


# quiet_transfer_logs 的引用计数与状态保存（线程安全）
_quiet_lock = threading.Lock()
_quiet_depth = 0
_quiet_saved = None


class FunctionalResponseListener(can.Listener):
    """专用于接收功能寻址响应的 Listener"""
    
    def __init__(self, response_id: int):
        super().__init__()
        self.response_id = response_id
        self.response_queue: queue.Queue = queue.Queue()
        logger.debug(f"FunctionalResponseListener 已创建，监听 ID: 0x{response_id:08X}")
    
    def on_message_received(self, msg: can.Message):
        if msg.arbitration_id == self.response_id:
            logger.debug(f"FunctionalResponseListener 匹配响应: ID=0x{msg.arbitration_id:08X}, data={msg.data.hex()}")
            self.response_queue.put(msg)
    
    def get_response(self, timeout: float = 1.0) -> Optional[can.Message]:
        try:
            return self.response_queue.get(timeout=timeout)
        except queue.Empty:
            return None
    
    def clear(self):
        while not self.response_queue.empty():
            try:
                self.response_queue.get_nowait()
            except queue.Empty:
                break


class DiagnosticClient:
    """UDS 诊断客户端（基于 udsoncan）"""

    def __init__(self, channel: int = 0, bitrate: int = 500000,
                 app_name: str = 'CANoe',
                 source_address: int = 0xF1, target_address: int = 0xBE,
                 trace_path: Optional[str] = None,
                 hardware: str = 'vector',
                 cbox_ip: str = 'auto',
                 can_fd: bool = False,
                 data_bitrate: int = 2000000,
                 fd_data_length: int = 64,
                 bitrate_switch: bool = True,
                 zlg_device_type: str = 'ZCAN_USBCANFD_200U',
                 zlg_libpath: Optional[str] = None,
                 zlg_resistance: int = 1):
        self.channel = channel
        self.bitrate = bitrate
        self.app_name = app_name
        self.source_address = source_address
        self.target_address = target_address
        self.trace_path = trace_path
        self.hardware = hardware.lower()
        self.cbox_ip = cbox_ip
        self.can_fd = can_fd
        self.data_bitrate = data_bitrate
        self.fd_data_length = fd_data_length
        self.bitrate_switch = bitrate_switch
        self.zlg_device_type = zlg_device_type
        self.zlg_libpath = zlg_libpath or os.environ.get('ZLG_CAN_LIBPATH')
        self.zlg_resistance = zlg_resistance

        self.bus: Optional[can.BusABC] = None
        self._notifier: Optional[can.Notifier] = None
        self.connection: Optional[PythonIsoTpConnection] = None
        self.client: Optional[Client] = None
        self._isotp_stack: Optional[NotifierBasedCanStack] = None
        # ASC 报文记录器（python-can 提供）
        self._trace_writer: Optional[can.io.BaseRotatingLogger] = None

        # 功能寻址 CAN ID (29位扩展ID)
        self.functional_can_id = 0x10DBFEF1
        # 响应 CAN ID (ECU -> Tester): 0x14DA + Tester_SA + ECU_TA
        # 注意：某些 ECU 使用 0x14DA 前缀而非标准 0x18DA
        self.response_id = 0x14DA0000 | (source_address << 8) | target_address  # 0x14DAF1BE

        # DBC 和循环消息相关
        self._dbc: Optional[cantools.database.Database] = None
        self._dbc_path: Optional[str] = None
        # 由 python-can 调度的周期任务（方案 B）
        self._cyclic_tasks: Dict[int, can.broadcastmanager.CyclicSendTaskABC] = {}
        self._cyclic_messages: Dict[int, can.Message] = {}
        self._cyclic_periods: Dict[int, float] = {}

        self.client_config = ClientConfig(
            exception_on_negative_response=True,
            exception_on_invalid_response=True,
            exception_on_unexpected_response=True,
            tolerate_zero_padding=False,
            ignore_all_zero_dtc=True,
            dtc_snapshot_did_size=2,
            server_address_format=None,
            server_memorysize_format=None,
            data_identifiers={0xF081: '>B', 0xF084: '>B', 0xF085: '>B', 0xF095: '>B', 0xF09A: '>B', 0xF0AB: 'B',
                              0xF0B3: '>B', 0xF0B4: '>B', 0xF0F0: '>2s', 0xF0F1: '>B', 0xF0F2: '>B',
                              0xF0F3: '>B', 0xF0F4: '>B', 0xF0F6: '>B', 0xF129: '>d',
                              0xF186: 'B',  0xF189: '>B', 0xF190: '>17s', 0xF191: '>B', 0xF1A0: '>B', 0xF1A1: '>B', 0xF1A2: '>B', 0xF1A3: '>B',
                              0xF1C0: '<B', 0xF1C1: '>B', 0xF1CB: '>B', 0xF1CC: '>B', 0xF1D0: '>B', 0xF1D1: '>B', 0xF1DB: '>B', 0xF1DC: '>B', 0xF246: '>B',
                              0xFD01: '>d', 0xFD02: '>d', 0xFD03: '>d', 0xFD04: '>d', 0xFD05: '>d', 0xFD06: '>d',
                              0xFD07: '>d'},
            input_output={},
            request_timeout=120,
            p2_timeout=5,
            p2_star_timeout=30,
            standard_version=2020,
            use_server_timing=True,
            extended_data_size=None,
            nrc78_callback=None
        )

        logger.info(
            f"初始化诊断客户端: hardware={self.hardware}, channel={channel}, "
            f"SA=0x{source_address:02X}, TA=0x{target_address:02X}, "
            f"can_fd={self.can_fd}"
        )

    def _resolve_zlg_device_type(self) -> Any:
        """解析 ZLG 设备类型枚举；枚举不可用时保留原始字符串交给后端处理。"""
        for module_name in ('can.interfaces.zlgcan', 'zlgcan', 'zlgcan.zlgcan'):
            try:
                module = importlib.import_module(module_name)
            except ImportError:
                continue
            device_type_enum = getattr(module, 'ZCANDeviceType', None)
            if device_type_enum is not None and hasattr(device_type_enum, self.zlg_device_type):
                return getattr(device_type_enum, self.zlg_device_type)
        return self.zlg_device_type

    def _create_can_bus(self) -> can.BusABC:
        """根据硬件品牌创建 CAN 总线。"""
        if self.hardware == 'vector':
            return can.interface.Bus(
                bustype='vector',
                channel=self.channel,
                bitrate=self.bitrate,
                fd=self.can_fd,
                data_bitrate=self.data_bitrate,
                app_name=self.app_name,
            )

        if self.hardware == 'cbox':
            return can.interface.Bus(
                bustype='cbox',
                channel=self.channel,
                bitrate=self.bitrate,
                app_name=self.app_name,
                ip=self.cbox_ip,
                fd=self.can_fd,
                data_bitrate=self.data_bitrate
            )

        if self.hardware == 'zlgcan':
            configs = [
                {'bitrate': self.bitrate, 'resistance': self.zlg_resistance},
                {'bitrate': self.bitrate, 'resistance': self.zlg_resistance},
            ]
            kwargs = {
                'interface': 'zlgcan',
                'channel': self.channel,
                'device_type': self._resolve_zlg_device_type(),
                'configs': configs,
            }
            if self.zlg_libpath:
                kwargs['libpath'] = self.zlg_libpath
            return can.Bus(**kwargs)

        raise ValueError(f"不支持的 CAN 硬件品牌: {self.hardware}")

    def connect(self) -> bool:
        """连接到 ECU (CAN bus + NormalFixed_29bits)"""
        try:
            self.bus = self._create_can_bus()
            logger.success(f"CAN 总线连接成功: hardware={self.hardware}, channel={self.channel}")

            # ISO-TP 地址 - 使用 Normal_29bits 手动指定 CAN ID
            # ECU 使用 0x14DA 前缀而非标准 0x18DA
            # Request: 0x14DA + TA + SA, Response: 0x14DA + SA + TA
            request_id = 0x14DA0000 | (self.target_address << 8) | self.source_address   # 0x14DABEF1
            response_id = 0x14DA0000 | (self.source_address << 8) | self.target_address  # 0x14DAF1BE
            
            tp_addr = Address(
                addressing_mode=AddressingMode.Normal_29bits,
                txid=request_id,
                rxid=response_id,
            )

            # Notifier
            self._notifier = can.Notifier(self.bus, [], timeout=0.1)

            # 启动 ASC 跟踪记录（如果配置了 trace_path）
            if self.trace_path:
                self._start_trace()

            # ISO-TP 协议栈
            self._isotp_stack = NotifierBasedCanStack(
                bus=self.bus,
                notifier=self._notifier,
                address=tp_addr,
                params={
                    'stmin': 50,
                    'blocksize': 8,
                    'tx_padding': 0,
                        'tx_data_length': self.fd_data_length if self.can_fd else 8,
                    'rx_flowcontrol_timeout': 1000,
                    'wftmax': 0,
                    'max_frame_size': 4095,
                        'can_fd': self.can_fd,
                        'bitrate_switch': self.bitrate_switch if self.can_fd else False,
                    # 'override_receiver_stmin': 0.001,   # isotp >= 1.x
                },
            )

            # UDS 连接和客户端
            self.connection = PythonIsoTpConnection(self._isotp_stack)
            self.client = Client(self.connection, config=self.client_config)
            self.connection.open()

            logger.success("诊断客户端已连接")
            return True

        except Exception as e:
            logger.error(f"诊断客户端连接失败: {e}")
            self.disconnect()
            return False

    def update_client_config(self, params: dict):
        """
        在连接前更新 UDS 客户端配置参数

        Args:
            params: 可包含以下键:
                - request_timeout: 请求超时时间 (s)
                - p2_timeout: P2 定时器超时 (s)
                - p2_star_timeout: P2* 定时器超时 (s)
                - exception_on_negative_response: 否定响应时是否抛异常
                - tolerate_zero_padding: 是否容忍响应中的零填充
                - use_server_timing: 是否使用服务端定时参数
                - standard_version: UDS 协议标准版本 (2006/2013/2020)
        """
        key_map = {
            'request_timeout': 'request_timeout',
            'p2_timeout': 'p2_timeout',
            'p2_star_timeout': 'p2_star_timeout',
            'exception_on_negative_response': 'exception_on_negative_response',
            'tolerate_zero_padding': 'tolerate_zero_padding',
            'use_server_timing': 'use_server_timing',
            'standard_version': 'standard_version',
        }
        for param_key, config_key in key_map.items():
            if param_key in params:
                self.client_config[config_key] = params[param_key]
        logger.debug(f"UDS 客户端配置已更新: {params}")

    def disconnect(self):
        """断开连接"""
        # 停止所有循环消息
        self.stop_all_cyclic_messages()

        # 停止 ASC 跟踪记录
        self._stop_trace()

        if self.client:
            try:
                self.client.close()
            except Exception:
                pass
            self.client = None
        self.connection = None
        if self._isotp_stack:
            try:
                self._isotp_stack.stop()
            except Exception:
                pass
            self._isotp_stack = None
        if self._notifier:
            try:
                self._notifier.stop()
            except Exception:
                pass
            self._notifier = None
        if self.bus:
            try:
                self.bus.shutdown()
            except Exception:
                pass
            self.bus = None
        logger.info("诊断客户端已断开")

    # ── ASC 跟踪记录 ─────────────────────────────

    def _start_trace(self):
        """启动 ASC 报文记录（依靠 python-can 的 Logger）。

        根据文件后缀自动选择格式（.asc/.blf/.csv/.log/.trc）。
        收发报文都会被记录（依赖 receive_own_messages=True）。
        """
        if not self._notifier or not self.trace_path:
            return
        try:
            os.makedirs(os.path.dirname(os.path.abspath(self.trace_path)) or '.', exist_ok=True)
            # 统一时间基：以 trace 启动时刻为 0，后续帧按高精度计数器单调递增。
            # 注意：在 Windows 上 time.monotonic() 走 GetTickCount64，分辨率约 15.6ms；
            # 这里改用 time.perf_counter()（QueryPerformanceCounter），可获得亚微秒分辨率，
            # 让 ASC 时间戳真正体现到小数点后 6 位。
            self._trace_t0_mono = time.perf_counter()
            self._trace_t0_wall = time.time()
            # can.Logger 根据后缀选产 ASCWriter / BLFWriter 等
            self._trace_writer = can.Logger(self.trace_path)
            # 用中间代理包装 writer，重写 RX 帧的 timestamp 后再转发给 writer
            self._trace_proxy = self._make_trace_proxy(self._trace_writer)
            self._notifier.add_listener(self._trace_proxy)
            # 部分后端（如 cbox 网关、Vector在某些驱动下）不真正支持 receive_own_messages，
            # 导致 ASC 里看不到 TX 报文。这里用猟子补丁包装 bus.send，
            # 发送后主动把报文馈送给 trace_writer，保证 TX 也被记录。
            self._install_tx_echo()
            logger.success(f"[TRACE] CAN 报文记录已启动: {self.trace_path}")
        except Exception as e:
            logger.error(f"[TRACE] 启动失败: {e}")
            self._trace_writer = None

    def _now_trace_ts(self) -> float:
        """返回与 trace 起始时间一致的绝对时间戳（单位: 秒）。

        使用 perf_counter 增量，保证 ASC 时间戳具备亚微秒级分辨率。
        """
        return self._trace_t0_wall + (time.perf_counter() - self._trace_t0_mono)

    def _make_trace_proxy(self, writer):
        """创建一个 Listener，在转发给 writer 前重写 RX 帧的 timestamp 为
        与启动 trace 同一时间基的单调时间。
        """
        diag_self = self

        class _TraceProxy(can.Listener):
            def on_message_received(self, msg):
                # 只重写 RX；TX 走 _send_with_echo 那边已给过统一时间戳
                if getattr(msg, "is_rx", True):
                    msg.timestamp = diag_self._now_trace_ts()
                writer.on_message_received(msg)

            def stop(self):
                # 不负责关闭底层 writer（由 _stop_trace 控制）
                pass

        return _TraceProxy()

    def _install_tx_echo(self):
        """包装 self.bus.send，发送后把报文同步写入 trace_writer。

        可重入：如果已装过则不重复包装。
        """
        if self.bus is None or self._trace_writer is None:
            return
        if getattr(self.bus, "_tx_echo_installed", False):
            return

        original_send = self.bus.send
        writer = self._trace_writer

        def _send_with_echo(msg, timeout=None, *args, **kwargs):
            result = original_send(msg, timeout, *args, **kwargs)
            try:
                # 统一时间基：走 trace 起始时刻 + monotonic 增量
                msg.timestamp = self._now_trace_ts()
                # 标识为 TX，ASC 记录为 Tx
                msg.is_rx = False
                writer.on_message_received(msg)
            except Exception as e:
                logger.debug(f"[TRACE] TX 回环写入失败: {e}")
            return result

        self.bus._original_send = original_send
        self.bus.send = _send_with_echo  # type: ignore[assignment]
        self.bus._tx_echo_installed = True

    def _uninstall_tx_echo(self):
        """恢复原始的 bus.send"""
        if self.bus is None:
            return
        if not getattr(self.bus, "_tx_echo_installed", False):
            return
        original = getattr(self.bus, "_original_send", None)
        if original is not None:
            self.bus.send = original  # type: ignore[assignment]
        try:
            delattr(self.bus, "_original_send")
        except Exception:
            pass
        self.bus._tx_echo_installed = False

    def _stop_trace(self):
        """停止 ASC 报文记录并 flush 到磁盘"""
        # 先恢复 bus.send，避免后续发送再调用已关闭的 writer
        self._uninstall_tx_echo()
        if self._trace_writer is None:
            return
        try:
            if self._notifier:
                # 优先移除代理 listener
                proxy = getattr(self, "_trace_proxy", None)
                if proxy is not None:
                    try:
                        self._notifier.remove_listener(proxy)
                    except Exception:
                        pass
                try:
                    self._notifier.remove_listener(self._trace_writer)
                except Exception:
                    pass
            self._trace_writer.stop()
            logger.info(f"[TRACE] CAN 报文记录已保存: {self.trace_path}")
        except Exception as e:
            logger.warning(f"[TRACE] 停止失败: {e}")
        finally:
            self._trace_writer = None
            self._trace_proxy = None

    # ── DBC 和循环消息功能 ──────────────────────────────────────

    def load_dbc(self, dbc_path: str):
        """
        加载 DBC 文件

        Args:
            dbc_path: DBC 文件路径
        """
        # 同一路径已加载则跳过，避免多次刷写时重复加载
        if self._dbc is not None and self._dbc_path == dbc_path:
            logger.debug(f"DBC 已加载，跳过重复加载: {dbc_path}")
            return

        # cantools 通过标准 logging 输出 "Overwriting message ..." 警告（同 frame id 冲突）。
        # 注意：实际记录器名为 "cantools.database.can.database" 等子记录器，
        # 而 logging.Filter 不会沿父→子继承，因此必须挂在所有相关子记录器或顶层 "cantools" 上，
        # 并同时给已存在的 handler 也加 filter，确保即使日志已传播到 root handler 也能被过滤。
        class _DropOverwriteMsg(logging.Filter):
            def filter(self, record):
                return "Overwriting message" not in record.getMessage()

        _filter = _DropOverwriteMsg()
        # 收集需要安装 filter 的目标：cantools 顶层 + 已注册的所有 cantools.* 子记录器
        target_loggers = [logging.getLogger("cantools")]
        for name in list(logging.Logger.manager.loggerDict.keys()):
            if name.startswith("cantools."):
                target_loggers.append(logging.getLogger(name))
        # root handler 也装一份，兜底处理日志向上传播后才被输出的情况
        for h in logging.getLogger().handlers:
            h.addFilter(_filter)
        for lg in target_loggers:
            lg.addFilter(_filter)

        try:
            self._dbc = cantools.database.load_file(dbc_path)
            # 加载后再次扫描可能新创建的 cantools.* 子记录器并挂上 filter（兜底）
            for name in list(logging.Logger.manager.loggerDict.keys()):
                if name.startswith("cantools."):
                    lg = logging.getLogger(name)
                    if _filter not in lg.filters:
                        lg.addFilter(_filter)
            self._dbc_path = dbc_path
            logger.success(f"DBC 文件已加载: {dbc_path}")
        except Exception as e:
            logger.error(f"加载 DBC 文件失败: {e}")
            raise
        finally:
            for lg in target_loggers:
                lg.removeFilter(_filter)
            for h in logging.getLogger().handlers:
                h.removeFilter(_filter)

    def start_cyclic_message(self, can_id: int, cycle_ms: int = 30, signals: Optional[Dict[str, any]] = None):
        """
        启动循环发送 CAN 消息（使用 python-can bus.send_periodic 调度）

        Args:
            can_id: CAN ID
            cycle_ms: 发送周期（毫秒）
            signals: 要设置的信号字典，如 {'ISysPwrMd': 0}
        """
        if not self.bus:
            logger.error("CAN 总线未连接，无法发送循环消息")
            return

        if not self._dbc:
            logger.error("DBC 文件未加载")
            return

        # 获取消息定义
        try:
            msg_def = self._dbc.get_message_by_frame_id(can_id)
        except KeyError:
            logger.error(f"DBC 中未找到 CAN ID 0x{can_id:03X}")
            return

        # 初始化数据
        initial_signals = {sig.name: 0 for sig in msg_def.signals}
        if signals:
            initial_signals.update(signals)

        data = bytes(msg_def.encode(initial_signals))
        period = cycle_ms / 1000.0
        msg = can.Message(
            arbitration_id=can_id,
            data=data,
            is_extended_id=False,
        )

        # 已存在则只更新数据/周期，避免中断发送
        if can_id in self._cyclic_tasks:
            existing = self._cyclic_tasks[can_id]
            self._cyclic_messages[can_id] = msg
            try:
                if hasattr(existing, "modify_data"):
                    existing.modify_data(msg)
                    logger.info(f"[CAN] 循环消息 0x{can_id:03X} 数据已更新（周期保持 {self._cyclic_periods.get(can_id, period)*1000:.0f}ms）")
                    return
            except Exception as e:
                logger.warning(f"[CAN] modify_data 失败，重建任务: {e}")
            # 不支持 modify_data 时回退为停止+重建
            self.stop_cyclic_message(can_id)

        try:
            # 启用 trace 时强制走软件线程周期任务，这样每帧都会走被包装的 bus.send，
            # ASC 里才能看到周期报文的 TX。
            if self._trace_writer is not None:
                from can.broadcastmanager import ThreadBasedCyclicSendTask
                task = ThreadBasedCyclicSendTask(
                    self.bus,
                    threading.Lock(),
                    [msg],
                    period,
                )
            else:
                task = self.bus.send_periodic(msg, period)
        except Exception as e:
            logger.error(f"[CAN] 启动循环消息 0x{can_id:03X} 失败: {e}")
            return

        self._cyclic_tasks[can_id] = task
        self._cyclic_messages[can_id] = msg
        self._cyclic_periods[can_id] = period
        logger.info(f"[CAN] 循环消息 0x{can_id:03X} 已启动 (周期 {cycle_ms}ms, 由 python-can 调度)")

    def update_signal(self, can_id: int, signal_name: str, value: any):
        """
        更新循环消息中的信号值

        Args:
            can_id: CAN ID
            signal_name: 信号名称
            value: 信号值
        """
        if not self._dbc:
            logger.error("DBC 文件未加载")
            return

        if can_id not in self._cyclic_messages:
            logger.error(f"循环消息 0x{can_id:03X} 未启动")
            return

        try:
            msg_def = self._dbc.get_message_by_frame_id(can_id)
            # 解码当前数据，更新信号，重新编码
            current_data = self._cyclic_messages[can_id].data
            current_signals = msg_def.decode(bytes(current_data))
            current_signals[signal_name] = value
            new_data = bytes(msg_def.encode(current_signals))
            new_msg = can.Message(
                arbitration_id=can_id,
                data=new_data,
                is_extended_id=False,
            )
            self._cyclic_messages[can_id] = new_msg
            task = self._cyclic_tasks.get(can_id)
            if task is not None and hasattr(task, "modify_data"):
                task.modify_data(new_msg)
            logger.debug(f"[CAN] 更新信号 {signal_name} = {value}")
        except Exception as e:
            logger.error(f"更新信号失败: {e}")
            raise

    def stop_cyclic_message(self, can_id: int):
        """
        停止指定的循环消息

        Args:
            can_id: CAN ID
        """
        task = self._cyclic_tasks.pop(can_id, None)
        if task is not None:
            try:
                task.stop()
            except Exception as e:
                logger.warning(f"[CAN] 停止循环消息 0x{can_id:03X} 失败: {e}")
            logger.info(f"[CAN] 循环消息 0x{can_id:03X} 已停止")
        self._cyclic_messages.pop(can_id, None)
        self._cyclic_periods.pop(can_id, None)

    def stop_all_cyclic_messages(self):
        """停止所有循环消息"""
        for can_id in list(self._cyclic_tasks.keys()):
            self.stop_cyclic_message(can_id)

    # ── 功能寻址方法 ──────────────────────────────────────────

    def send_functional_raw(self, data: bytes, wait_response: bool = False, timeout: float = 1.0) -> Optional[bytes]:
        """
        使用功能寻址发送原始数据

        Args:
            data: 要发送的数据
            wait_response: 是否等待响应
            timeout: 等待响应超时时间（秒）

        Returns:
            如果 wait_response=True，返回响应数据；否则返回 None
        """
        if not self.bus:
            logger.error("CAN 总线未连接")
            return None
        
        # 创建响应监听器并添加到 Notifier（避免被 ISO-TP 栈独占）
        listener = None
        if wait_response and self._notifier:
            listener = FunctionalResponseListener(self.response_id)
            listener.clear()
            self._notifier.add_listener(listener)
            logger.debug(f"Listener 已添加到 Notifier，等待响应 ID: 0x{self.response_id:08X}")
        elif wait_response:
            logger.warning("Notifier 未初始化，无法创建响应监听器")
        
        try:
            # 构造 ISO-TP 单帧（SF），数据长度 < 8
            if len(data) <= 7:
                frame_data = bytes([len(data)]) + data
                frame_len = self.fd_data_length if self.can_fd else 8
                frame_data = frame_data.ljust(frame_len, b'\x00')
            else:
                raise ValueError("功能寻址数据过长，仅支持单帧")

            msg = can.Message(
                arbitration_id=self.functional_can_id,
                data=frame_data,
                is_extended_id=True,
                is_fd=self.can_fd,
                bitrate_switch=self.bitrate_switch if self.can_fd else False,
            )
            self.bus.send(msg)
            logger.debug(f"功能寻址已发送: {data.hex()} (CAN ID: 0x{self.functional_can_id:08X})")

            if wait_response and listener:
                # 通过专用 Listener 接收响应，不会被 ISO-TP 栈抢占
                recv_msg = listener.get_response(timeout=timeout)
                if recv_msg:
                    # 解析 ISO-TP 单帧
                    pci = recv_msg.data[0]
                    if pci == 0 and len(recv_msg.data) >= 2:
                        frame_len = recv_msg.data[1]
                        response_data = bytes(recv_msg.data[2:2+frame_len])
                    else:
                        frame_len = pci & 0x0F
                        response_data = bytes(recv_msg.data[1:1+frame_len])
                    logger.debug(f"功能寻址响应: {response_data.hex()}")
                    return response_data
                logger.warning(f"功能寻址未收到响应 (超时 {timeout}s)")
                return None
            return None
        except Exception as e:
            logger.error(f"功能寻址发送失败: {e}")
            raise
        finally:
            # 清理：移除临时 Listener
            if listener and self._notifier:
                try:
                    self._notifier.remove_listener(listener)
                except ValueError:
                    pass  # Listener 已被移除

    def change_session_functional(self, session_type: int, wait_response: bool = True) -> Optional[bytes]:
        """
        功能寻址切换诊断会话 ($10)

        Args:
            session_type: 会话类型 (0x01=默认, 0x02=编程, 0x03=扩展)
            wait_response: 是否等待响应

        Returns:
            响应数据，期望 50 XX
        """
        # 10 XX (DiagnosticSessionControl)
        response = self.send_functional_raw(bytes([0x10, session_type]), wait_response=wait_response)
        if response:
            expected_sid = 0x50
            if response[0] == expected_sid:
                logger.info(f"功能寻址: 切换会话 0x{session_type:02X} 成功，响应: {response.hex()}")
            else:
                logger.warning(f"功能寻址: 切换会话响应异常，期望 0x50，收到 0x{response[0]:02X}")
        else:
            logger.info(f"功能寻址: 切换会话 0x{session_type:02X} 已发送")
        return response

    def tester_present_functional(self):
        """功能寻址 TesterPresent ($3E 80) - 抑制正响应，不等待"""
        # 3E 80 (TesterPresent with suppressPositiveResponse)
        self.send_functional_raw(bytes([0x3E, 0x80]), wait_response=False)
        logger.info("功能寻址: TesterPresent (3E 80)")

    def control_dtc_setting_functional(self, setting_type: int, wait_response: bool = True) -> Optional[bytes]:
        """
        功能寻址控制 DTC 设置 ($85)

        Args:
            setting_type: 设置类型 (0x01=on, 0x02=off)
            wait_response: 是否等待响应

        Returns:
            响应数据，期望 C5 XX
        """
        # 85 XX (ControlDTCSetting)
        response = self.send_functional_raw(bytes([0x85, setting_type]), wait_response=wait_response)
        if response:
            expected_sid = 0xC5
            if response[0] == expected_sid:
                logger.info(f"功能寻址: ControlDTCSetting 0x{setting_type:02X} 成功，响应: {response.hex()}")
            else:
                logger.warning(f"功能寻址: ControlDTCSetting 响应异常，期望 0xC5，收到 0x{response[0]:02X}")
        else:
            logger.info(f"功能寻址: ControlDTCSetting 0x{setting_type:02X} 已发送")
        return response

    def communication_control_functional(self, control_type: int, communication_type: int, wait_response: bool = True) -> Optional[bytes]:
        """
        功能寻址通信控制 ($28)

        Args:
            control_type: 控制类型 (0x00=enableRxAndTx, 0x03=disableRxAndTx)
            communication_type: 通信类型 (0x01=normalCommunicationMessages, 0x03=networkManagementCommunicationMessages)
            wait_response: 是否等待响应

        Returns:
            响应数据，期望 68 XX
        """
        # 28 XX YY (CommunicationControl)
        response = self.send_functional_raw(bytes([0x28, control_type, communication_type]), wait_response=wait_response)
        if response:
            expected_sid = 0x68
            if response[0] == expected_sid:
                logger.info(f"功能寻址: CommunicationControl 0x{control_type:02X} 0x{communication_type:02X} 成功，响应: {response.hex()}")
            else:
                logger.warning(f"功能寻址: CommunicationControl 响应异常，期望 0x68，收到 0x{response[0]:02X}")
        else:
            logger.info(f"功能寻址: CommunicationControl 0x{control_type:02X} 0x{communication_type:02X} 已发送")
        return response

    def change_session(self, session_type: int) -> Optional[services.DiagnosticSessionControl.InterpretedResponse]:
        """切换诊断会话 ($10)"""
        if not self.client:
            logger.error("诊断客户端未连接")
            return None
        try:
            response = self.client.change_session(session_type)
            if response.positive:
                logger.success(f"切换到诊断会话: 0x{session_type:02X}")
            return response
        except Exception as e:
            logger.error(f"切换诊断会话失败: {e}")
            raise

    def ecu_reset(self, reset_type: int = 0x01) -> Optional[services.ECUReset.InterpretedResponse]:
        """ECU 复位 ($11)"""
        if not self.client:
            logger.error("诊断客户端未连接")
            return None
        try:
            response = self.client.ecu_reset(reset_type)
            if response and response.positive:
                logger.success(f"ECU 复位成功: 0x{reset_type:02X}")
            return response
        except Exception as e:
            logger.error(f"ECU 复位失败: {e}")
            raise

    def clear_dtc(self, group: int = 0xFFFFFF) -> Optional[services.ClearDiagnosticInformation.InterpretedResponse]:
        """清除 DTC ($14)"""
        if not self.client:
            logger.error("诊断客户端未连接")
            return None
        try:
            response = self.client.clear_dtc(group)
            if response and response.positive:
                logger.success("故障码清除成功")
            return response
        except Exception as e:
            logger.error(f"故障码清除失败: {e}")
            raise

    def get_dtc_by_status_mask(self, status_mask: int = 0xFF):
        """按状态掩码读取 DTC 列表 ($19 02)"""
        if not self.client:
            return None
        try:
            return self.client.get_dtc_by_status_mask(status_mask)
        except Exception as e:
            logger.error(f"读取 DTC 失败: {e}")
            raise

    def get_number_of_dtc_by_status_mask(self, status_mask: int = 0xFF):
        """按状态掩码读取 DTC 数量 ($19 01)"""
        if not self.client:
            return None
        try:
            return self.client.get_number_of_dtc_by_status_mask(status_mask)
        except Exception as e:
            logger.error(f"读取 DTC 数量失败: {e}")
            raise

    def get_supported_dtc(self):
        """读取所有支持的 DTC ($19 0A)"""
        if not self.client:
            return None
        try:
            return self.client.get_supported_dtc()
        except Exception as e:
            logger.error(f"读取支持的 DTC 失败: {e}")
            raise

    def get_dtc_snapshot_by_dtc_number(self, dtc: int, record_number: int = 0xFF):
        """读取 DTC 快照 ($19 04)"""
        if not self.client:
            return None
        try:
            return self.client.get_dtc_snapshot_by_dtc_number(dtc, record_number)
        except Exception as e:
            logger.error(f"读取 DTC 快照失败: {e}")
            raise

    def get_dtc_extended_data_by_dtc_number(self, dtc: int, record_number: int = 0xFF, data_size: Optional[int] = None):
        """读取 DTC 扩展数据 ($19 06)"""
        if not self.client:
            return None
        try:
            return self.client.get_dtc_extended_data_by_dtc_number(dtc, record_number, data_size)
        except Exception as e:
            logger.error(f"读取 DTC 扩展数据失败: {e}")
            raise

    def read_data_by_id(self, did: int) -> Optional[bytes]:
        """按 DID 读取数据 ($22)"""
        if not self.client:
            return None
        try:
            response = self.client.read_data_by_identifier([did])
            if response and response.positive:
                if hasattr(response, 'service_data') and response.service_data is not None:
                    values = getattr(response.service_data, 'values', {})
                    if isinstance(values, dict) and did in values:
                        data = values[did]
                        if isinstance(data, bytes):
                            return data
                        elif isinstance(data, tuple) and len(data) > 0:
                            # struct 格式解码后返回 tuple，提取第一个元素
                            return data[0] if isinstance(data[0], bytes) else bytes(data[0])
                        else:
                            return bytes(data)
            return None
        except Exception as e:
            logger.error(f"读取 DID 0x{did:04X} 失败: {e}")
            raise

    def read_data_by_id_raw(self, did: int) -> Optional[bytes]:
        """
        按 DID 读取数据，返回原始响应数据（不进行解码）($22)
        
        此方法直接从响应报文中提取数据，不依赖 data_identifiers 配置，
        适用于 DID 长度可能变化的情况。
        
        Args:
            did: 要读取的 DID
            
        Returns:
            DID 数据（不含服务ID和DID本身），失败返回 None
        """
        if not self.connection:
            return None
        try:
            # 直接发送原始请求: 22 + DID(2字节)
            request = bytes([0x22, (did >> 8) & 0xFF, did & 0xFF])
            self.connection.send(request)
            
            # 接收响应
            response = self.connection.wait_frame(timeout=5)
            if response and len(response) >= 3:
                # 检查正响应: 62 + DID
                if response[0] == 0x62:
                    resp_did = (response[1] << 8) | response[2]
                    if resp_did == did:
                        # 返回数据部分（去掉服务ID和DID）
                        return response[3:] if len(response) > 3 else bytes()
                # 否定响应
                elif response[0] == 0x7F:
                    nrc = response[2] if len(response) > 2 else 0
                    logger.error(f"读取 DID 0x{did:04X} 收到否定响应 NRC: 0x{nrc:02X}")
                    return None
            return None
        except Exception as e:
            logger.error(f"读取 DID 0x{did:04X} 原始数据失败: {e}")
            raise

    def read_data_by_identifier_raw(self, did_list):
        """按 DID 读取数据（返回原始 response）($22)"""
        if not self.client:
            return None
        try:
            return self.client.read_data_by_identifier(did_list)
        except Exception as e:
            logger.error(f"读取 DID 失败: {e}")
            raise

    def request_seed(self, level: int):
        """请求安全访问种子 ($27 奇数)"""
        if not self.client:
            return None
        try:
            return self.client.request_seed(level)
        except Exception as e:
            logger.error(f"请求种子失败: {e}")
            raise

    def send_key(self, level: int, key: bytes):
        """发送安全访问密钥 ($27 偶数)"""
        if not self.client:
            return None
        try:
            return self.client.send_key(level, key)
        except Exception as e:
            logger.error(f"发送密钥失败: {e}")
            raise

    def communication_control(self, control_type: int, communication_type: int):
        """通信控制 ($28)"""
        if not self.client:
            return None
        try:
            return self.client.communication_control(control_type, communication_type)
        except Exception as e:
            logger.error(f"通信控制失败: {e}")
            raise

    def write_data_by_id(self, did: int, data: bytes) -> bool:
        """按 DID 写入数据 ($2E)"""
        if not self.client:
            return False
        try:
            response = self.client.write_data_by_identifier(did, data)
            return bool(response and response.positive)
        except Exception as e:
            logger.error(f"写入 DID 0x{did:04X} 失败: {e}")
            raise

    def start_routine(self, routine_id: int, data: Optional[bytes] = None):
        """启动例程 ($31 01)"""
        if not self.client:
            return None
        try:
            return self.client.start_routine(routine_id, data)
        except Exception as e:
            logger.error(f"启动例程失败: {e}")
            raise

    def stop_routine(self, routine_id: int, data: Optional[bytes] = None):
        """停止例程 ($31 02)"""
        if not self.client:
            return None
        try:
            return self.client.stop_routine(routine_id, data)
        except Exception as e:
            logger.error(f"停止例程失败: {e}")
            raise

    def get_routine_result(self, routine_id: int, data: Optional[bytes] = None):
        """查询例程结果 ($31 03)"""
        if not self.client:
            return None
        try:
            return self.client.get_routine_result(routine_id, data)
        except Exception as e:
            logger.error(f"查询例程结果失败: {e}")
            raise

    def tester_present(self):
        """TesterPresent ($3E)"""
        if not self.client:
            return None
        try:
            return self.client.tester_present()
        except Exception as e:
            logger.error(f"TesterPresent 失败: {e}")
            raise

    def tester_present_no_response(self):
        """TesterPresent ($3E 80) - 不等待响应"""
        if not self.connection:
            logger.error("诊断客户端未连接")
            return
        try:
            # 3E 80: TesterPresent with suppressPositiveResponse
            self.connection.send(bytes([0x3E, 0x80]))
            logger.debug("TesterPresent (3E 80) 已发送，不等待响应")
        except Exception as e:
            logger.error(f"TesterPresent 发送失败: {e}")
            raise

    def control_dtc_setting(self, setting_type: int, data: Optional[bytes] = None):
        """控制 DTC 设置 ($85)"""
        if not self.client:
            return None
        try:
            return self.client.control_dtc_setting(setting_type, data)
        except Exception as e:
            logger.error(f"控制 DTC 设置失败: {e}")
            raise

    # ── ECU 刷写服务 ──────────────────────────────────────────

    def request_download(self, memory_address: int, memory_size: int,
                         data_format: int = 0x00):
        """
        请求下载 ($34)

        Args:
            memory_address: 目标内存地址
            memory_size: 数据大小（字节）
            data_format: 数据格式标识符（默认 0x00，无压缩无加密）

        Returns:
            udsoncan Response 对象，包含 max_block_length
        """
        if not self.client:
            logger.error("诊断客户端未连接")
            return None
        try:
            memory_location = MemoryLocation(
                address=memory_address,
                memorysize=memory_size,
                address_format=32,
                memorysize_format=32
            )
            response = self.client.request_download(memory_location)
            return response
        except Exception as e:
            logger.error(f"请求下载失败: {e}")
            raise

    def transfer_data(self, block_sequence: int, data: bytes):
        """
        传输数据块 ($36)

        Args:
            block_sequence: 块序列号（1-255，循环）
            data: 数据块内容

        Returns:
            udsoncan Response 对象
        """
        if not self.client:
            logger.error("诊断客户端未连接")
            return None
        try:
            response = self.client.transfer_data(block_sequence, data)
            if response and response.positive:
                logger.debug(f"数据块 {block_sequence} 传输成功 ({len(data)} 字节)")
            return response
        except Exception as e:
            logger.error(f"数据块 {block_sequence} 传输失败: {e}")
            raise

    def request_transfer_exit(self):
        """
        请求传输退出 ($37)

        Returns:
            udsoncan Response 对象
        """
        if not self.client:
            logger.error("诊断客户端未连接")
            return None
        try:
            response = self.client.request_transfer_exit()
            if response and response.positive:
                logger.success("传输退出成功")
            return response
        except Exception as e:
            logger.error(f"传输退出失败: {e}")
            raise

    # ──────────────────────────────────────────────────────────

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.disconnect()
