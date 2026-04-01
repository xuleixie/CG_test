"""
诊断客户端
基于 udsoncan 库提供高层诊断功能接口
"""

from typing import Optional, List, Dict
from loguru import logger
import can
from udsoncan.client import Client
from udsoncan.typing import ClientConfig
from udsoncan.connections import PythonIsoTpConnection
from udsoncan import services
from udsoncan.common.MemoryLocation import MemoryLocation

from isotp import Address, NotifierBasedCanStack, AddressingMode


class DiagnosticClient:
    """UDS 诊断客户端（基于 udsoncan）"""

    def __init__(self, channel: int = 0, bitrate: int = 500000,
                 app_name: str = 'CANalyzer',
                 source_address: int = 0xF1, target_address: int = 0xBE):
        self.channel = channel
        self.bitrate = bitrate
        self.app_name = app_name
        self.source_address = source_address
        self.target_address = target_address

        self.bus: Optional[can.BusABC] = None
        self._notifier: Optional[can.Notifier] = None
        self.connection: Optional[PythonIsoTpConnection] = None
        self.client: Optional[Client] = None
        self._isotp_stack: Optional[NotifierBasedCanStack] = None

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

        logger.info(f"初始化诊断客户端: channel={channel}, SA=0x{source_address:02X}, TA=0x{target_address:02X}")

    def connect(self) -> bool:
        """连接到 ECU (Vector + NormalFixed_29bits)"""
        try:
            # 创建 Vector CAN 总线
            self.bus = can.interface.Bus(
                bustype='vector',
                channel=self.channel,
                bitrate=self.bitrate,
                app_name=self.app_name,
                fd=False,
            )
            logger.success(f"CAN 总线连接成功: Channel {self.channel}")

            # ISO-TP 地址 (NormalFixed_29bits)
            tp_addr = Address(
                addressing_mode=AddressingMode.NormalFixed_29bits,
                source_address=self.source_address,
                target_address=self.target_address,
            )

            # Notifier
            self._notifier = can.Notifier(self.bus, [], timeout=0.1)

            # ISO-TP 协议栈
            self._isotp_stack = NotifierBasedCanStack(
                bus=self.bus,
                notifier=self._notifier,
                address=tp_addr,
                params={
                    'stmin': 20,
                    'blocksize': 8,
                    'tx_padding': 0,
                    'tx_data_length': 8,
                    'rx_flowcontrol_timeout': 1000,
                    'wftmax': 0,
                    'max_frame_size': 4095,
                    'can_fd': False,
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
