"""
诊断测试运行器
负责加载和执行测试脚本，收集测试结果
"""

import importlib.util
import os
import threading
import time
import traceback
from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional
from loguru import logger


class TestStatus(Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    ERROR = "ERROR"
    SKIP = "SKIP"


@dataclass
class TestCase:
    """单个测试用例结果"""
    name: str
    description: str = ""
    status: TestStatus = TestStatus.PASS
    duration: float = 0.0
    detail: str = ""
    error_msg: str = ""


@dataclass
class TestResult:
    """整体测试结果"""
    script_name: str = ""
    test_title: str = "测试报告"  # 测试报告标题
    test_description: str = ""  # 测试场景描述（显示在报告顶部）
    preconditions: List[str] = field(default_factory=list)  # 测试前提条件
    cases: List[TestCase] = field(default_factory=list)
    start_time: float = 0.0
    end_time: float = 0.0

    @property
    def total(self) -> int:
        return len(self.cases)

    @property
    def passed(self) -> int:
        return sum(1 for c in self.cases if c.status == TestStatus.PASS)

    @property
    def failed(self) -> int:
        return sum(1 for c in self.cases if c.status == TestStatus.FAIL)

    @property
    def errors(self) -> int:
        return sum(1 for c in self.cases if c.status == TestStatus.ERROR)

    @property
    def skipped(self) -> int:
        return sum(1 for c in self.cases if c.status == TestStatus.SKIP)

    @property
    def duration(self) -> float:
        return self.end_time - self.start_time

    @property
    def success(self) -> bool:
        return self.failed == 0 and self.errors == 0


class TestRunner:
    """测试运行器"""

    def __init__(self, client):
        """
        Args:
            client: DiagnosticClient 实例
        """
        self.client = client
        self.result = TestResult()
        self._current_case: Optional[TestCase] = None
        self._case_start: float = 0.0
        self._tp_thread: Optional[threading.Thread] = None
        self._tp_stop_event = threading.Event()

    def start_tester_present(self, interval: float = 2.0):
        """
        启动 TesterPresent ($3E) 保活线程

        Args:
            interval: 发送间隔（秒），默认 2 秒
        """
        if self._tp_thread is not None and self._tp_thread.is_alive():
            logger.warning("TesterPresent 保活线程已在运行")
            return

        self._tp_stop_event.clear()

        def _tp_loop():
            logger.info(f"[3E] TesterPresent 保活已启动 (间隔 {interval}s)")
            while not self._tp_stop_event.wait(timeout=interval):
                try:
                    self.client.tester_present()
                    logger.debug("[3E] TesterPresent 发送成功")
                except Exception as e:
                    logger.warning(f"[3E] TesterPresent 发送失败: {e}")
            logger.info("[3E] TesterPresent 保活已停止")

        self._tp_thread = threading.Thread(target=_tp_loop, daemon=True)
        self._tp_thread.start()

    def stop_tester_present(self):
        """停止 TesterPresent ($3E) 保活线程"""
        if self._tp_thread is None or not self._tp_thread.is_alive():
            return
        self._tp_stop_event.set()
        self._tp_thread.join(timeout=5)
        self._tp_thread = None

    def begin_test(self, name: str, description: str = ""):
        """开始一个测试用例"""
        if self._current_case is not None:
            self.end_test(TestStatus.ERROR, error_msg="测试用例未正常结束")

        self._current_case = TestCase(name=name, description=description)
        self._case_start = time.time()
        # 使用调用方栈帧，日志行号显示为测试脚本中的调用位置
        logger.opt(depth=1).info(f"[TEST] 开始: {name}")

    def end_test(self, status: TestStatus = TestStatus.PASS,
                 detail: str = "", error_msg: str = ""):
        """结束当前测试用例"""
        if self._current_case is None:
            logger.warning("没有正在运行的测试用例")
            return

        self._current_case.status = status
        self._current_case.duration = time.time() - self._case_start
        self._current_case.detail = detail
        self._current_case.error_msg = error_msg
        self.result.cases.append(self._current_case)

        status_icon = {
            TestStatus.PASS: "PASS",
            TestStatus.FAIL: "FAIL",
            TestStatus.ERROR: "ERROR",
            TestStatus.SKIP: "SKIP",
        }[status]
        logger.opt(depth=1).info(
            f"[TEST] {status_icon}: {self._current_case.name} "
            f"({self._current_case.duration:.2f}s)"
        )
        # 只有失败或错误时才打印错误信息
        if error_msg and status in (TestStatus.FAIL, TestStatus.ERROR):
            logger.opt(depth=1).error(f"  错误: {error_msg}")

        self._current_case = None

    def add_test_case(self, name: str, description: str = "",
                      status: TestStatus = TestStatus.PASS,
                      detail: str = "", error_msg: str = ""):
        """直接添加一个完整的测试用例结果"""
        case = TestCase(
            name=name,
            description=description,
            status=status,
            detail=detail,
            error_msg=error_msg,
        )
        self.result.cases.append(case)
        logger.info(f"[TEST] {status.value}: {name}")

    def run_script(self, script_path: str) -> TestResult:
        """
        加载并执行测试脚本

        脚本必须定义 run_tests(client, runner) 函数

        Args:
            script_path: Python 测试脚本路径

        Returns:
            TestResult 测试结果
        """
        self.result = TestResult(script_name=script_path)
        self.result.start_time = time.time()

        logger.info(f"========== 开始执行测试脚本: {script_path} ==========")

        # 连接 ECU
        self.begin_test("连接 ECU", "建立 CAN/ISO-TP 连接")
        try:
            connected = self.client.connect()
            if connected:
                self.end_test(TestStatus.PASS, detail="ECU 连接成功")
            else:
                self.end_test(TestStatus.FAIL, error_msg="ECU 连接失败")
                self.client.disconnect()
                self.result.end_time = time.time()
                return self.result
        except Exception as e:
            self.end_test(TestStatus.ERROR, error_msg=str(e))
            self.client.disconnect()
            self.result.end_time = time.time()
            return self.result

        # 不自动启动 3E 保活（如需要可在测试脚本中手动调用 runner.start_tester_present()）
        # self.start_tester_present(interval=2.0)

        try:
            # 使用脚本文件名作为模块名，便于日志定位（取代固定的 "test_script"）
            module_name = os.path.splitext(os.path.basename(script_path))[0]
            spec = importlib.util.spec_from_file_location(module_name, script_path)
            if spec is None or spec.loader is None:
                raise ImportError(f"无法加载脚本: {script_path}")

            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)

            if not hasattr(module, 'run_tests'):
                raise AttributeError(
                    f"脚本 {script_path} 未定义 run_tests(client, runner) 函数"
                )

            module.run_tests(self.client, self)

        except Exception as e:
            logger.error(f"测试脚本执行异常: {e}")
            logger.error(traceback.format_exc())
            if self._current_case is not None:
                self.end_test(TestStatus.ERROR, error_msg=str(e))
            self.add_test_case(
                name="脚本执行",
                description="测试脚本执行过程",
                status=TestStatus.ERROR,
                error_msg=f"脚本执行异常: {e}",
            )
        finally:
            self.stop_tester_present()
            self.client.disconnect()
            logger.info("ECU 连接已断开")

        self.result.end_time = time.time()

        logger.info(f"========== 测试完成 ==========")
        logger.info(f"总计: {self.result.total} | "
                     f"通过: {self.result.passed} | "
                     f"失败: {self.result.failed} | "
                     f"错误: {self.result.errors} | "
                     f"跳过: {self.result.skipped} | "
                     f"耗时: {self.result.duration:.2f}s")

        return self.result
