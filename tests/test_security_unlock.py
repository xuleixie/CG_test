"""
安全解锁测试脚本
测试 UDS $27 安全访问服务（请求种子 + 发送密钥）

用法: python cli.py tests/test_security_unlock.py -r
"""

import sys
sys.path.insert(0, '.')
from seedkey_helper import compute_key_via_dll, SECURITY_LEVEL


def run_tests(client, runner):
    """
    安全解锁测试入口

    Args:
        client: DiagnosticClient 实例
        runner: TestRunner 实例
    """
    from test_runner import TestStatus

    # --- 测试 1: 切换扩展会话 ---
    runner.begin_test("切换扩展会话", "DiagnosticSessionControl 0x03")
    try:
        response = client.change_session(0x03)
        if response and response.positive:
            runner.end_test(TestStatus.PASS, detail="已切换到扩展会话 0x03")
        else:
            runner.end_test(TestStatus.FAIL, error_msg="会话切换响应非正响应")
            return
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))
        return

    # --- 测试 2: 请求安全种子 ---
    runner.begin_test("请求安全种子", f"SecurityAccess RequestSeed level=0x{SECURITY_LEVEL:02X}")
    seed = None
    try:
        response = client.request_seed(SECURITY_LEVEL)
        if response and response.positive:
            seed = response.service_data.seed
            seed_hex = format_hex(seed) if seed else "empty"
            runner.end_test(TestStatus.PASS, detail=f"种子: {seed_hex}")
        else:
            runner.end_test(TestStatus.FAIL, error_msg="请求种子响应非正响应")
            return
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))
        return

    # 如果种子全零，说明已解锁
    if seed and all(b == 0 for b in seed):
        runner.add_test_case(
            name="安全访问状态",
            description="检测到全零种子",
            status=TestStatus.PASS,
            detail="ECU 已处于解锁状态，跳过密钥发送",
        )
        return

    # --- 测试 3: 计算密钥 ---
    runner.begin_test("计算安全密钥", f"通过 DLL 计算密钥 ({SEEDKEY_DLL_PATH})")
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

    # --- 测试 4: 发送密钥 ---
    send_level = SECURITY_LEVEL + 1
    runner.begin_test("发送安全密钥", f"SecurityAccess SendKey level=0x{send_level:02X}")
    try:
        response = client.send_key(send_level, key)
        if response and response.positive:
            runner.end_test(TestStatus.PASS, detail="安全解锁成功")
        else:
            runner.end_test(TestStatus.FAIL, error_msg="发送密钥响应非正响应")
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))
