import sys
sys.path.insert(0, '.')

def run_tests(client, runner):
    from test_runner import TestStatus

    runner.begin_test("读取 DID 0xF0F0", "读取 Boot 模式标识")
    try:
        data = client.read_data_by_id_raw(0xF190)
        if data is not None:
            value = data.hex() if isinstance(data, (bytes, bytearray)) else str(data)
            print(f"DID 0xF0F0 = {value}")
            runner.end_test(TestStatus.PASS, detail=f"DID 0xF0F0 = {value}")
        else:
            runner.end_test(TestStatus.FAIL, error_msg="读取 DID 返回空")
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))