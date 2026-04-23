# Agent 指令 — 汽车诊断测试框架 (UDS over CAN)

> 完整项目文档见 [.github/copilot-instructions.md](.github/copilot-instructions.md)

## 快速上手

```bash
pip install python-can udsoncan python-isotp cantools loguru

# 运行测试并生成报告
python cli.py tests/test_security_unlock.py -r -o ./reports

# 指定通道和地址
python cli.py tests/test_CG3687_GB6002_flash_app.py --channel 0 --sa 0xF1 --ta 0xBE
```

详细命令参考: [docs/测试命令手册.md](docs/测试命令手册.md)

## 架构

| 文件 | 职责 |
|------|------|
| `cli.py` | 命令行入口，解析 `--channel/--sa/--ta` 参数 |
| `diagnostic.py` | `DiagnosticClient` — UDS 服务封装（change_session、security_access、request_download 等） |
| `test_runner.py` | `TestRunner` — 测试生命周期、TesterPresent 保活、结果收集 |
| `report_generator.py` | HTML 报告生成 |
| `seedkey_helper.py` | 通过子进程调用 32 位 Python 加载 DLL 计算安全密钥 |

## 测试脚本规范

所有测试脚本必须导出 `run_tests(client, runner)` 函数：

```python
import sys; sys.path.insert(0, '.')
from seedkey_helper import compute_key_via_dll   # ← 正确模块名，勿用 security_key

def run_tests(client, runner):
    from test_runner import TestStatus

    runner.result.test_title = "报告标题"
    runner.result.test_description = "测试说明"
    runner.result.preconditions = ["前置条件"]

    runner.begin_test("用例名称", "描述")
    try:
        resp = client.change_session(0x03)
        if resp and resp.positive:
            runner.end_test(TestStatus.PASS, detail="详情")
        else:
            runner.end_test(TestStatus.FAIL, error_msg="失败原因")
    except Exception as e:
        runner.end_test(TestStatus.ERROR, error_msg=str(e))
```

**关键约束**：
- `runner.run_test()` **不存在**，只能用 `begin_test()` / `end_test()` 对
- 必须 `from seedkey_helper import ...`，项目中部分旧文件错误使用了不存在的 `security_key` 模块

## CAN 地址

| 类型 | 格式 | 示例 |
|------|------|------|
| 功能寻址请求 | `0x10DBFEF1` | 固定 |
| 物理响应 ID | `0x14DA` + SA + TA | `0x14DAF1BE` |

注意：此项目使用 `0x14DA` 前缀（非标准 `0x18DA`）。

## 环境变量

| 变量 | 默认值 | 用途 |
|------|--------|------|
| `DIAG_SEEDKEY_DLL` | `C:\...\SecurityDLL.dll` | 安全密钥 DLL 路径 |
| `DIAG_PYTHON32` | `C:\...\Python311-32\python.exe` | 32 位 Python 路径 |
| `DIAG_SECURITY_LEVEL` | `0x01` | 安全访问级别 |
| `APP_FILE_PATH` | `mot_files/DemoAppl_sign.mot` | APP 固件文件 |
| `DBC_FILE_PATH` | `database/target_ICB.dbc` | CAN DBC 文件 |

## MOT 文件刷写流程

1. 扩展会话 → 清 DTC → 关闭通信
2. 安全访问（请求种子 → 计算密钥 → 发送密钥）
3. 编程会话 → 擦除分区（Routine `0xFF00`）
4. 请求下载 → 逐块传输 → 退出传输
5. 读取 DID `0xF0F1`/`0xF0F2` 验证结果

参见 [test_case_desc/test_GB6002_Gen_Boot_Requirements.md](test_case_desc/test_GB6002_Gen_Boot_Requirements.md)
