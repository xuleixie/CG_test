# Copilot Instructions — 汽车诊断测试框架 (UDS over CAN)

## 项目概述

这是一个用于 ECU 诊断测试的 Python 框架，基于 UDS (Unified Diagnostic Services) 协议通过 CAN 总线与 ECU 通信。

## 技术栈

- **Python 3.x** (安全解锁功能需要 32 位 Python 调用 DLL)
- **python-can** — CAN 总线通信
- **udsoncan** — UDS 协议实现
- **python-isotp** — ISO-TP 传输层
- **cantools** — DBC 文件解析
- **loguru** — 日志记录

## 安装依赖

```bash
pip install python-can udsoncan python-isotp cantools loguru
```

## 运行测试

```bash
# 基本测试
python cli.py tests/test_security_unlock.py -r -o ./reports

# 指定 CAN 通道和地址
python cli.py tests/test_CG3687_GB6002_flash_app.py --channel 0 --sa 0xF1 --ta 0xBE

# 安全解锁测试 (需要 DLL)
DIAG_SECURITY_LEVEL=0x01 DIAG_SEEDKEY_DLL=/path/to/dll python cli.py tests/test_security_unlock.py -r
```

## 架构组件

| 模块 | 职责 |
|------|------|
| `diagnostic.py` | UDS 客户端封装，提供 20+ 诊断服务方法 |
| `test_runner.py` | 测试生命周期管理、结果收集、TesterPresent 保活 |
| `cli.py` | 命令行入口和参数解析 |
| `report_generator.py` | HTML 测试报告生成 |
| `seedkey_helper.py` | 32 位 DLL 封装，用于种子/密钥计算 |

## 测试文件模式

所有测试脚本必须遵循：

```python
def run_tests(client: DiagnosticClient, runner: TestRunner):
    """测试入口点 — 由 TestRunner 调用"""
    
    # 使用 runner.run_test() 执行测试用例
    runner.run_test("测试名称", test_function, client)
```

### MOT 文件处理 (Motorola S-Record)

```python
def parse_mot_file(path: str) -> List[Tuple[int, bytes]]:
    """解析 MOT 文件，返回 [(地址, 数据)] 列表"""

def merge_records(records: List[Tuple[int, bytes]]) -> List[Tuple[int, bytes]]:
    """合并连续地址的数据块"""
```

## CAN 地址配置 (29 位扩展 ID)

| 类型 | 地址格式 | 示例 |
|------|----------|------|
| 功能寻址 | `0x10DBFEF1` | 广播请求 |
| 物理响应 | `0x18DA` + Tester_SA + ECU_SA | `0x18DAF1BE` (SA=0xF1, TA=0xBE) |

## 会话类型

- `0x01` — 默认会话
- `0x02` — 编程会话
- `0x03` — 扩展会话

## 关键 DID

| DID | 用途 |
|-----|------|
| `0xF0F0` | Boot 模式标识 |
| `0xF0F1` | 编程错误代码 |
| `0xF0F2` | 编程错误代码 (备用) |

## 刷写流程

1. 进入扩展会话 → 清除 DTC → 关闭通信
2. 请求种子 (安全访问)
3. 切换到编程会话
4. 擦除分区 (Routine 0xFF00)
5. 请求下载 → 传输数据块 → 退出传输
6. 读取编程错误代码验证

## 环境变量

| 变量 | 用途 |
|------|------|
| `DIAG_SECURITY_LEVEL` | 安全访问级别 (如 0x01) |
| `DIAG_SEEDKEY_DLL` | 种子/密钥 DLL 路径 |
| `DIAG_PYTHON32` | 32 位 Python 路径 |
| `APP_FILE_PATH` | 应用程序 MOT 文件路径 |
| `DBC_FILE_PATH` | CAN DBC 数据库路径 |

## 目录结构

```
database/      — CAN DBC 定义文件
mot_files/     — 固件 MOT 文件
reports/       — HTML 测试报告输出
test_case_desc/ — 测试用例描述文档
tests/         — 测试脚本
```

## 常见问题

### CAN 连接失败
- 确保已安装 Vector CAN 驱动
- 检查 CAN 通道配置

### ISO-TP 超时
- 调整 `update_client_config()` 中的 p2/p2* 参数

### 安全测试跳过
- 确认 DLL 路径和 32 位 Python 配置正确

## 编码规范

- 日志使用 `loguru` 的 `logger`
- 错误信息使用中文
- 测试结果状态：`PASS`, `FAIL`, `ERROR`, `SKIP`
- 文件编码：UTF-8
