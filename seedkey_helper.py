"""
32位 Python 辅助脚本，用于加载 32位 DLL 计算安全密钥

用法 (命令行): python seedkey_helper.py <dll_path> <seed_hex> <security_level> [func_name] [param_count]
用法 (导入): from seedkey_helper import compute_key_via_dll
输出: KEY:<hex> 或 ERROR:<message>
"""
import sys
import os
import subprocess
import ctypes

# ==================== DLL 配置 ====================
# 工程根目录（本文件所在目录）
_PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))

# DLL 文件路径（默认使用工程内部 security_access_dll 目录）
SEEDKEY_DLL_PATH = os.environ.get(
    "DIAG_SEEDKEY_DLL",
    os.path.join(_PROJECT_ROOT, "security_access_dll", "SecurityDLL.dll"),
)
# DLL 函数名称
SEEDKEY_FUNC_NAME = os.environ.get("DIAG_SEEDKEY_FUNC", "GenerateKeyExOpt")
# 32 位 Python 解释器路径
# 优先级: 环境变量 DIAG_PYTHON32 > 工程内部 python32 目录 > 用户安装的 Python311-32
_DEFAULT_PYTHON32_CANDIDATES = [
    os.path.join(_PROJECT_ROOT, "python32", "python.exe"),
    os.path.join(
        os.environ.get("LOCALAPPDATA", r"C:\Users\Administrator\AppData\Local"),
        "Programs", "Python", "Python311-32", "python.exe",
    ),
]


def _resolve_python32_path() -> str:
    env_path = os.environ.get("DIAG_PYTHON32")
    if env_path:
        return env_path
    for candidate in _DEFAULT_PYTHON32_CANDIDATES:
        if os.path.isfile(candidate):
            return candidate
    # 都不存在时返回第一个候选项，由调用处给出友好报错
    return _DEFAULT_PYTHON32_CANDIDATES[0]


PYTHON32_PATH = _resolve_python32_path()
# 默认安全访问级别
SECURITY_LEVEL = int(os.environ.get("DIAG_SECURITY_LEVEL", "0x01"), 0)
# ================================================


def compute_key_via_dll(seed: bytes, security_level: int = None) -> bytes:
    """
    通过调用 32 位 Python 子进程加载 DLL 计算安全密钥
    
    Args:
        seed: 种子数据
        security_level: 安全访问级别，默认使用 SECURITY_LEVEL
        
    Returns:
        计算得到的密钥
        
    Raises:
        RuntimeError: 密钥计算失败
    """
    if security_level is None:
        security_level = SECURITY_LEVEL
        
    helper_path = os.path.abspath(__file__)

    if not os.path.isfile(PYTHON32_PATH):
        raise RuntimeError(
            f"未找到 32 位 Python 解释器: {PYTHON32_PATH}\n"
            f"请安装 32 位 Python 后通过环境变量 DIAG_PYTHON32 指定路径，"
            f"或将其放到工程的 python32/ 目录下。"
        )
    if not os.path.isfile(SEEDKEY_DLL_PATH):
        raise RuntimeError(
            f"未找到安全密钥 DLL: {SEEDKEY_DLL_PATH}\n"
            f"请通过环境变量 DIAG_SEEDKEY_DLL 指定路径。"
        )

    cmd = [
        PYTHON32_PATH, helper_path,
        SEEDKEY_DLL_PATH,
        seed.hex(),
        str(security_level),
        SEEDKEY_FUNC_NAME,
    ]

    result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
    output = result.stdout.strip()

    if output.startswith("KEY:"):
        return bytes.fromhex(output[4:])

    error = output if output.startswith("ERROR:") else result.stderr.strip()
    raise RuntimeError(f"密钥计算失败: {error}")


def main():
    if len(sys.argv) < 4:
        print(f"ERROR:参数错误，需要至少 3 个参数，得到 {len(sys.argv)-1} 个")
        sys.exit(1)

    dll_path = sys.argv[1]
    seed_hex = sys.argv[2]
    security_level = int(sys.argv[3])
    func_name = sys.argv[4] if len(sys.argv) > 4 else "GenerateKeyExOpt"
    # param_count = int(sys.argv[5]) if len(sys.argv) > 5 else 7
    param_count = 8  # 固定为8，兼容大多数DLL

    try:
        seed = bytes.fromhex(seed_hex)
    except ValueError as e:
        print(f"ERROR:种子格式错误: {e}")
        sys.exit(1)

    try:
        dll = ctypes.WinDLL(dll_path)
    except OSError as e:
        print(f"ERROR:加载DLL失败: {e}")
        sys.exit(1)

    try:
        func = getattr(dll, func_name)
    except AttributeError:
        print(f"ERROR:DLL未导出{func_name}函数")
        sys.exit(1)

    func.restype = ctypes.c_int32

    if param_count == 7:
        func.argtypes = [
            ctypes.POINTER(ctypes.c_uint8),  # ipSeedArray
            ctypes.c_uint32,                  # iSeedArraySize
            ctypes.c_uint32,                  # iSecurityLevel
            ctypes.c_char_p,                  # ipVariant (const char*)
            ctypes.POINTER(ctypes.c_uint8),  # iopKeyArray
            ctypes.c_uint32,                  # iMaxKeyArraySize
            ctypes.POINTER(ctypes.c_uint32), # oActualKeyArraySize
        ]
    elif param_count == 8:
        func.argtypes = [
            ctypes.POINTER(ctypes.c_uint8),  # ipSeedArray
            ctypes.c_uint32,                  # iSeedArraySize
            ctypes.c_uint32,                  # iSecurityLevel
            ctypes.c_char_p,                  # ipVariant (const char*)
            ctypes.c_char_p,                  # ipOptions (const char*)
            ctypes.POINTER(ctypes.c_uint8),  # iopKeyArray
            ctypes.c_uint32,                  # iMaxKeyArraySize
            ctypes.POINTER(ctypes.c_uint32), # oActualKeyArraySize
        ]
    else:
        print(f"ERROR:不支持的参数个数: {param_count}（仅支持 7 或 8）")
        sys.exit(1)

    seed_arr = (ctypes.c_uint8 * len(seed))(*seed)
    key_buf_size = max(64, len(seed) * 2)
    key_buf = (ctypes.c_uint8 * key_buf_size)()
    actual_size = ctypes.c_uint32(0)

    if param_count == 7:
        ret = func(
            seed_arr,
            ctypes.c_uint32(len(seed)),
            ctypes.c_uint32(security_level),
            None,  # ipVariant
            key_buf,
            ctypes.c_uint32(key_buf_size),
            ctypes.byref(actual_size),
        )
    else:  # param_count == 8
        ret = func(
            seed_arr,
            ctypes.c_uint32(len(seed)),
            ctypes.c_uint32(security_level),
            None,  # ipVariant
            None,  # ipOptions
            key_buf,
            ctypes.c_uint32(key_buf_size),
            ctypes.byref(actual_size),
        )

    if ret != 0:
        print(f"ERROR:{func_name}返回错误码: 0x{ret:08X}")
        sys.exit(1)

    key = bytes(key_buf[:actual_size.value])
    print(f"KEY:{key.hex()}")


if __name__ == "__main__":
    main()
