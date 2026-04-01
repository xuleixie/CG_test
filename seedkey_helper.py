"""
32位 Python 辅助脚本，用于加载 32位 DLL 计算安全密钥

用法: python seedkey_helper.py <dll_path> <seed_hex> <security_level> [func_name] [param_count]
输出: KEY:<hex> 或 ERROR:<message>
"""
import sys
import ctypes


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
