# 按以下要求创建一个python文件，实现以下功能

加载一个32位的dll，其中有一个通过seed生成key的方法，方法名为GenerateKeyExOpt，
有8个参数，参数如下：

| 参数名称 | 参数中文描述 | 参数类型 |
|----------|------------|---------|
| `ipSeedArray` | 输入种子数据数组指针 | `POINTER(c_uint8)` |
| `iSeedArraySize` | 输入种子数组的字节长度 | `c_uint32` |
| `iSecurityLevel` | 安全访问级别 | `c_uint32` |
| `ipVariant` | 变体标识字符串（可为 NULL） | `c_char_p` |
| `ipOptions` | 选项配置字符串（可为 NULL） | `c_char_p` |
| `iopKeyArray` | 输出密钥数据缓冲区指针 | `POINTER(c_uint8)` |
| `iMaxKeyArraySize` | 输出密钥缓冲区的最大字节长度 | `c_uint32` |
| `oActualKeyArraySize` | 实际写入密钥的字节长度（输出） | `POINTER(c_uint32)` |
