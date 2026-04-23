# 对UDS规范中的RID 021E的相关测试

## RID作用描述

The InitiateExtendedReflash RID(0x021E) is used before initiating a programming session to encrypt and store the SESSION_KEY in Secure NVM for use after a return to DiagnosticSessionControl(0x10)
defaultSession(0x01) during the second part of ECU reprogramming. The
InitiateExtendedReflash RID is also used to store the one byte InitialSecurityAccessLevelPassed in
Secure NVM for use after a return to DiagnosticSessionControl(0x10) defaultSession(0x01)
during the second part of ECU reprogramming.

## 测试项

### 测试项一-校验021E已经在CTRS（Communication / Configuration Test Requirement Specification）中定义
- 10 03-物理请求
- 3E 80
- 
