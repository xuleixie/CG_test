# 测试用例描述

## 需求规范

在GB6002 bootloader规范中有以下

创建一个新的测试脚本，名称为test_GB6002_Gen_Boot_Req.py，执行以下测试步骤：

1. 读取F0 F0的did，确保ECU进入到boot模式；
2. 直接执行send key操作，发送12个字节的有效key，期望响应时NRC12或NRC7F
3. 进行编程前的准备，依次发送以下请求：进入扩展会话，tester present(3E 80)，清除dtc,关闭通信，期望的响应均为积极响应
4. 请求种子，期望种子为31个字节的全00
5. 切换到编程会话
6. 擦除app分区
7. 发送请求下载的服务请求，app文件路径为C:\Users\Administrator\Desktop\DemoAppl_sign.mot 期望积极响应；
8. 传输数据，期望积极响应
9. 退出
10.读取Programming Error Code（F0 F1），期望结果为00 00