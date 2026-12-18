# mhyemu

适用于GenshinImpact 2.8版本

绕过反作弊,已达到与win11系统的兼容

## 功能

- 通过模拟mhyprot2.sys来兼容win11系统。
- 本地代理监听 `127.0.0.1:25565`，将匹配的客户端 HTTPS 请求转发给配置的 HTTP 服务。开启代理时会将本地代理证书加入当前用户的 Windows 受信任根证书存储。
- 在游戏目录生成 `mhyemu.log`，每次启动重新记录。日志带本地时间（毫秒）、模块和线程 ID。代理记录请求方法、路径、响应状态、字节数和耗时。

## 使用

1. 将 `version.dll`、`version_orig.dll` 和 `mhyemu.json` 放在 `YuanShen.exe` 同级目录。
2. 编辑 `mhyemu.json`，将示例中的 `ip` 和 `port` 改为你的 HTTP 服务地址。

   ```json
   {
     "enable_proxy": true,
     "ip": "192.0.2.10",
     "port": 2888
   }
   ```

   `ip` 填 IPv4 地址，`port` 填 HTTP 服务端口。只需要启动兼容功能时，将 `enable_proxy` 设为 `false`。

3. 退出其他占用本机 `25565` 端口的代理，从游戏目录启动 `YuanShen.exe`。开启代理后，可在 `mhyemu.log` 中查看 `[MITM] ... listening` 和请求结果。

## 从源码构建

安装 Visual Studio（2022 或 2026）的「使用 C++ 的桌面开发」工作负载，**并确认同时安装了 Windows SDK**（安装器里「单个组件」→ Windows 11 SDK）。只有 C++ 工具链而缺少 SDK 时，编译会报 `C1083: 无法打开包括文件 windows.h`。

然后在项目目录运行 `build.bat`：

- 自动查找 VS 2026 / 2022（含 Build Tools）的 `vcvars64.bat`；
- 自动定位 Windows SDK 版本并显式加入 `INCLUDE` / `LIB`；
- 中间文件输出到 `build\`，产物为项目根目录的 `version.dll`；
- 若项目上一级目录存在 `YuanShen.exe`，自动复制 `version.dll` 和 `version_orig.dll` 过去，否则跳过并提示。

