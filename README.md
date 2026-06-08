# 勒索病毒基础排查收集器

一个面向 Windows 的只读勒索病毒应急排查工具。它用于在疑似中招后快速收集现场线索，并生成适合人工分析或交给 AI 辅助研判的本地报告。

> 注意：本工具不是解密器，不能保证恢复文件。它的目标是帮助判断“有没有现成解密器线索、有没有密钥残留可能、有没有原文件/快照可恢复、下一步应该怎么止损”。

## 项目特点

- 只读收集：不删除文件、不结束进程、不尝试解密、不运行可疑样本。
- 本地输出：默认不上传任何数据，结果保存在当前目录。
- 中文报告：生成 `triage_summary.md` 和 `ai_prompt.md`，便于直接阅读或交给 AI 分析。
- 低依赖：EXE 内嵌 PowerShell 脚本，调用系统自带 Windows PowerShell。
- 保留原脚本：同时提供 `ransomware_triage.ps1`，便于审计和直接运行。

## 适用场景

- 文件被异常加密、后缀被批量修改。
- 桌面或文件夹出现勒索信。
- 需要初步判断是否存在影子副本、云盘/Office 恢复痕迹、可疑启动项或近期可执行文件。
- 需要把现场信息整理成一份可交给安全人员或 AI 的材料。

## 不适用场景

- 不能替代专业取证和企业应急响应。
- 不能破解正确实现的强加密。
- 不负责清除病毒、恢复业务或自动隔离攻击者。

## 文件说明

| 文件 | 说明 |
| --- | --- |
| `RansomwareTriageCollector.exe` | 可直接运行的 Windows 收集器 |
| `ransomware_triage.ps1` | 原始 PowerShell 收集脚本 |
| `RansomwareTriageCollector_package.zip` | 打包好的 EXE、脚本和 README |
| `src/RansomwareTriageWrapper.cs` | EXE 包装器源码 |
| `README.md` | 项目说明 |

## 快速开始

建议先断网，然后尽量以管理员身份打开 PowerShell 或 CMD。

运行 EXE：

```powershell
.\RansomwareTriageCollector.exe
```

只收集最近 3 天的线索：

```powershell
.\RansomwareTriageCollector.exe -RecentDays 3
```

包含选定 Windows 事件日志：

```powershell
.\RansomwareTriageCollector.exe -RecentDays 3 -IncludeEventLogs
```

更深度扫描所有固定磁盘：

```powershell
.\RansomwareTriageCollector.exe -DeepScan
```

不生成 ZIP：

```powershell
.\RansomwareTriageCollector.exe -NoZip
```

也可以直接运行 PowerShell 脚本：

```powershell
powershell -ExecutionPolicy Bypass -File .\ransomware_triage.ps1
```

## 常用参数

| 参数 | 说明 |
| --- | --- |
| `-RecentDays 7` | 设置近期文件和日志排查窗口，默认 7 天 |
| `-IncludeEventLogs` | 收集选定 System、Defender、PowerShell 事件日志 |
| `-DeepScan` | 扫描所有固定磁盘，耗时更长 |
| `-NoZip` | 不生成结果压缩包 |
| `-OutputRoot 路径` | 指定输出目录 |
| `-MaxFilesPerRoot 数量` | 限制每个扫描根目录最多枚举的文件数 |
| `-HashLimit 数量` | 限制近期可执行类文件哈希计算数量 |

## 输出内容

工具会在当前目录创建类似下面的文件夹：

```text
ransomware-triage-YYYYMMDD-HHMMSS
```

主要输出：

| 文件 | 说明 |
| --- | --- |
| `triage_summary.md` | 中文摘要，列出高价值发现 |
| `ai_prompt.md` | 可复制给 AI 的中文分析提示词和证据摘要 |
| `data/*.json` | 详细结构化数据 |
| `*.zip` | 排查结果压缩包 |

## 会收集哪些线索

- 系统、磁盘、卷、网络连接和 Windows Defender 状态
- 当前进程、服务、计划任务、注册表启动项、启动文件夹
- 影子副本和常见恢复路径
- 近期文件、异常文件后缀、近期可执行类文件哈希
- 勒索信候选文件和短文本预览
- 可选事件日志样本

## 隐私提醒

报告可能包含主机名、用户名、本地路径、IP 地址、文件哈希、勒索信内容、进程命令行等敏感信息。发送给第三方 AI、安全人员或公开平台之前，请先检查并脱敏。

## 安全建议

- 如果机器仍在加密，优先断开网络。
- 如果可能需要专业内存取证，尽量不要立刻重启。
- 不要在保存证据前运行来历不明的解密器、清理工具或脚本。
- 优先查找离线备份、云盘版本历史、NAS 快照、Windows 影子副本。

## 从源码构建 EXE

本项目的 EXE 是一个 C# 包装器，会把 `ransomware_triage.ps1` 作为资源嵌入并调用系统 PowerShell。

在 Windows 上可使用 .NET Framework 自带的 `csc.exe` 编译：

```powershell
& C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe `
  /nologo `
  /target:exe `
  /platform:anycpu `
  /out:.\RansomwareTriageCollector.exe `
  /resource:.\ransomware_triage.ps1,ransomware_triage.ps1 `
  .\src\RansomwareTriageWrapper.cs
```

## 免责声明

本工具仅用于合法授权的安全排查、应急响应和数据恢复辅助判断。使用者应自行承担在目标环境中运行工具的风险，并确保遵守当地法律、组织制度和数据安全要求。

