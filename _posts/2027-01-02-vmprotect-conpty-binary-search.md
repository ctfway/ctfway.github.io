---
layout:     post
title:      "VMProtect 加壳程序的黑盒交互二分与去虚拟化路线"
subtitle:   "8 次机会刚好覆盖 0..100：ConPTY 实时交互，以及脱壳工具链梳理"
date:       2027-01-02 12:46:00 +0800
author:     "CTF之路"
header-img: "img/post-bg-2015.jpg"
catalog: true
tags:
    - Reverse
    - CTF
---

一道 64 位 Windows 程序，打开后是 100 轮猜数：每轮目标在 0~100，8 次机会，反馈只有 `lower than my think` / `higher than my think` 两种。静态侧看不到任何明文字符串——连 `flag{` 都搜不到。这篇把两件事放一起写：怎么绕开加壳用交互二分通关，以及如果反过来正面练 VMProtect 脱壳，现在的工具与路线是什么。

## 打开程序：先按正常人玩一遍

拿到程序先别急着拖进 IDA，双击运行，第一屏是一行中文：

```text
请按任意键继续. . .
```

这是 `system("pause")`。按任意键后才真正进入游戏：

```text
Just a eazy game,guess what I am thinking in 100 rounds!
Each number is between 0 and 100,and in each round,you have 8 chance to try
Round 1,please guess what i'm thinking:
```

输入 `50` 回车，反馈长这样：

```text
Round 1,please guess what i'm thinking:50
Your answer is lower than my think!Try again!
You have 7 more chances!

Round 1,please guess what i'm thinking:
```

意思是「你猜的比我想的小」，下一手往大猜；反过来若提示 `higher than my think`，就往小猜。猜中时不再报剩余次数，而是直接过关：

```text
Round 1,please guess what i'm thinking:75
Good,you have guessed what I am thinking successfully!
Round 2,please guess what i'm thinking:
```

如果 8 次机会全用完：

```text
You have 0 more chances!

Oops!You have used out your chance!
请按任意键继续. . .
```

到这一步，正常人的探索路径基本是：

1. 随手猜 50、25、75，确认反馈方向，看懂规则：0~100 的二分，每轮 8 次机会，共 100 轮。
2. 手打几轮就发现太慢——100 轮 × 平均 6~7 次 ≈ 六七百次输入，自然会想写脚本自动交互。
3. 用 `subprocess` 连上 stdin/stdout 一试，程序却一口气把 8 次机会判完并退出，中途读不到任何提示，脚本没法根据反馈调整下一次猜测。
4. 退一步把整串猜测一次性喂进去碰运气，跑两次又发现同一串输入的结果不一样：目标数是随机的，固定序列蒙不过去；但同一进程内的反馈始终单调，说明每轮目标在进程内是固定的。

所以这题肉眼看懂规则只要一分钟，门槛不在「猜数」，而在「怎么让程序一边跑一边把反馈交出来」。下面先看静态侧，再解决这个交互问题。

## 先做静态观测：确认壳的类型

不用急着上调试器，先解析 PE 头和节区熵，就能判断面对的是什么级别的保护：

| 项 | 实测值 | 含义 |
|---|---|---|
| PE | x64，12 节，5.41 MB | `.text`/`.data`/`.rdata` 等标准节 `RawSize` 全为 0，被掏空 |
| 导入表 / 资源目录 | 0 / 0 | 无 IAT，导入在运行时动态解析 |
| `.Ss~` | 2560 B，熵 0.160 | 壳 stub 数据 |
| `.;6g` | 5.40 MB，熵 7.899 | 加密/压缩载荷 |
| IDA 9.2 自动分析 | 322 个函数，63 个命名全是 `nullsub_*`，最大函数 `0x2a9f99`（≈2.8 MB） | 典型的 VMProtect 虚拟化巨型分发器，无可读符号 |

熵 7.899 加上无导入、掏空标准节、超大分发函数，基本可以断定是 VMProtect 级别的虚拟化壳，不是 UPX 那种压缩壳。字符串全部加密，静态搜不到提示语和 flag 格式。

## 黑盒侧：目标随机，但单次运行内固定

先验证一个关键前提：同一份输入跑两次，输出不一致；同一次进程内，反馈始终单调（先 `lower` 后 `higher`）。也就是**目标数每次运行随机生成，但一次运行里 100 轮的目标各自固定**。

这直接否掉了「跨多次运行夹逼、攒必胜前缀」的做法，必须在单个进程内实时读反馈、实时送下一次猜测。好在 0~100 共 101 个候选，标准二分最坏 7 次就能唯一确定，每轮 8 次机会刚好够用（2⁷ = 128 > 101）。8 次这个数字本身就是出题意图：预期解就是交互二分，壳只是拦静态分析。

## 交互工程上的三个坑

### 1. 匿名管道下 stdout 全缓冲

MSVC CRT 检测到 stdout 不是控制台时切到全缓冲，程序退出前读不到任何一行反馈。解法是 Windows ConPTY（`CreatePseudoConsole`），让子进程挂到伪控制台上，stdout 变成行级实时输出。

### 2. 子进程会继承父进程的标准句柄

`CreateProcessW` 只挂 `PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE` 还不够。若父进程 stdout 被重定向，子进程会继承这些句柄，直接绕过 ConPTY：输出跑到父控制台，stdin 立刻读到 EOF，被程序当成连续 8 个空猜测直接判负。必须显式置空：

```c
siex.StartupInfo.dwFlags |= STARTF_USESTDHANDLES;  // 0x00000100
siex.StartupInfo.hStdInput = NULL;
siex.StartupInfo.hStdOutput = NULL;
siex.StartupInfo.hStdError = NULL;
```

### 3. ConPTY 的 ANSI 重绘与同轮重复提示

伪控制台会输出 `\x1b[8;1H` 这类光标定位序列，还会重绘整行提示；同一轮每次猜测前又重复打印 `Round N,please guess what i'm thinking:`。若直接正则匹配提示行，很容易把「同轮重绘」误判成「进入下一轮」，造成猜测与反馈错位。

处理办法：读取线程清洗 CSI 序列（`\x1b\[[0-9;?]*[A-Za-z]`），尾部不完整的转义留到下次拼接；反馈只按 `Your answer is (lower|higher) than my think` 精确匹配，提示行仅当**轮号递增**时才算过关。

核心二分循环：

```python
for rn in range(1, 101):
    lo, hi = 0, 100
    for chance in range(1, 9):
        mid = (lo + hi) // 2
        g.send(str(mid))
        tag = g.wait_feedback(rn)   # 清洗 ANSI 后按反馈行匹配
        if tag == 'LOWER':          # 猜测 < 目标
            lo = mid + 1
        elif tag == 'HIGHER':       # 猜测 > 目标
            hi = mid - 1
        else:                       # 轮号递增或输出 flag
            break
```

跑满 100 轮后，程序输出一行 `Congratulations!This is the gift to you:`，拿到 `flag{54bc6bfa-324d-43fb-8053-5643d42c5b5a}`。

## 如果正面做逆向：难度在哪

纯静态逆向这题，**壳 8/10，算法 1/10**。业务逻辑本身只是随机数加大小比较，几乎不值得逆向；成本全部落在 VMProtect 上：

1. 过反调试、从运行时内存 dump 已解码镜像，重建 IAT / 重定位 / TLS / 资源；
2. 3.10+ 的解包器在运行时还会覆写文件补丁，「能 dump」不等于「能改」，必须新进程实跑验收；
3. 字符串运行时才解密，要定位解密函数或直接在输出点下断；
4. 若想拿到确定性预测，需要先看到 `srand`/`rand` 的种子来源，再脱掉虚拟化层。

用交互二分做属于「绕过壳」，用脱壳做才是「拆壳」——前者几分钟，后者按天计。但如果目标就是练 VMP，这题恰好是个不错的样本。

## VMProtect 脱壳与去虚拟化：当前思路与工具

2025–2026 年的主流实践是两条线并行：**仿真脱壳 + 导入修复**（只还原可加载 PE，不还原虚拟化语义），以及**把 VM 抬升到中间表示，靠编译优化折叠掉 VM 层**（去虚拟化）。纯手工 IDA 分析、基于字节签名的 handler 匹配在 3.8+ 上基本失效。

选工具前先确认目标 VMP 版本：3.7+ 引入 merged handler，3.10.5 加强了抗静态脱壳，3.11/3.12 继续强化代码虚拟化，工具与版本之间存在明显时间窗口。

### 一、脱壳 / 重建 PE

| 项目 | Star | 覆盖版本 | 特点 |
|---|---|---|---|
| [x86rc/vmp-lazy-unpack](https://github.com/x86rc/vmp-lazy-unpack) | 844 | 3.4–3.12 | 自研 x86 仿真器，不挂调试器，产出 dumped + IAT 修复 PE |
| [notsnakesilent/VMPStatic](https://github.com/notsnakesilent/VMPStatic) | 226 | 1.x–3.12+ | Go 实现，静态 LZMA + Unicorn 仿真，纯离线不执行目标 |
| [swapgs64/VMPeel](https://github.com/swapgs64/VMPeel) | 292 | 3.5–3.12 | 双引擎 `native`（VEH DEP/NX 陷阱，不挂调试器不 hook ntdll）+ `emu` |
| [0xnobody/vmpdump](https://github.com/0xnobody/vmpdump) | 1457 | 3.x x64 | VTIL 系老牌项目，2020 后停更，适合读原理 |

手工兜底组合：x64dbg + ScyllaHide + Scylla（IAT Autosearch → Dump → Fix Dump）+ PE-bear + DIE。手写 syscall 会绕过常规 API 断点，所以仿真路线这两年更受欢迎。

### 二、去虚拟化

| 项目 | Star | 路线 / 覆盖 |
|---|---|---|
| [NaC-L/Mergen](https://github.com/NaC-L/Mergen) | 973 | LLVM IR 优化去混淆/去虚拟化，维护活跃 |
| [JonathanSalwan/VMProtect-devirtualization](https://github.com/JonathanSalwan/VMProtect-devirtualization) | 1574 | 符号执行 + LLVM，纯函数级研究原型 |
| [vtil-project/VTIL-Core](https://github.com/vtil-project/VTIL-Core) | 1648 | x64 → VTIL 中间语言，NoVmp / VMPDump 底座 |
| [can1357/NoVmp](https://github.com/can1357/NoVmp) | 2258 | VTIL 静态去虚拟化，仅 3.0–3.5，PoC |
| [wallds/NoVmpy](https://github.com/wallds/NoVmpy) | 442 | NoVmp 的 Python 复刻，3.0–3.5 |
| [fjqisba/VmpHelper](https://github.com/fjqisba/VmpHelper) | 428 | IDA 插件辅助分析 VMP |
| [sexyiam/VMPLift](https://github.com/sexyiam/VMPLift) | 79 | handler 提升到 IDA/Ghidra，3.8–3.10 |

底座设施：[Unicorn](https://github.com/unicorn-engine/unicorn)（9731，CPU 仿真）、[Remill](https://github.com/lifting-bits/remill)（1975，x64 → LLVM IR）、[Triton](https://github.com/JonathanSalwan/Triton)（4419，符号执行），再配 Zydis 与 Z3。

> 以上 Star 数为 GitHub API 实时值，核验日期 2027-01-02。下载第三方 release 建议核对 SHA256，不要直接信任加速站产物。

### 三、练手路线：自产样本闭环

1. **造样本**：自己写 10~50 行 Win32 小程序，用 VMProtect 分层加壳（只 Pack / Mutation / Virtualization / Ultra），留原件与壳件对照。比直接啃别人的题高效得多。
2. **读机理**：`VMENTER → Dispatcher → Handler → VMEXIT`、滚动密钥 `VKEY`、`push r32; ret` 线程化分发、VM 上下文与原生栈共用双栈帧。参考 VMP 3.5.1 泄露源码的 `intel.cc` / `processor.cc`。
3. **手工脱壳**：3.5–3.9 样本走 x64dbg + ScyllaHide，重点练导入归因、TLS/资源/重定位修复、新进程实跑验收。
4. **仿真脱壳**：上 `vmp-lazy-unpack` / `VMPStatic` / `VMPeel`，绕开反调试对抗，理解「重建装载状态」而不只是「找 OEP 右键 dump」。
5. **去虚拟化**：先从纯函数级符号执行入手，再上 Mergen + Remill 的 LLVM 折叠或 VTIL 系。
6. **前沿**：3.11/3.12 暂无公开成熟的一键方案，可跟 [Mon3tr-QwQ/EzVMP-Sample](https://github.com/Mon3tr-QwQ/EzVMP-Sample)（1）以及看雪、吾爱破解上 2026 年底的 3.9.4 Ultra / 3.12 实测讨论。官方 3.10.5 起专门对抗静态脱壳，老工具失效属正常。

拿文中这类样本练手，最务实的起手式是先跑仿真脱壳复原 PE 与 IAT，能在 IDA 里看到 `srand`/`rand` 与字符串解密逻辑，就算完成一次完整训练；不要一上来硬刚 3.12 Ultra。

## 小结

这题名义上归 Reverse，实际是交互题：VMProtect 拦的是静态分析，不拦黑盒输入。8 次机会恰好像征了出题边界——先判断「能不能交互拿反馈」，再决定「要不要正面拆壳」，比无脑上调试器省事得多。

反过来，若目标是练 VMP，仿真脱壳 + 自产样本对照是目前性价比最高的入口；去虚拟化则建议等栈帧与 handler 模型摸清后再碰。
