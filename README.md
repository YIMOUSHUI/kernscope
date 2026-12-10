# KernScope

KernScope 是基于 eBPF CO-RE 与 C++17 的 Linux 内核观测工具。它覆盖事件传输、内存分配、调度与中断归因、Off-CPU 阻塞剖析。同一套探针源码在 Ubuntu x86_64 Linux 6.8 和 RK3576 ARM64 Linux 6.1.99 上完成验证，并用于 IMX415 + YOLOv8 + RTSP 的 1080p@60FPS 视觉系统。

## 实测成果

| 模块 | 可复核结果 |
| --- | --- |
| M1 · 跨架构事件传输 | x86_64 两组各 5 秒且均为零丢包，RingBuffer 与 PerfBuffer 分别记录 62 和 30,986 次乱序，后者乱序条数约为前者的 500 倍。RK3576 上 RingBuffer 开启 ARM64 JIT 后，接收吞吐提升 16.7%，两组均零丢包。 |
| M2 · 内存生命周期 | 内核聚合达到 x86_64 **619.76 万次/s**、RK3576 **431.03 万次/s**，两组采集进程 CPU 时间分别降低 **99.92%**、**99.84%**。双平台均识别出 256/256 个刻意保留的报文对象，该场景内核符号解析率均为 100%。跨核释放后，测试报文对象无残留。 |
| M3 · 调度与中断归因 | RK3576 视觉满载 15 秒复测中，`VISION_RT_TUNE=0 → 1` 的调度 P99 从 **256 降至 64 µs**，最大值从 **1,509.9 降至 467.0 µs**。调优态对照中，传统 `ftrace` 读端处理 **190.19 MB** 逐事件文本并耗用 **12.48 s CPU**，M3 的逐事件文本量为 **0 MB**，采集进程耗用 **7.41 ms CPU**，降幅 **99.94%**。 |
| M4 · Off-CPU 双栈 | RK3576 视觉进程 10 秒采样中，采集器占单核 **约 0.14%**，恢复了 `V4L2Capture` 的 `ppoll` 等帧路径及 `TelemetryQueue` 的 `futex` 条件变量等待路径。两条调用链均解析至 ARM64 内核的 `el0_svc`。 |

原生构建已验证 libbpf 0.5.0 与 1.4.0。旧版 libbpf 无法解析完整目标 BTF 时，加载器可使用 `bpftool gen min_core_btf` 提取探针所需的类型，再执行 CO-RE 重定位。

## 架构

```mermaid
flowchart LR
    subgraph K["内核态 · eBPF CO-RE"]
        M1["M1 · sched_switch 事件"]
        M2["M2 · kmem / vmscan"]
        M3["M3 · 调度 / 硬软中断"]
        M4["M4 · Off-CPU 双栈"]
    end
    subgraph B["BPF Maps"]
        Hash["全局 HASH · 跨核配对与聚合"]
        IRQ["按 CPU 索引的 ARRAY · 中断累计时间"]
        Hist["PERCPU_ARRAY · 计数与对数直方图"]
        Stack["STACK_TRACE · 用户态 / 内核态地址栈"]
        Ring["RingBuffer · 事件与超阈值快照"]
        Perf["PerfBuffer · M1 对照通道"]
    end
    subgraph U["用户态 · C++17"]
        Loader["libbpf Skeleton · BTF 适配与采集"]
        Symbols["kallsyms / ELF64 · 符号解析"]
        Out["JSON / 折叠栈 / 交互式 SVG"]
    end
    M1 --> Ring & Perf & Hist
    M2 --> Hash & Hist & Stack & Ring
    M3 --> Hash & IRQ & Hist & Ring
    M4 --> Hash & Hist & Stack & Ring
    Hash & IRQ & Hist & Stack & Ring & Perf --> Loader
    Loader --> Symbols --> Out
    Loader --> Out
```

### M1 · 事件传输与对账

`sched_switch` tracepoint 将同一事件 ABI 写入 RingBuffer 或每 CPU 的 PerfBuffer，并记录提交、丢失与读端收到的事件数。读端以已消费事件的最大时间戳为基准统计乱序，PerfBuffer 允许内核原始记录的尾部对齐填充。M1 的 `--pid` 匹配切换事件中的 Linux TID。M2–M4 使用 `--pid` 筛选 TGID，并提供 `--tid` 缩小范围。

### M2 · 内存分配与释放

六个 `kmem` / `vmscan` tracepoint 覆盖分配、释放、页活动与直接回收。Stream 模式传送事件供用户态配对。Kernel 聚合模式用全局哈希按分配地址追踪生命周期，使释放可在另一颗 CPU 上完成配对。每 CPU 计数器保存统计，RingBuffer 仅在启用告警且达到阈值时发出快照。老化后仍存活的对象列为候选，需结合调用栈与业务生命周期判读。

### M3 · 唤醒等待与中断归因

`sched_waking` 与 `sched_switch` 配对得到唤醒至运行的等待时间。`sched_wakeup` 更新唤醒选核与对应电表起点。正常样本只更新每 CPU 直方图，达到阈值才发送尖峰快照。硬、软中断在每颗核上独立累计，软中断耗时扣除嵌套硬中断。同核用两次抄表差值归因并以总等待封顶，迁移时只在同核快照可用的区间计算中断贡献。`prev_comm` 记录切换前任务，剩余等待是扣除中断后的估计值。

### M4 · 阻塞剖析与双栈火焰图

`raw_tp/sched_switch` 在任务阻塞切出时记录 S/D 态和双栈，在任务下次上 CPU 时按 TGID、状态与栈 ID 聚合耗时。强制抢占和 `TASK_RUNNING` 不计入阻塞。用户态保留进程存活期间的 `/proc/<tgid>/maps` 快照，以 ELF64 `PT_LOAD`、符号表和映射偏移解析 PIE 与共享库，内核帧通过 `/proc/kallsyms` 解析。内核聚合默认关闭告警，RingBuffer 流量为零。退出时尚未恢复运行的任务单独计入 `pending_at_stop`。

## 双平台实测与视觉归因

| 场景 | Ubuntu x86_64 · Linux 6.8 | LubanCat-3IO · RK3576 ARM64 |
| --- | --- | --- |
| M1 · 传输量 | 5 秒 RingBuffer 2,742,800 条，PerfBuffer 2,403,954 条 | 3 秒 JIT 349,362 条、解释器 299,427 条，约 116,453 对 99,808 条/s |
| M2 · Stream → Kernel 聚合 | 采集进程 CPU 4.585221 s → 3.461 ms，事件率 411.03 → 619.76 万次/s | 采集进程 CPU 2.862656 s → 4.581 ms，事件率 223.60 → 431.03 万次/s |
| M3 · 合成负载 | CPU 竞争捕获 2,000 个尖峰并识别 `m3_cpu_hog` | CPU 竞争捕获 2,000 个尖峰，软中断场景识别 `NET_RX`，同一窗口记录 24,212 次硬中断 |
| M4 · 混合阻塞 | S 态 6,212 次、D 态 4,462 次，内核/用户态符号解析率 100% / 66.67% | S 态 7,624 次、D 态 899 次，内核/用户态符号解析率 100% / 43.33% |

RK3576 运行自编译 **6.1.99-rk3576 #11** 精简内核，启用 `CONFIG_DEBUG_INFO_BTF` 和 `CONFIG_BPF_JIT`。归档时核对的 ARM64 `Image` 为 33,157,632 B（31.62 MiB），`vmlinux` 的 `.BTF` 段为 5,258,649 B。

在同一 1080p@60FPS 推流与 `stress-ng --cpu 6` 工况下，M3 以 100 µs 阈值采集 `gatewayd` 的全部线程。两个 15 秒窗口分别记录 14,518 和 9,859 次唤醒配对，尖峰数从 278 降至 71，两组 RingBuffer 均零丢包。P99 取对数直方图桶上界，最大值来自实际样本。

调优态最大尖峰出现在 CPU0 的 `ai_worker`，切换前任务为 `swapper/0`。467.030 µs 等待中，硬中断累计 **221.777 µs**，其中记录到的 `rkisp_hw` 最近一段为 **203.427 µs**。软中断 `TASKLET` 占 **236.378 µs**。硬、软中断合计占等待的 **98.1%**。

`ftrace` 对照连续读取六类事件的文本流。M3 在内核中汇总普通样本，仅把尖峰及统计写入 JSON，不生成逐事件文本。表中 CPU 时间为对应读端或采集进程的用户态与系统态之和。M2 的双模式数据来自合成负载，真实视觉进程的长稳内存体检尚待单独验证。

### 火焰图

宽度表示累计线程阻塞时间。GitHub 网页提供静态预览。克隆或下载 SVG 后直接用浏览器打开，可悬停查看时间与占比、点击放大并搜索关键词。

**RK3576 · 真实视觉进程**

![RK3576 视觉进程 Off-CPU 火焰图](docs/images/rk3576_vision_offcpu.svg)

**Ubuntu x86_64 · 锁竞争、同步写回与周期等待**

![x86_64 混合负载 Off-CPU 火焰图](docs/images/x86_mixed_offcpu.svg)

## 目录

```text
bpf/          M1–M4 CO-RE 探针
include/      事件 ABI 与内核/用户态共享类型
src/          C++17 加载器、采集、符号解析与 SVG 导出
tools/        可重放验收负载
tests/        无 root ABI、解析与归因逻辑测试
cmake/        构建辅助脚本与 ARM64 交叉工具链
scripts/      真机验收与 ARM64 静态依赖构建
docs/images/  两张精选火焰图
```

## 构建与使用

### Ubuntu x86_64

需要 C++17 编译器、CMake 3.18+、`pkg-config`、libbpf 开发包、支持 BPF 目标的 Clang、`llvm-strip` 与 `bpftool`。默认从本机 `/sys/kernel/btf/vmlinux` 生成探针的 BTF 头文件。使用旧版 libbpf 的兼容回退时，`bpftool` 需支持 `gen min_core_btf`。

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

独立 libbpf 1.4.0 使用含 `libbpf.pc` 的安装前缀。将命令中的前缀换成实际安装目录。

```bash
cmake -S . -B build-libbpf14 -DCMAKE_BUILD_TYPE=Release \
  -DKERNSCOPE_LIBBPF_PREFIX=/path/to/libbpf-1.4.0
cmake --build build-libbpf14 --parallel
ctest --test-dir build-libbpf14 --output-on-failure
```

CTest 无需 root。实机验收需要加载和挂载 eBPF 探针，可将命令最后一个参数换为准备好的构建目录。

```bash
sudo bash scripts/m1_verify.sh "$PWD/build"
sudo bash scripts/m2_verify.sh "$PWD/build"
sudo bash scripts/m3_verify.sh "$PWD/build"
sudo bash scripts/m4_verify.sh "$PWD/build"
```

### RK3576 ARM64

宿主机需安装 `aarch64-linux-gnu-gcc`、`aarch64-linux-gnu-g++` 和上述 BPF 工具。依赖脚本将 ARM64 的 libbpf、libelf 与 zlib 静态库安装到仓库外的 `~/kernscope-deps-arm64`。CMake 从板端对应的 BTF 生成 ARM64 skeleton。发布包包含四个采集器、三个负载程序和验收脚本。采集器的动态依赖由板端标准系统库提供。

```bash
bash scripts/build_arm64_deps.sh
cmake -S . -B build-arm64 -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_TOOLCHAIN_FILE=cmake/toolchain-aarch64.cmake \
  -DKERNSCOPE_VMLINUX_BTF="$HOME/linux/lubancat-kernel-rk3576/vmlinux"
cmake --build build-arm64 --target deploy-rk3576 --parallel
scp -r build-arm64/deploy-rk3576 cat@192.168.137.118:~/
```

登录开发板后，进入部署目录执行验收。脚本使用 Bash 和 Python 3，保存各场景的 JSON、折叠栈和 SVG，退出时恢复原始 JIT 开关。板上若有 `bpftool`，脚本会额外核对前后探针 ID。

```bash
cd ~/deploy-rk3576
sudo bash m5_board_verify.sh
```

在板上采集正在运行的视觉程序时，可以直接按进程 TGID 筛选。下面两条命令分开执行，以分别采集调度与阻塞。

```bash
sudo ./kernscope_m3 --pid "$(pidof -s gatewayd)" --duration 15 --thresh-us 100 \
  --json-out m3_vision.json
sudo ./kernscope_m4 --pid "$(pidof -s gatewayd)" --duration 10 \
  --json-out m4_vision.json --folded-out vision.folded --svg-out vision.svg
```
