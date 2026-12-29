# Dual-VFL Stage08dual — 原论文协议实现 / 统一任务复现

## 复现来源与边界

论文：Dual-VFL: An Efficient Dual-Server Verifiable Federated Learning Framework Resistant to Model Inconsistency Attacks,
IEEE Internet of Things Journal, 2026, DOI 10.1109/JIOT.2026.3730001。
按照正文 Algorithms 1–4 的四步，保留 TA、两个不合谋服务器和全部客户端。
这是依据论文算法独立实现的复现工程，不是作者发布的源代码，也不是复刻论文原始实验的所有数值。

| 原文机制 | 当前实现 |
|---|---|
| TA 初始化、秘密插值点、会话状态密钥、客户端与两服务器分别建立认证信道 | `trusted_setup`；TA 独立进程提供各角色公开密钥，向客户端分发秘密 A/B 及状态 HMAC 密钥，随后退出；X25519/HKDF/AES-GCM 实例化 |
| 本地状态校验、定点梯度/更新、每坐标三个新鲜独立均匀随机域元素 | `Client /train`, `quant`, `embed`；p=2^256−189，scale=2^16，正负有符号解码；检查保守无回绕界限 |
| 两服务器分别收到三个/两个域向量，通过认证信道交换上传集合，使用交集 | `Server /upload`, `/freeze`, `/agree`, `/exchange`, `/aggregate`；kmin=3；每个服务器仅保有自身收到的域向量 |
| 客户端分别收到两服务器聚合数据、插值恢复和检查秘密校验点，更新本地模型、状态标签与轮次 | `Client /result`, `/commit`, `recover`；未通过验证时保留原模型并停止；退出集合不再参与后续轮 |
| 服务器不知道有效点 A/B、HMAC 密钥和明文模型，无明文模型广播 | TA 仅向客户端提供相关秘密；服务器只上传/输出加密域元素和上下文，不参与明文恢复 |
| 论文使用固定任务中的客户端均值 | 独立重训 oracle 检查编码聚合及更新逐位一致（不计入在线时间） |

插值系数固定后缓存等价于原公式，32-byte 定宽域编码和认证加密是工程实现，不改变传输向量数量。
不加入额外签名、ZK、区块链、公审计或对论文威胁模型的增强；不为提高性能取消任何原协议步骤。 
真实 HTTP 独立进程不是物理分离的主机；TA 用可信本地 IPC 引导，测试编排器具有本机控制权限，只在轮外采集哈希/模型、评价和独立 oracle。不得据此声称实现了独立管理域的不合谋、防恶意主机快照回滚或完整隐私攻击证明。每个客户端状态在进程内连续维护，失败关闭，不支持恶意宿主回滚后的恢复。故障 gates 是单服务器/信道/状态错误测试，不代表穷尽所有攻击。

## 两种实验的区别
论文原实验（如 100 客户端、100 轮、batch 64、本地 5 epoch、lr 0.01、Dirichlet alpha 0.5）与当前横向统一设置不同。
本工程只运行统一任务：MNIST、5客户端、TinyCNN 6794 参数、冻结 v37 IID/Non-IID 分区与初始模型、每客户端 12000 样本、本地 epoch=1、batch=32、lr=.15、seed=2026、原论文的 p/scale；50轮。模型更新与 FedAvg 浮点轨迹可因定点编码不同而不同，oracle 要求与该方案自己的独立定点均值一致，不强制模型哈希与 VRAC/FedAvg 相等。通信是 32-byte 域元素，不使用 VRAC 密文打包。

## 在现有服务器运行
上传 zip 到 /root/VRAC/incoming（与现有 revisions/VRAC_v37 并列，不覆盖 VRAC）。
```bash
cd /root/VRAC/incoming
unzip -o VRAC_repro_stage08dual.zip
cd VRAC_repro_stage08dual
sha256sum -c SHA256SUMS
bash run_gates.sh
bash run_pilots.sh
bash run_main_50.sh
```
依赖现有 v33 Python 环境（cryptography、torch、torchvision），v37 冻结源码和资产、MNIST 数据，不使用 Java、Hardhat、IPFS 或额外服务器软件。
可覆盖环境变量 VRAC_HOME、VRAC_BASE、VRAC_PYTHON、VRAC_DEVICE、VRAC_DATA。
运行前核验代码 manifest；正式任务核验 v37 manifest，并共用 v37 锁，防止同时跑其他实验。
gates 运行十一种小型案例和一个 6794 维完整通信 fixture；pilot 运行 IID 与 Non-IID 各 3 轮并逐轮独立 oracle。
50轮必须有本版本 gates 与 pilots 的验收收据；异常立即退出，不回退或自动重试、不会产生伪造结果。

## 性能统计
- setup_s：TA 启动、角色初始化、密钥与秘密状态部署，一次性时间；不计每轮。
- wall_clock_s：从轮次初始化到客户端聚合检查、模型更新结束；包含本地训练、密码操作、HTTP 网络和必须验证；测试集评价、独立重训 oracle、导出文件、实验编排取证在该计时外。无独立公开审计功能，不能填写为真实的 0 秒审计。
- phase_wall：轮次各阶段实际墙钟；client_train/client_verify/servers：分实体计时；角色工作时间可能并行，不相加当作轮次时间。
- http_bytes：协议 HTTP 请求/响应的**实际消息体**之和，每条链路只计一次，包含 AEAD 和二进制结构的 metadata；不含 HTTP header、TCP/IP 或可信 bootstrap 的 IPC；不含测试控制 RPC（这些 RPC 只调度实际角色、采集状态）。
- bytes_by_direction：CLIENT/S0/S1 的发收方向；bytes_by_route：上传/集合交换/下发等操作；两者之和都必须等于 http_bytes。
- 全员在线时仅域向量理论下界：2 × 5 × 5 × 6794 × 32 = 10,870,400 B，约 10.3668 MiB/轮。实际 body 应略大。不是实测结果。
- 全部详细证据放在 outputs/repro_stage08dual，压缩包写至 exports/experiment_packages，保留 source.json、配置、setup、环境、分区、每轮模型、详细计时、通信及 oracle、SHA256SUMS 和源码副本。
- pilot 输出估计：setup + 第一轮 + 49×后两轮平均墙钟时间。另为测试集评价、启动与归档预留时间；仅估计，不当作正式实验结果。
- 50轮需在相同 GPU/CPU 和本地网络环境完成；当前包内 local_validation 文件是本环境协议 fixture，不是云服务器的 50轮训练或正式性能结果。

## 关于替代方案
FedAggVerify 的水印/模型所有权原论文机制不能在统一训练任务下完整达到验收，故其 Core 结果移出正式横向比较，仅保留历史资料。
优先复核 Zhang et al. (2026) *Secure aggregation with verifiability and robustness for privacy-preserving federated learning*, Knowledge-Based Systems, 115310, DOI 10.1016/j.knosys.2026.115310。公开摘要确认 MNIST/CIFAR-10、掩码、VSS、向量同态哈希、掉线及结果验证，但全文协议、角色、参数和代码未核实，暂不进入正式主图。
