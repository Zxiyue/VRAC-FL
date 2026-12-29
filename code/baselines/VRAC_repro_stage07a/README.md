# Stage07A — FLBL2 原论文中间件复现与共同任务验收

## 1. 依据及复现等级
Bayan, Mukhambetiyar, Yazici. FLBL2: Real-world Layer-2 blockchain auditing for federated learning on edge hardware. FGCS 189 (2027) 108931, DOI 10.1016/j.future.2026.108931. 用户提供的 FLBL2-main.zip 及 PDF 是本阶段依据。author/ 保留原始作者源码的相关子集，AUTHOR_SHA256SUMS 逐文件校验且与原 zip 字节相同。未修改 FLBL2.sol、ABI、blockchain.py、ipfs_storage.py。未复制结果大文件或私钥。author_evidence/summary.json 由作者历史 CSV 重算，不能作为本项目实测或已重新联网验证的结果。

本工程是 **作者原始中间件 + 原 Solidity 合约 + 真实本地 EVM + 真实离线 Kubo + 统一 MNIST 适配**。不是 Base 主网、物理 Raspberry Pi、HAR 原任务的完整重跑，也不是公共 IPFS 网络。原论文环境还需要 10 个 Pi、Flower、MHEALTH/UCI-HAR 原始数据、Pinata、Base 节点/独立钱包。Stage07A 不要求钱包、Pinata 凭据或支付费用，不使用公链。

- Baseline: 从作者原代码调用 IPFS 同步 pin、每笔估 gas、每笔 gas price、fire-and-wait、每轮 verifyChain。
- Optimized: 作者原代码的按类型 gas cache、按轮 gas price、后台 pin（仍在轮内 join）、窗口结束 verifyChain（论文口径）。优化版**不把 CID 写入 calldata**，关联使用 session map（论文 §4.2.1 自述）。不得将其等同于 baseline 的直接 CID 绑定。
- 作者 server_app.py 的 evaluate_fn 在 wrapper 之外另有无条件 verify_chain()（包括 round 0），与论文 O4 不一致。默认 --verification-policy paper 只调用作者 wrapper 内部检查及结束检查；--verification-policy author-app 再执行外层同样的调用（这是对原始外层调用次数的适配，非完整 Flower runtime）。
- FLBL2.sol 的 verifyChain 仅检查相邻记录的哈希指针。独立审计额外读取交易 calldata、事件、存储记录及 Kubo 数据，重新计算哈希、CID、检查预期序列。此审计属于评测器，不修改原协议、不持有训练私钥参与验证。作者 owner 有权提交任意 round/type/data，不能证明恶意 CS 聚合正确。负例：在 fixture 成功验收后，以 owner 额外写入重复 round 和虚假元数据，检查 verifyChain 仍为 true；不计入正常统计。另检测未授权调用与人工内容变更后的 CID 不匹配。
- 每轮 LOCAL/VOTE/GLOBAL 各一笔，round 0 GLOBAL 一笔，另有部署 genesis。LOCAL = 所有客户端训练统计，VOTE = loss mean+population std 记录，标记不改变聚合权重、不排除客户端。GLOBAL = 模型与评价指标。3+1 写入与四种 pin 遵循作者代码；pin 失败直接令验收 FAIL 而不静默省略证据。
- 传送明文模型，非加密聚合。不得称为具备 VRAC-FL 的恶意服务器检测/门限隐私/掉线恢复能力。用于区块链审计和端到端开销/功能比较，非等安全目标的纯密码聚合对比。

## 2. 部署
上传解压到 /root/VRAC/incoming/VRAC_repro_stage07a。保留 v37 冻结项目及已有 Python，使用 v37 的 Hardhat 模块。需要 node/npm、Kubo 二进制 ipfs（PATH 可见）。先检查：
```bash
command -v ipfs || true
ipfs version || true
/usr/bin/node -v
npm -v
/root/VRAC/.venvs/v33/bin/python --version
```
如果 ipfs 不存在，安装 Kubo 官方 Linux 发行版（二进制放到 PATH；不必启动系统服务，不必操作已有 IPFS 仓库）。如果云环境不能下载，先提供前置检查结果，将依赖离线包单独部署。不要以假的 IPFS 哈希存储代替 Kubo。
```bash
cd /root/VRAC/incoming/VRAC_repro_stage07a
bash prepare.sh
```
prepare.sh 在项目 .deps 中安装独立 web3/dotenv，在本目录安装 solc 0.8.20 和 OpenZeppelin 5.0.2（均为精确版本）；从原始 Solidity 源码编译，记录版本及源码哈希，未修改 v37。npm 使用联网下载，需要网络；若失败不降低版本、不用自写 Ownable/Pausable。每次运行自动启动 127.0.0.1 独立 Hardhat 节点、随机端口与临时离线 Kubo repo，退出清理。只接受 Chain ID 31337 的 Hardhat 开发链；使用 Hardhat 公开的测试账户，不读取用户真实的钱包密钥。

## 3. 验收
先只运行真实合约、存储、独立网络客户端的小向量验收：
```bash
bash run_flbl2.sh --fixture --variant baseline --rounds 2
bash run_flbl2.sh --fixture --variant optimized --rounds 2
```
每次应有 7 个正常 addBlock 交易、10 个 pin、8 条合约正常记录（含 genesis），独立审计 PASS。fixture 额外的 owner 重复提交仅在正常审计完成后执行，单独归档，和正式轮次无关。两个实验模型哈希需相同。若失败先传 FAIL 归档及日志。
```bash
/root/VRAC/.venvs/v33/bin/python summarize.py BASELINE_FIXTURE.zip OPT_FIXTURE.zip --pair --out fixture.json
```
替换为终端 PASS 输出对应实际压缩包绝对路径。

然后真实模型共同任务只做 2 轮，先验收 IID 再 Non-IID：
```bash
for kind in iid noniid; do
  for variant in baseline optimized; do
    bash run_flbl2.sh --variant "$variant" --kind "$kind" --rounds 2
  done
done
```
分别使用 summarize.py 做两个 variant 的 model-hash parity。若需验证外层作者回调额外调用，追加 --verification-policy author-app（仅为独立复现差异实验）；不要把它和 paper 模式混在一起统计。
正式 50 轮需等服务器验收后再启动；run_flbl2.sh 支持 --rounds 50，暂不预设其时间。会使用 5 独立客户端 HTTP 进程、v37 冻结 TinyCNN 6794 参数、相同 12000 样本/客户端划分和 seed 2026、每轮 1 local epoch / batch 32 / LR .15，样本加权 FedAvg（不量化）。真实准确率、loss、F1、AUC 计算用于 GLOBAL。对齐训练配置不沿用原 HAR 的 SE-ResNet、AdamW 和 LR 衰减；适配者不声称复现原 HAR 收敛曲线。

## 4. 统计
- round wall_clock_s = 客户端训练和 HTTP 收发 + 聚合 + 作者 LOCAL/VOTE 写入 + GLOBAL 必需模型评价及写入确认 + 必要 verifyChain 及全部后台 pin join。评估额外单独记录，必要时另报排除 evaluation_s 的对齐值。作者的独立额外审计不在训练 wall 中，初始部署及 round0 单列。
- fl_http_bytes = 客户端请求/返回 body；rpc_http_bytes = 实际完成 JSON-RPC HTTP 请求/响应 body（包括 tx data hex、receipt、RPC 查询）；ipfs_http_bytes = Kubo 本地实际 multipart 和响应 body。三项不重复相加。不计 TCP/IP、TLS、HTTP 头、链的内部传播。注意 RPC body != 实际 EVM calldata bytes，单列链上 gas/tx/calldata；主网 L2 gas/cost 不可由本地估算为实际费率。
- author_chain_verify_s/bytes 是作者训练内的链指针检查，不等同于公开第三方完整审计。independent_audit.json 单列公共读取/内容复核时间及通信；作者 OPT 的 CID 关联依赖外部 session map，不应列为与 baseline 同强度链上绑定。
- 输出 zip：状态、实际 HTTP 账本、模型、Kubo pin bytes、链上记录证据、部署和交易回执字段、独立审计、合约/中间件原源码与编译产物、作者 perf log。包含公开的本地开发链账户和训练模型，仅用于科研归档。不是可验证 Base settlement proof。
- summarize.py 核对归档 CRC、计数、CSV/JSON、模型哈希、通信 ledger、模式及验证调度；不是离线验证 Base 或信任 Kubo 的证明。每组一轮次序列不能替代多随机种子重复试验。

## 5. 当前本地测试范围
已通过作者文件字节对照、Python/JS/bash 静态检查、5 独立网络进程两轮向量聚合和真实 HTTP 账本一致性测试。本地缺少 Kubo、Web3、solc 0.8.20 和 OpenZeppelin 5.0.2，尚未完成端到端合约部署/实际 pin。服务器依赖验收是实际 gate，不得将 adapter_test.log 当作 EVM/IPFS 验收。
附加本地检查：已在本地启动实际 Hardhat，JSON-RPC chain ID 31337 检查通过（未部署 FLBL2）；test_author_payload.py 针对未修改作者 class 使用 mock transport，检查 round0 GLOBAL、LOCAL/VOTE/GLOBAL 及两种模式 CID 字段差异，均通过。这个测试不代替实际 EVM/Kubo gate。
Kubo 若未安装：可运行 `bash install_kubo.sh`，从官方分发站 https://dist.ipfs.tech/kubo/v0.32.1/ 下载 Linux x86_64 版本并校验发布者 SHA-512，安装到本工程 .bin/ipfs，prepare/run 自动将其加入 PATH。固定的本地离线测试版本，不代表最新版本；无需使用 root 系统安装。若服务器无法访问分发站，请先返回网络错误，不做假 Kubo 替代。
