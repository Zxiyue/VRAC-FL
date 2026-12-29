# VRAC-FL — MNIST MediumCNN / LargeCNN FedAvg 补测

范围：仅 MNIST IID 两个模型，正式各50轮；每个模型先跑2轮真实训练测试。不得把试跑计入正式数据。TinyCNN、CIFAR-10、VRAC-FL 和旧800轮不重新执行。原始数据由 /root/VRAC/data 提供，不包含数据集，不启动区块链。包内包含冻结 v39_ext 源码 ZIP（仅缺失时安装）和已核验的两个参考原始归档的选定成员（原始ZIP留存不变）。

| 配置 | MediumCNN | LargeCNN |
|---|---:|---:|
| 模型参数 | 26698 | 105866 |
| VRAC-FL已有末轮准确率（%） | 98.94 | 99.22 |
| 数据集 | MNIST 60000 train / 10000 test | 同左 |
| 分区 | 冻结相同IID分区，5客户端各12000 | 同左 |
| 正式轮数 | 50 | 50 |
| 本地训练 | 1 epoch, batch 32, SGD lr=.15, float64, seed 2026, reference_v5 | 同左 |
| FedAvg | 各客户端上传真实浮点更新，按样本量加权平均 (等样本量时等权) | 同左 |

## 1. 部署（VSCode 远程、Linux）

将外层 ZIP 和其 .sha256 放到 /root/VRAC/incoming。然后在 VSCode 终端执行：

    cd /root/VRAC/incoming
    sha256sum -c VRAC_v39_mnist_fedavg.zip.sha256
    unzip -n VRAC_v39_mnist_fedavg.zip
    cd VRAC_v39_mnist_fedavg
    bash deploy.sh

如环境不是 /root/VRAC/.venvs/v33/bin/python，可激活此前已配置的环境（如 myconda），或 export VRAC_PYTHON=/实际路径/bin/python。依赖：与旧实验匹配的 CUDA PyTorch、torchvision、numpy、cryptography、gmpy2、PyYAML。可先运行 nvidia-smi。不自动安装或改动 PyTorch/驱动，也不自动下载数据。若缺少 MNIST，使用该服务器已有的公开数据服务或既有数据下载流程放置于 /root/VRAC/data/MNIST/raw，四个解压后的原始文件必须与参考实验 SHA-256 完全一致。

## 2. 运行

    cd /root/VRAC/revisions/VRAC_v39_mnist_fedavg
    bash run.sh plan
    bash run.sh check
    bash run.sh all

可只运行 bash run.sh all：每个模型都先检查并跑2轮真实训练 pilot；通过才在新进程中从同一冻结初始权重重新开始50轮正式实验。失败不静默重试，通过清理该组进程后继续另一模型；失败模型的正式阶段 NOT_RUN。仅重跑指定模型（也会重新跑其 pilot）：bash run.sh all --only medium 或 --only large。默认 cuda:0，不静默切换 CPU。支持 VRAC_DEVICE=cuda:1。可用 --timeout-factor 2 延长原 watchdog（pilot 15min，正式60min）。禁止与其他实验共用同一 GPU 并发运行。

预计 RTX3090：参考已有 CIFAR-10 对应模型50轮真实 FedAvg约278秒（Medium）/442秒（Large），MNIST 不同数据量、网络与服务器硬件导致运行时间不同；保守预留本次20–40分钟（非实测），以本次 pilot 的逐轮训练+评估计时和正式真实日志为准。每个训练组有独立 elapsed_s。正式 PASS 不要求匹配某个准确率阈值（不选择性挑结果），只验证输入、完整轮次、有效数值、实际通信计数、参与人数和各轮模型哈希。

## 3. 输出和验收

/root/VRAC/outputs/v39_mnist_fedavg/<tag>/（每个 case 有 run.log、环境、配置、模型、rounds.csv、result.json）；
/root/VRAC/exports/experiment_packages/v39mnistfedavg_<tag>_F*.zip 及同名 .sha256；
v39mnistfedavg_<tag>_SUITE.zip 及 .sha256（含 formal_summary.csv、计划、运行状态与归档SHA）。

本次验收：两个正式50轮都 PASS，两个 pilot 都 PASS；共100正式轮+4 pilot轮；参考 MNIST原始文件/分区/初始模型哈希一致，5客户端每轮上传，无 NaN/Inf，逐轮哈希校验。若条件不满足，根据实际错误补测，不能填估计值。上传两个正式ZIP和SUITE ZIP及对应 .sha256；需要诊断时再上传pilot ZIP。

Fig.8(a) 可加入两组 FedAvg 真实末轮准确率，与已冻结 VRAC-FL 对照。真实运行时间和通信额外记录，但跨服务器时间不直接用于同机公平排名。后15轮均值与标准差用于收敛分析，不同于多种子重复统计。FedAvg 无公开审计与 Gas，Table 4 不补伪造的 0 或 N/R。

## 4. 可追溯性

reference.py 校验原始ZIP固定SHA、全清单、被归档源码和51个模型哈希后提取配置/环境/初模/划分/逐轮CSV等。包中 references/ 内是原始字节的子集及复核回执，可在持有完整原始ZIP时调用 python reference.py --original-dir /path/to/originals 独立复核。训练代码基于冻结 v39_ext/fair_http.py 和 fl.py，不改 VRAC 协议或密码学源码。正式实验仍需服务器运行。
