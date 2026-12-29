# Stage02B：PriVeriFL-A / PriVeriFL-B-TD 动态参与路径补充门禁

## 范围和来源

- Wang et al., PriVeriFL: Privacy-Preserving and Aggregation-Verifiable Federated Learning，§V-B（p.1006）以参与向量 Z 指示已上传客户端，按有效样本量聚合；§VI（p.1007）B 收到至少 t−1 个其他参与者份额后组合。
- Stage02 的4份正式归档（A/B-TD × IID/Non-IID，各50轮）为全员在线版本，源文件 SHA256 完全一致（见 frozen_stage02.json）。原始源码保存在 original/，不改服务器旧版本，不替换200轮正式结果。固定全1 Z、5人交换是当前实现限制，不代表原文不能支持动态参与。
- B仍为可信发钥（TD）。原文要求DKG，按项目决定暂停完整DKG。本包不声称作者原代码、DKG、完整恶意安全复现。
- 实际 Stage02 使用改建的2048-bit Toolbox、P-256同态哈希、安全槽41 bit/49 slots。本包继续原算法，不增加KGC授权、区块链、公开审计、签名或证明，不修改Java、哈希、打包及编码。
- 仅受控单轮逻辑掉线：固定5个注册者，U为该轮上传的子集；D为U中继续参与解密的子集。A所有U接收；B的D广播份额，选择自己+两份、组合并验原哈希。已上传但掉线的参与者仍保留在聚合量及分母。预设U/D不是超时发现、物理进程崩溃、跨轮重新加入、动态密钥刷新。没有全局有效集合独立认证或错误份额公开证明；恶意CS选择自洽子集不一定被识别，不声称VRAC的掉线可追责能力。
- 101个测试坐标、5个不等权样本数（7000/9000/11000/15000/18000，总60000），共3个密文块；固定整数定点oracle；真正Java ENC/MUL/ADD/DEC/SHARE/COMBINE、P256哈希及签名、独立HTTP进程/JVM由服务器执行。不是MNIST训练测试，不能使用fixture时间进行正式性能排名。

## 门禁（期望，不是已运行的服务器结果）

|case|方案|U|D|期望|
|---|---|---|---|---|
|A_all|A|1,2,3,4,5|1,2,3,4,5|正常恢复，oracle|
|A_missing_upload|A|1,3,5|1,3,5|3人的实际权重，正常恢复|
|B_all|B-TD|1,2,3,4,5|1,2,3,4,5|20条peer消息，每人组合3份|
|B_missing_upload|B-TD|1,3,5|1,3,5|6条peer消息，3份恢复|
|B_missing_share|B-TD|1,2,3,4,5|2,4,5|6条peer消息，3份恢复，模型等同5人上传|
|B_below_threshold|B-TD|1,2,3,4,5|2,5|交换2条peer消息，门限拒绝不更新|
|A_tamper_n|A|1,3,5|1,3,5|分母与签名权重不符拒绝|
|B_tamper_z|B-TD|1,3,5|1,3,5|篡改Z导致集合或分母不符拒绝|
|B_tamper_mb|B-TD|1,3,5|1,3,5|篡改非敏感聚合部分，同态哈希拒绝|

成功要求所有接收者模型hash一致，oracle误差 <1e-12，未接收者不更新。失败必须精确匹配预期协议拒绝原因并核对上传者模型未更新，不接受崩溃或环境错误当成协议通过。

## 执行

新目录 /root/VRAC/incoming/VRAC_repro_stage02b，仅使用既有v37及Stage01依赖：

    cd /root/VRAC/incoming
    unzip VRAC_repro_stage02b.zip
    cd VRAC_repro_stage02b
    sha256sum -c SHA256SUMS
    bash run_gates.sh A_all B_all

首两组成功后运行余下7个，不需重复首两组：

    bash run_gates.sh A_missing_upload B_missing_upload B_missing_share B_below_threshold A_tamper_n B_tamper_z B_tamper_mb

也可一次 bash run_gates.sh all。不要与其他正式实验并行（沿用锁）。每次B重新2048-bit keygen，之前工具箱实测为10–37s，但随机耗时可能超出；9个门禁估计数分钟或更久。CPU即可，无GPU训练、不下载新依赖。

check_toolchain.py 比对历史4个实验记录的8个源码/二进制SHA256，并检查java/javac版本；不匹配即退出，不允许改哈希或自动重建。只收集这两个确切哈希匹配的公共实现工件 ToolboxBridge.java 和 paillier-2048.jar，加版本与SHA回执（不含密钥、模型、数据）。解决历史实际运行bridge/jar缺口，不等于从原始源码重新构建证明；若需要编译过程完整复现，仍需原prepare脚本及构建记录。工具箱实现归档私下传递，不对外发布。实验生成临时密钥并清理。

日志 /root/VRAC/outputs/repro_stage02b；结果 /root/VRAC/exports/experiment_packages/pri02b_*.zip。提交9个PASS门禁ZIP、一次匹配的toolchain ZIP；FAIL时返回日志及失败档。

独立离线验证（显式指定最新、唯一9份case归档，不包含toolchain ZIP）：

    python verify_gates.py --require-all /path/to/case1.zip /path/to/case2.zip ... /path/to/case9.zip

检查配置、source SHA、门限选取、跨case模型hash匹配、oracle记录和归档完整性，不重新执行密码协议或证明诚实记录。门禁通过无需重跑已有全员在线50轮；若要正式比较掉线性能，另建共同任务与故障集合实验。

## 本地状态

已执行Python编译、shell语法和纯策略test_policy.py：全部31个非空上传子集、80个有效接收者实例、各恢复子集与门限、非法Z/分母/轮次、重复/越界/空集合，2个测试方法通过。当前执行环境无经过验证的2048-bit jar、javac、PyCryptodome、gmpy2及Torch，未重新执行Java/HTTP native gate。记录 local_test.log。服务器真门禁为 PENDING。
