# Stage04B — Shen 原始实现复核及显式上下文绑定变体

## 为什么分两个版本
原Stage04使用2048位Paillier、逐坐标Pedersen承诺及真实BLS聚合签名，5客户端、2边缘节点、CS独立loopback HTTP实体；TTP初始化后离线。原始50轮结果保持不变。
从已归档源码核查：客户端检查HTTP envelope轮次、BLS聚合签名（签名消息为各坐标承诺点）、承诺与解密聚合一致性；但承诺点签名消息并未显式绑定实际轮次、前序模型和坐标索引。完整旧轮聚合包在当前轮envelope下，以及交换全部加密/签名/承诺坐标，属于需进一步测试的上下文重放问题。这里仅论证工程源码中的待验证缺口，不直接声称原论文存在安全漏洞。尤其不能将预期重放结果当作服务器实测。

- original/：四个原始Stage04源文件逐字节保留，original_provenance.json记录原归档SHA256。
- bound/：独立ContextBound工程强化，签名域绑定会话（公钥花名册和Paillier模数）、轮次、上一已接受模型摘要、客户端和坐标索引，以及原承诺点。各客户端从本地已接受模型构造期望签名域，不能用后续服务器给出的任意模型覆盖本地模型。保留原始密文、承诺、签名长度和轮次流程；拒绝后不提交新模型。这是对基线的协议扩展，不是纯计算优化，也不宣称作者原实现。
- replay_gate.py：通过真实独立HTTP角色测试两轮、两个坐标，按 honest/replay/stale_envelope/permute 四种用例分别新建会话；每个版本运行4组，核对5客户端模型和错误类型，不归档密钥、未汇总的私有参数或原始攻击包。只要任一预期不成立即失败。重放/坐标置换的原版预期接受是诊断结论，而非安全通过；强化版预期拒绝并保持旧模型。

## 本地验证与限制
已通过原始源码摘要核对、上下文域分离单元测试（会话、模型、轮次、身份、坐标、承诺、非法字段）、Python编译及shell语法检查。当前本地没有gmpy2、py-ecc、pyblst及PyTorch；不能实际启动密码网络门禁或FL。因此无新性能数值，尚不能将该变体作为验收成功基线。
依赖现有Stage04与VRAC_v37、服务器虚拟环境和native BLS后端；不安装或修改全局环境。该功能不补充恶意TTP、身份注册证明、动态失联、跨主机TLS或完整密码安全证明。在与论文设定对照确认以后再决定是否使用强化版本做补充性能对比。

## 云服务器
上传ZIP至 /root/VRAC/incoming，解压后：
```bash
cd /root/VRAC/incoming
unzip -o VRAC_repro_stage04b.zip
cd VRAC_repro_stage04b
sha256sum -c SHA256SUMS
bash run_gates.sh
```
运行以native后端为默认；需gmpy2, py-ecc, pyblst==0.3.15, cryptography, numpy和原v37代码。可用环境变量 VRAC_HOME / VRAC_PYTHON / VRAC_BASE / SHEN_STAGE04 指定路径。门禁结果导出至 /root/VRAC/exports/experiment_packages/gates_*.zip，含原版与强化版JSON、日志及源码摘要。两份JSON均应为PASS_NETWORK_GATE_EXPECTATIONS，实际接受/拒绝以记录为准。因8次独立密钥初始化和真BLS，预计数分钟（未实测）。
两个版本通过门禁后，若希望进一步测强化版：
```bash
bash run_bound.sh --fixture --rounds 2
bash run_bound.sh --kind iid --rounds 1
bash run_bound.sh --kind noniid --rounds 1
```
参考原版约214秒/轮，加上初始化/评估，两个真实1轮预计约8–10分钟，强化版实际用时待测。输出转入repro_stage04b，原Stage04不会被覆盖。先不开展50轮强化版，也不重跑原始50轮。
