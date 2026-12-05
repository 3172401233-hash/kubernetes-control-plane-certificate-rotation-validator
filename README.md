# kubernetes-control-plane-certificate-rotation-validator

控制面 apiserver serving CA 轮换的**离线**验证器。

## 这是什么

模拟一次 serving CA 轮换过程中的信任传播与 TLS 握手兼容性，覆盖以下事故形态：

- 部分 kubelet 已信任新 CA、部分仍只信任旧 CA（部分信任 / partial trust）；
- apiserver 提前停止发送旧证书链，导致只信任旧 CA 的节点握手失败；
- 多副本 apiserver 位于负载均衡后端，逐个换发证书、逐个退役旧链；
- 节点侧更新存在传播延迟，影响恢复先后顺序；
- 端点上下线回滚与 serving 证书回滚。

## 不连接真实集群

本工具**只做纯逻辑推演，不会也不能连接任何真实 Kubernetes 集群**：

- 不发起任何网络连接、TLS 握手或 Kubernetes API 调用；
- 不读取 `/etc/kubernetes`、kubeconfig 或真实证书文件；
- 输入是描述 CA、证书、端点、节点和 rollout 事件的 JSON；
- “证书”仅保留握手决策所需字段（信任锚 ID、签发链、SAN、有效期），
  并非真实 x509 对象，也不使用 `ssl` / `socket` 建立连接。

它用于在轮换前推演计划是否安全、在复盘时定位危险退役时间和失联窗口，
不能替代对真实集群的验证。

## 输入

输入一个 JSON 场景文件，顶层字段：

- `certificate_authorities`：CA 列表，`ca_id` 为稳定标识，`issuer_id`
  指向上级，`alternate_issuer_id` 表示跨签中间 CA 的备用签发者；
- `serving_certificates`：apiserver 服务端证书，含 `issuer_id`、下发链
  `chain`（叶子签发者到根）、`san_dns` / `san_ips`、有效期；
- `client_certificates`：kubelet 的 mTLS 客户端证书及其签发 CA；
- `endpoints`：负载均衡后端的 apiserver 副本，含地址、SAN、当前 serving
  证书、信任的客户端 CA 及 `active` 状态；
- `nodes`：kubelet 节点，含信任 CA bundle `trusted_ca_ids`、客户端证书、
  传播延迟 `latency` 和可选的拨号端点 `dial_endpoint_ids`；
- `events`：rollout 事件，时间为整数逻辑时刻。

支持的事件类型：

| 事件类型 | 作用对象 | 含义 |
| --- | --- | --- |
| `update_serving_cert` | 端点 | 副本更换 serving 证书（也用于回滚到旧证书） |
| `retire_chain_ca` | 端点 | 从该副本下发链中摘除指定 CA |
| `update_trust_bundle` | 节点 | 节点信任锚加入（默认）或移除（`removed: true`）CA |
| `update_client_cert` | 节点 | 节点更换 mTLS 客户端证书 |
| `endpoint_up` / `endpoint_down` | 端点 | 负载均衡后端上线 / 下线（端点回滚） |

节点侧事件（信任、客户端证书）的生效时间为 `事件时间 + 节点 latency`；
服务端事件按事件时间全局生效。完整示例见
[`examples/rotation_scenario.json`](examples/rotation_scenario.json)。

## 握手兼容性如何判定

对每个节点到每个 apiserver 副本，按顺序检查：

1. 端点是否在线（`endpoint_down`）；
2. 客户端证书是否存在、在有效期内，且其签发 CA 被 apiserver 信任；
3. serving 证书是否在有效期内；
4. 端点 DNS / IP 是否命中 serving 证书 SAN（支持单标签 `*.` 通配）；
5. 下发链首是否为叶子签发者，并沿链向上能否在节点 CA bundle 中
   命中受信任的根；跨签中间 CA 可由本地信任的新根直接背书。

任一环节失败都会给出明确原因（如 `incomplete_chain`、`san_mismatch`、
`anchor_not_trusted`、`client_ca_untrusted_by_apiserver`）。

## 输出

- 每个时刻每个节点到每个副本的握手矩阵（OK / FAIL + 原因 + 命中锚）；
  节点对所有副本均失败即视为该时刻失联；
- **失联节点**及其失联窗口（起始 / 结束时间、失败原因、是否恢复）；
- **危险退役时间**：旧 CA 被退役时仍有节点只依赖它、退役后被孤立
  （`stranded_nodes` 非空）的事件；
- **恢复顺序**：失联节点按实际恢复时间排序，体现节点延迟差异，
  未恢复节点的 `recovered_at` 为 `null`。

## 运行

仅依赖 Python 3.8+ 标准库（目标版本 3.8.2，无需第三方依赖）：

```bash
python -m rotation_validator examples/rotation_scenario.json
python -m rotation_validator examples/rotation_scenario.json --json
```

## 测试

```bash
python -m unittest
```

测试覆盖：单握手的部分信任 / SAN / mTLS / 有效期 / 跨签链，rollout 的
部分信任孤立、多副本矩阵、节点延迟恢复顺序，以及端点回滚与 serving
证书回滚，外加场景加载与引用校验。
