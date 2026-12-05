"""离线轮换验证使用的领域模型。

这里的“证书”不是真实的 x509 对象，而是只保留握手决策所需信息的
逻辑描述：信任锚由稳定的 ``ca_id`` 表示，serving 证书携带签发链和
SAN，client 证书携带被 apiserver 信任的客户端 CA。所有时间均为整数，
表示 rollout 时间轴上的逻辑时刻（单位由调用方约定，例如秒）。
"""

from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class CertificateAuthority:
    """证书颁发机构（信任锚 / 中间 CA）。"""

    ca_id: str
    subject: str = ""
    issuer_id: Optional[str] = None
    alternate_issuer_id: Optional[str] = None
    not_before: int = 0
    not_after: int = 2**31 - 1

    @property
    def is_root(self) -> bool:
        return self.issuer_id is None or self.issuer_id == self.ca_id


@dataclass
class ServingCertificate:
    """apiserver 对外提供的服务端叶子证书。

    ``chain`` 为服务器实际下发的证书链，按“叶子签发者 -> ... -> 根”
    顺序排列，元素是 CA 的 ``ca_id``。``retired_chain_ids`` 记录已经从
    下发链中摘除的 CA，用于模拟“提前停止发送旧证书链”。
    """

    cert_id: str
    issuer_id: str
    chain: List[str]
    san_dns: List[str] = field(default_factory=list)
    san_ips: List[str] = field(default_factory=list)
    not_before: int = 0
    not_after: int = 2**31 - 1
    retired_chain_ids: List[str] = field(default_factory=list)

    def served_chain(self) -> List[str]:
        """当前实际下发给客户端的链（已剔除被退役的 CA）。"""

        retired = set(self.retired_chain_ids)
        return [ca_id for ca_id in self.chain if ca_id not in retired]


@dataclass
class ClientCertificate:
    """kubelet 出示给 apiserver 的 mTLS 客户端证书。"""

    cert_id: str
    issuer_id: str
    not_before: int = 0
    not_after: int = 2**31 - 1


@dataclass
class Endpoint:
    """负载均衡后端的一个 apiserver 副本。"""

    endpoint_id: str
    dns_names: List[str] = field(default_factory=list)
    ip_addresses: List[str] = field(default_factory=list)
    serving_cert_id: Optional[str] = None
    client_ca_ids: List[str] = field(default_factory=list)
    active: bool = True


@dataclass
class KubeletNode:
    """一个 kubelet 节点及其信任状态。

    ``trusted_ca_ids`` 是该节点当前信任的服务端 CA 集合（CA bundle）。
    ``latency`` 是所有下发到该节点的事件（信任更新、客户端证书更新）
    相对控制面事件时刻的传播延迟；服务端事件不叠加该延迟。
    """

    node_id: str
    trusted_ca_ids: List[str]
    client_cert_id: Optional[str]
    latency: int = 0
    dial_endpoint_ids: Optional[List[str]] = None


@dataclass
class RolloutEvent:
    """一次 rollout 变更。

    支持的 ``event_type``：
      - ``update_serving_cert``：副本更换 serving 证书（可回滚到旧证书）。
      - ``retire_chain_ca``：从副本下发链中摘除某个 CA。
      - ``update_trust_bundle``：节点信任锚加入/移除 CA（默认加入）。
      - ``update_client_cert``：节点更换 mTLS 客户端证书。
      - ``endpoint_up`` / ``endpoint_down``：负载均衡后端上下线（回滚）。

    ``target_node_ids`` 为空表示作用于全部节点；``removed`` 控制
    信任更新是加入还是移除 CA。
    """

    time: int
    event_type: str
    target_endpoint_id: Optional[str] = None
    target_node_ids: Optional[List[str]] = None
    serving_cert_id: Optional[str] = None
    ca_id: Optional[str] = None
    client_cert_id: Optional[str] = None
    removed: bool = False

    def applies_to_node(self, node_id: str) -> bool:
        return not self.target_node_ids or node_id in self.target_node_ids

    def effective_time_for(self, node_id: str, node_latency: int) -> int:
        """节点侧事件叠加节点延迟，服务端事件全局限时生效。"""

        if self.event_type in ("update_trust_bundle", "update_client_cert"):
            return self.time + node_latency
        return self.time
