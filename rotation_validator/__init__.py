"""控制面 apiserver serving CA 轮换验证器。

该包只做离线推演：根据输入的 CA bundle、serving/client 证书、
kubelet 信任锚、负载均衡端点和 rollout 事件，计算每个 kubelet 客户端
到每个 apiserver 副本的 TLS 握手兼容性，识别失联节点、危险退役时间与
恢复顺序。它不会连接任何真实集群。
"""

from .models import (
    CertificateAuthority,
    ClientCertificate,
    Endpoint,
    KubeletNode,
    RolloutEvent,
    ServingCertificate,
)
from .handshake import HandshakeResult, check_handshake
from .simulator import (
    DisconnectionWindow,
    DangerousRetirement,
    RecoveryEntry,
    RotationReport,
    RotationSimulator,
)
from .scenario import load_scenario

__all__ = [
    "CertificateAuthority",
    "ClientCertificate",
    "Endpoint",
    "KubeletNode",
    "RolloutEvent",
    "ServingCertificate",
    "HandshakeResult",
    "check_handshake",
    "DisconnectionWindow",
    "DangerousRetirement",
    "RecoveryEntry",
    "RotationReport",
    "RotationSimulator",
    "load_scenario",
]

__version__ = "1.0.0"
