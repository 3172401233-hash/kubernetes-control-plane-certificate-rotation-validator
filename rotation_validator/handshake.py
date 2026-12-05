"""单次 kubelet -> apiserver 的 TLS 握手兼容性判定。"""

from dataclasses import dataclass
from typing import Dict, Optional

from .models import (
    CertificateAuthority,
    ClientCertificate,
    Endpoint,
    KubeletNode,
    ServingCertificate,
)


@dataclass
class HandshakeResult:
    compatible: bool
    reason: str
    matched_anchor: Optional[str] = None


def _wildcard_match(pattern: str, name: str) -> bool:
    """支持单标签前缀通配，例如 ``*.example.com`` 匹配 ``a.example.com``。"""

    if not pattern.startswith("*."):
        return pattern == name
    suffix = pattern[1:]
    if not name.endswith(suffix):
        return False
    prefix = name[: -len(suffix)]
    return bool(prefix) and "." not in prefix


def _san_matches(serving: ServingCertificate, endpoint: Endpoint) -> bool:
    for ip in endpoint.ip_addresses:
        if ip in serving.san_ips:
            return True
    for name in endpoint.dns_names:
        for pattern in serving.san_dns:
            if _wildcard_match(pattern, name):
                return True
    return False


def _chain_trusted(served_chain, ca_by_id, trusted):
    """从叶子签发者沿下发链向上走，命中节点信任锚即视为可验证。"""

    current = served_chain[0] if served_chain else None
    visited = set()
    while current and current not in visited:
        visited.add(current)
        ca = ca_by_id.get(current)
        if ca is None:
            return None, "unknown_ca_in_chain"
        # 信任锚只接受根/自签名 CA；中间 CA 仅用于向上构建路径。
        if current in trusted and ca.is_root:
            return current, None
        # 跨签中间 CA 可由客户端本地信任的新根直接背书。
        if ca.alternate_issuer_id and ca.alternate_issuer_id in trusted:
            return ca.alternate_issuer_id, None
        if ca.is_root:
            return None, "anchor_not_trusted"
        candidates = [ca.issuer_id]
        if ca.alternate_issuer_id and \
                ca.alternate_issuer_id != ca.issuer_id:
            candidates.append(ca.alternate_issuer_id)
        next_in_chain = [
            candidate
            for candidate in candidates
            if candidate and candidate in served_chain
        ]
        if not next_in_chain:
            # 上一级 CA 没有随链下发，客户端无法补全路径。
            return None, "incomplete_chain"
        current = next_in_chain[0]
    return None, "incomplete_chain"


def check_handshake(
    node: KubeletNode,
    endpoint: Endpoint,
    serving_certs: Dict[str, ServingCertificate],
    client_certs: Dict[str, ClientCertificate],
    ca_by_id: Dict[str, CertificateAuthority],
    at_time: int,
) -> HandshakeResult:
    """计算给定时刻一个节点到一个 apiserver 副本能否完成握手。"""

    if not endpoint.active:
        return HandshakeResult(False, "endpoint_down")

    if not node.client_cert_id or node.client_cert_id not in client_certs:
        return HandshakeResult(False, "missing_client_cert")
    client_cert = client_certs[node.client_cert_id]
    if not (client_cert.not_before <= at_time <= client_cert.not_after):
        return HandshakeResult(False, "client_cert_expired")
    if client_cert.issuer_id not in endpoint.client_ca_ids:
        return HandshakeResult(False, "client_ca_untrusted_by_apiserver")

    if not endpoint.serving_cert_id or endpoint.serving_cert_id not in serving_certs:
        return HandshakeResult(False, "missing_serving_cert")
    serving = serving_certs[endpoint.serving_cert_id]
    if not (serving.not_before <= at_time <= serving.not_after):
        return HandshakeResult(False, "serving_cert_expired")

    if not _san_matches(serving, endpoint):
        return HandshakeResult(False, "san_mismatch")

    served_chain = serving.served_chain()
    if not served_chain or served_chain[0] != serving.issuer_id:
        return HandshakeResult(False, "chain_does_not_match_issuer")

    anchor, chain_error = _chain_trusted(
        served_chain, ca_by_id, set(node.trusted_ca_ids)
    )
    if chain_error:
        return HandshakeResult(False, chain_error)
    return HandshakeResult(True, "ok", matched_anchor=anchor)
