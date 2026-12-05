"""从纯数据（dict / JSON）构建可推演的轮换场景，并做引用校验。"""

import json
from typing import Dict, List, Tuple

from .models import (
    CertificateAuthority,
    ClientCertificate,
    Endpoint,
    KubeletNode,
    RolloutEvent,
    ServingCertificate,
)

VALID_EVENT_TYPES = {
    "update_serving_cert",
    "retire_chain_ca",
    "update_trust_bundle",
    "update_client_cert",
    "endpoint_up",
    "endpoint_down",
}


class ScenarioError(ValueError):
    """场景数据不合法时抛出。"""


def _load_cas(data) -> Dict[str, CertificateAuthority]:
    return {
        item["ca_id"]: CertificateAuthority(
            ca_id=item["ca_id"],
            subject=item.get("subject", ""),
            issuer_id=item.get("issuer_id"),
            alternate_issuer_id=item.get("alternate_issuer_id"),
            not_before=item.get("not_before", 0),
            not_after=item.get("not_after", 2**31 - 1),
        )
        for item in data.get("certificate_authorities", [])
    }


def _load_serving(data) -> Dict[str, ServingCertificate]:
    certs = {}
    for item in data.get("serving_certificates", []):
        certs[item["cert_id"]] = ServingCertificate(
            cert_id=item["cert_id"],
            issuer_id=item["issuer_id"],
            chain=list(item["chain"]),
            san_dns=list(item.get("san_dns", [])),
            san_ips=list(item.get("san_ips", [])),
            not_before=item.get("not_before", 0),
            not_after=item.get("not_after", 2**31 - 1),
            retired_chain_ids=list(item.get("retired_chain_ids", [])),
        )
    return certs


def _load_client(data) -> Dict[str, ClientCertificate]:
    return {
        item["cert_id"]: ClientCertificate(
            cert_id=item["cert_id"],
            issuer_id=item["issuer_id"],
            not_before=item.get("not_before", 0),
            not_after=item.get("not_after", 2**31 - 1),
        )
        for item in data.get("client_certificates", [])
    }


def _load_endpoints(data) -> Dict[str, Endpoint]:
    endpoints = {}
    for item in data.get("endpoints", []):
        endpoints[item["endpoint_id"]] = Endpoint(
            endpoint_id=item["endpoint_id"],
            dns_names=list(item.get("dns_names", [])),
            ip_addresses=list(item.get("ip_addresses", [])),
            serving_cert_id=item.get("serving_cert_id"),
            client_ca_ids=list(item.get("client_ca_ids", [])),
            active=item.get("active", True),
        )
    return endpoints


def _load_nodes(data) -> Dict[str, KubeletNode]:
    nodes = {}
    for item in data.get("nodes", []):
        nodes[item["node_id"]] = KubeletNode(
            node_id=item["node_id"],
            trusted_ca_ids=list(item.get("trusted_ca_ids", [])),
            client_cert_id=item.get("client_cert_id"),
            latency=item.get("latency", 0),
            dial_endpoint_ids=item.get("dial_endpoint_ids"),
        )
    return nodes


def _load_events(data) -> List[RolloutEvent]:
    events = []
    for item in data.get("events", []):
        event_type = item["event_type"]
        if event_type not in VALID_EVENT_TYPES:
            raise ScenarioError("未知事件类型: %s" % event_type)
        events.append(
            RolloutEvent(
                time=item["time"],
                event_type=event_type,
                target_endpoint_id=item.get("target_endpoint_id"),
                target_node_ids=item.get("target_node_ids"),
                serving_cert_id=item.get("serving_cert_id"),
                ca_id=item.get("ca_id"),
                client_cert_id=item.get("client_cert_id"),
                removed=item.get("removed", False),
            )
        )
    return events


def _validate(ca_by_id, serving_certs, client_certs, endpoints, nodes, events):
    for ca in ca_by_id.values():
        if ca.issuer_id and ca.issuer_id != ca.ca_id and ca.issuer_id not in ca_by_id:
            raise ScenarioError("CA %s 的 issuer_id 未定义" % ca.ca_id)

    for cert in serving_certs.values():
        if cert.issuer_id not in ca_by_id:
            raise ScenarioError("serving 证书 %s 的 issuer_id 未定义" % cert.cert_id)
        for ca_id in cert.chain:
            if ca_id not in ca_by_id:
                raise ScenarioError("serving 证书 %s 的链包含未知 CA %s"
                                    % (cert.cert_id, ca_id))
        if not cert.chain or cert.chain[0] != cert.issuer_id:
            raise ScenarioError("serving 证书 %s 的链首必须是 issuer_id"
                                % cert.cert_id)

    for cert in client_certs.values():
        if cert.issuer_id not in ca_by_id:
            raise ScenarioError("client 证书 %s 的 issuer_id 未定义" % cert.cert_id)

    for endpoint in endpoints.values():
        if endpoint.serving_cert_id and endpoint.serving_cert_id not in serving_certs:
            raise ScenarioError("端点 %s 引用了未知 serving 证书"
                                % endpoint.endpoint_id)
        for ca_id in endpoint.client_ca_ids:
            if ca_id not in ca_by_id:
                raise ScenarioError("端点 %s 信任了未知客户端 CA"
                                    % endpoint.endpoint_id)

    for node in nodes.values():
        for ca_id in node.trusted_ca_ids:
            if ca_id not in ca_by_id:
                raise ScenarioError("节点 %s 信任了未知 CA %s"
                                    % (node.node_id, ca_id))
        if node.client_cert_id and node.client_cert_id not in client_certs:
            raise ScenarioError("节点 %s 引用了未知 client 证书" % node.node_id)
        if node.dial_endpoint_ids:
            for endpoint_id in node.dial_endpoint_ids:
                if endpoint_id not in endpoints:
                    raise ScenarioError("节点 %s 拨号到未知端点 %s"
                                        % (node.node_id, endpoint_id))
        if node.latency < 0:
            raise ScenarioError("节点 %s 的延迟不能为负" % node.node_id)

    for event in events:
        if event.event_type in ("update_serving_cert", "retire_chain_ca",
                                "endpoint_up", "endpoint_down"):
            if not event.target_endpoint_id or \
                    event.target_endpoint_id not in endpoints:
                raise ScenarioError("事件缺少有效 target_endpoint_id: %r"
                                    % event.event_type)
        if event.event_type == "update_serving_cert" and (
                not event.serving_cert_id
                or event.serving_cert_id not in serving_certs):
            raise ScenarioError("update_serving_cert 引用了未知 serving 证书")
        if event.event_type == "retire_chain_ca" and not event.ca_id:
            raise ScenarioError("retire_chain_ca 缺少 ca_id")
        if event.event_type == "update_trust_bundle" and not event.ca_id:
            raise ScenarioError("update_trust_bundle 缺少 ca_id")
        if event.event_type == "update_client_cert" and (
                not event.client_cert_id
                or event.client_cert_id not in client_certs):
            raise ScenarioError("update_client_cert 引用了未知 client 证书")
        if event.target_node_ids:
            for node_id in event.target_node_ids:
                if node_id not in nodes:
                    raise ScenarioError("事件引用了未知节点 %s" % node_id)


def build_scenario(data: dict) -> Tuple[
        Dict[str, CertificateAuthority],
        Dict[str, ServingCertificate],
        Dict[str, ClientCertificate],
        Dict[str, Endpoint],
        Dict[str, KubeletNode],
        List[RolloutEvent]]:
    ca_by_id = _load_cas(data)
    serving_certs = _load_serving(data)
    client_certs = _load_client(data)
    endpoints = _load_endpoints(data)
    nodes = _load_nodes(data)
    events = _load_events(data)
    _validate(ca_by_id, serving_certs, client_certs, endpoints, nodes, events)
    return ca_by_id, serving_certs, client_certs, endpoints, nodes, events


def load_scenario(path: str):
    with open(path, "r", encoding="utf-8") as handle:
        data = json.load(handle)
    return build_scenario(data)
