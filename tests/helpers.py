"""测试用场景构造器，便于按最小数据搭建 CA 轮换拓扑。"""

from rotation_validator.models import (
    CertificateAuthority,
    ClientCertificate,
    Endpoint,
    KubeletNode,
    RolloutEvent,
    ServingCertificate,
)


def build_roots():
    return {
        "ca-old": CertificateAuthority(ca_id="ca-old", issuer_id=None),
        "ca-new": CertificateAuthority(ca_id="ca-new", issuer_id=None),
    }


def add_cross_signed(ca_by_id):
    ca_by_id["ca-cross"] = CertificateAuthority(
        ca_id="ca-cross",
        issuer_id="ca-old",
        alternate_issuer_id="ca-new",
    )
    return ca_by_id


def build_serving_certs():
    return {
        "serving-old": ServingCertificate(
            cert_id="serving-old",
            issuer_id="ca-old",
            chain=["ca-old"],
            san_dns=["kube-apiserver.internal"],
            san_ips=["10.0.0.10", "10.0.0.11"],
        ),
        "serving-new": ServingCertificate(
            cert_id="serving-new",
            issuer_id="ca-cross",
            chain=["ca-cross", "ca-old"],
            san_dns=["kube-apiserver.internal"],
            san_ips=["10.0.0.10", "10.0.0.11"],
        ),
    }


def build_client_certs():
    return {
        "client-a": ClientCertificate(cert_id="client-a", issuer_id="ca-old"),
    }


def build_endpoints():
    return {
        "ep-1": Endpoint(
            endpoint_id="ep-1",
            dns_names=["kube-apiserver.internal"],
            ip_addresses=["10.0.0.10"],
            serving_cert_id="serving-old",
            client_ca_ids=["ca-old"],
        ),
        "ep-2": Endpoint(
            endpoint_id="ep-2",
            dns_names=["kube-apiserver.internal"],
            ip_addresses=["10.0.0.11"],
            serving_cert_id="serving-old",
            client_ca_ids=["ca-old"],
        ),
    }


def node(node_id, trusted, latency=0, client="client-a", dial=None):
    return KubeletNode(
        node_id=node_id,
        trusted_ca_ids=list(trusted),
        client_cert_id=client,
        latency=latency,
        dial_endpoint_ids=dial,
    )


def event(time, event_type, **kwargs):
    return RolloutEvent(time=time, event_type=event_type, **kwargs)
