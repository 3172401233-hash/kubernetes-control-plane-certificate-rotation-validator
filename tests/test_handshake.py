"""握手判定单元测试：信任锚、SAN、mTLS、有效期与跨签链。"""

import unittest

from rotation_validator.handshake import check_handshake

from .helpers import (
    add_cross_signed,
    build_client_certs,
    build_endpoints,
    build_roots,
    build_serving_certs,
    node,
)


class HandshakeTest(unittest.TestCase):
    def setUp(self):
        self.ca_by_id = build_roots()
        add_cross_signed(self.ca_by_id)
        self.serving = build_serving_certs()
        self.client = build_client_certs()
        self.endpoints = build_endpoints()

    def result(self, trusted, endpoint_id="ep-1", at_time=100, **node_kwargs):
        test_node = node("n", trusted, **node_kwargs)
        return check_handshake(
            test_node,
            self.endpoints[endpoint_id],
            self.serving,
            self.client,
            self.ca_by_id,
            at_time,
        )

    def test_old_trust_matches_old_serving_chain(self):
        # 只信任旧 CA 的节点可以验证旧 serving 证书。
        result = self.result(["ca-old"])
        self.assertTrue(result.compatible)
        self.assertEqual(result.matched_anchor, "ca-old")

    def test_partial_trust_fails_against_new_only_chain(self):
        # 新证书在旧 CA 退役后只下发跨签链，旧信任节点无法验证。
        self.endpoints["ep-1"].serving_cert_id = "serving-new"
        self.serving["serving-new"].retired_chain_ids = ["ca-old"]
        result = self.result(["ca-old"])
        self.assertFalse(result.compatible)
        self.assertEqual(result.reason, "incomplete_chain")

    def test_new_trust_follows_cross_signed_chain(self):
        # 信任新 CA 的节点可沿跨签中间 CA 到新根完成验证。
        self.endpoints["ep-1"].serving_cert_id = "serving-new"
        self.serving["serving-new"].retired_chain_ids = ["ca-old"]
        result = self.result(["ca-new"])
        self.assertTrue(result.compatible)
        self.assertEqual(result.matched_anchor, "ca-new")

    def test_san_mismatch_is_rejected(self):
        self.endpoints["ep-1"].dns_names = ["wrong.example.com"]
        self.endpoints["ep-1"].ip_addresses = ["192.0.2.9"]
        result = self.result(["ca-old"])
        self.assertFalse(result.compatible)
        self.assertEqual(result.reason, "san_mismatch")

    def test_wildcard_and_ip_san_match(self):
        self.serving["serving-old"].san_dns = ["*.internal"]
        result = self.result(["ca-old"])
        self.assertTrue(result.compatible)

    def test_client_ca_untrusted_by_apiserver(self):
        self.endpoints["ep-1"].client_ca_ids = ["ca-new"]
        result = self.result(["ca-old"])
        self.assertFalse(result.compatible)
        self.assertEqual(result.reason, "client_ca_untrusted_by_apiserver")

    def test_missing_client_cert(self):
        result = self.result(["ca-old"], client=None)
        self.assertFalse(result.compatible)
        self.assertEqual(result.reason, "missing_client_cert")

    def test_expired_serving_cert(self):
        self.serving["serving-old"].not_after = 50
        result = self.result(["ca-old"], at_time=100)
        self.assertFalse(result.compatible)
        self.assertEqual(result.reason, "serving_cert_expired")

    def test_expired_client_cert(self):
        self.client["client-a"].not_after = 50
        result = self.result(["ca-old"], at_time=100)
        self.assertFalse(result.compatible)
        self.assertEqual(result.reason, "client_cert_expired")

    def test_down_endpoint_fails_handshake(self):
        self.endpoints["ep-1"].active = False
        result = self.result(["ca-old"])
        self.assertFalse(result.compatible)
        self.assertEqual(result.reason, "endpoint_down")


if __name__ == "__main__":
    unittest.main()
