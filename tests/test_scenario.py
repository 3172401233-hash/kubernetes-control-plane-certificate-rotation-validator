"""场景加载与引用校验测试。"""

import json
import os
import tempfile
import unittest

from rotation_validator.scenario import ScenarioError, build_scenario, load_scenario


def valid_data():
    return {
        "certificate_authorities": [
            {"ca_id": "ca-old", "issuer_id": None},
            {"ca_id": "ca-new", "issuer_id": None},
        ],
        "serving_certificates": [
            {"cert_id": "s1", "issuer_id": "ca-old", "chain": ["ca-old"],
             "san_dns": ["apiserver"], "san_ips": ["10.0.0.1"]},
        ],
        "client_certificates": [
            {"cert_id": "c1", "issuer_id": "ca-old"},
        ],
        "endpoints": [
            {"endpoint_id": "ep-1", "dns_names": ["apiserver"],
             "ip_addresses": ["10.0.0.1"], "serving_cert_id": "s1",
             "client_ca_ids": ["ca-old"]},
        ],
        "nodes": [
            {"node_id": "n1", "trusted_ca_ids": ["ca-old"],
             "client_cert_id": "c1", "latency": 0},
        ],
        "events": [],
    }


class ScenarioTest(unittest.TestCase):
    def test_valid_scenario_builds(self):
        ca_by_id, serving, client, endpoints, nodes, events = \
            build_scenario(valid_data())
        self.assertEqual(set(ca_by_id), {"ca-old", "ca-new"})
        self.assertEqual(endpoints["ep-1"].serving_cert_id, "s1")
        self.assertEqual(nodes["n1"].trusted_ca_ids, ["ca-old"])
        self.assertEqual(events, [])

    def test_unknown_trust_ca_is_rejected(self):
        data = valid_data()
        data["nodes"][0]["trusted_ca_ids"] = ["ca-missing"]
        with self.assertRaises(ScenarioError):
            build_scenario(data)

    def test_chain_first_element_must_be_issuer(self):
        data = valid_data()
        data["serving_certificates"][0]["chain"] = ["ca-new"]
        with self.assertRaises(ScenarioError):
            build_scenario(data)

    def test_event_with_unknown_endpoint_is_rejected(self):
        data = valid_data()
        data["events"] = [
            {"time": 1, "event_type": "endpoint_down",
             "target_endpoint_id": "ghost"},
        ]
        with self.assertRaises(ScenarioError):
            build_scenario(data)

    def test_unknown_event_type_is_rejected(self):
        data = valid_data()
        data["events"] = [{"time": 1, "event_type": "explode"}]
        with self.assertRaises(ScenarioError):
            build_scenario(data)

    def test_load_from_json_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "scenario.json")
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(valid_data(), handle)
            ca_by_id, _serving, _client, endpoints, _nodes, _events = \
                load_scenario(path)
            self.assertIn("ep-1", endpoints)
            self.assertIn("ca-old", ca_by_id)


if __name__ == "__main__":
    unittest.main()
