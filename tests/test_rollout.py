"""rollout 时间轴测试：多副本、部分信任、节点延迟与回滚。"""

import unittest

from rotation_validator.simulator import RotationSimulator

from .helpers import (
    add_cross_signed,
    build_client_certs,
    build_endpoints,
    build_roots,
    build_serving_certs,
    event,
    node,
)


def make_simulator(nodes, events):
    ca_by_id = build_roots()
    add_cross_signed(ca_by_id)
    return RotationSimulator(
        ca_by_id=ca_by_id,
        serving_certs=build_serving_certs(),
        client_certs=build_client_certs(),
        endpoints=build_endpoints(),
        nodes={item.node_id: item for item in nodes},
        events=events,
    )


def snapshot_at(report, time):
    return next(snapshot for snapshot in report.timeline
                if snapshot.time == time)


class PartialTrustRolloutTest(unittest.TestCase):
    def test_retire_old_ca_strands_old_only_node(self):
        # 事故场景：部分节点仍只信任旧 CA，旧链被提前退役。
        nodes = [
            node("both", ["ca-old", "ca-new"]),
            node("old-only", ["ca-old"], latency=10),
        ]
        events = [
            event(5, "update_serving_cert",
                  target_endpoint_id="ep-1", serving_cert_id="serving-new"),
            event(12, "update_serving_cert",
                  target_endpoint_id="ep-2", serving_cert_id="serving-new"),
            event(14, "retire_chain_ca",
                  target_endpoint_id="ep-1", ca_id="ca-old"),
            event(15, "retire_chain_ca",
                  target_endpoint_id="ep-2", ca_id="ca-old"),
        ]
        report = make_simulator(nodes, events).run()

        at_14 = snapshot_at(report, 14)
        self.assertNotIn("old-only", at_14.disconnected_nodes)

        at_15 = snapshot_at(report, 15)
        self.assertIn("old-only", at_15.disconnected_nodes)
        self.assertEqual(
            at_15.matrix["old-only"]["ep-2"].reason, "incomplete_chain"
        )

        self.assertEqual(report.stranded_nodes, ["old-only"])
        dangerous = [item for item in report.dangerous_retirements
                     if item.is_dangerous]
        self.assertEqual(len(dangerous), 1)
        self.assertEqual(dangerous[0].time, 15)
        self.assertEqual(dangerous[0].retired_ca_id, "ca-old")
        self.assertEqual(dangerous[0].stranded_nodes, ["old-only"])

    def test_first_retirement_is_not_dangerous_while_replica_remains(self):
        nodes = [node("old-only", ["ca-old"])]
        events = [
            event(5, "update_serving_cert",
                  target_endpoint_id="ep-1", serving_cert_id="serving-new"),
            event(6, "update_serving_cert",
                  target_endpoint_id="ep-2", serving_cert_id="serving-new"),
            event(8, "retire_chain_ca",
                  target_endpoint_id="ep-1", ca_id="ca-old"),
        ]
        report = make_simulator(nodes, events).run()
        at_8 = snapshot_at(report, 8)
        # ep-1 不再可用，但 ep-2 仍提供旧链，节点整体仍可达。
        self.assertFalse(at_8.matrix["old-only"]["ep-1"].compatible)
        self.assertTrue(at_8.matrix["old-only"]["ep-2"].compatible)
        self.assertNotIn("old-only", at_8.disconnected_nodes)
        self.assertEqual(report.stranded_nodes, [])
        self.assertFalse(
            any(item.is_dangerous for item in report.dangerous_retirements)
        )


class LatencyAndRecoveryTest(unittest.TestCase):
    def test_node_latency_orders_recovery(self):
        # 信任更新按节点延迟生效，慢节点恢复更晚。
        nodes = [
            node("fast", ["ca-old"], latency=2),
            node("slow", ["ca-old"], latency=20),
        ]
        events = [
            event(5, "update_serving_cert",
                  target_endpoint_id="ep-1", serving_cert_id="serving-new"),
            event(6, "retire_chain_ca",
                  target_endpoint_id="ep-1", ca_id="ca-old"),
            event(7, "update_serving_cert",
                  target_endpoint_id="ep-2", serving_cert_id="serving-new"),
            event(8, "retire_chain_ca",
                  target_endpoint_id="ep-2", ca_id="ca-old"),
            event(10, "update_trust_bundle",
                  target_node_ids=["fast", "slow"], ca_id="ca-new"),
        ]
        report = make_simulator(nodes, events).run()

        recovery = {entry.node_id: entry for entry in report.recovery_order}
        self.assertEqual(recovery["fast"].recovered_at, 12)
        self.assertEqual(recovery["slow"].recovered_at, 30)
        self.assertEqual(
            [entry.node_id for entry in report.recovery_order],
            ["fast", "slow"],
        )
        self.assertEqual(recovery["slow"].via_endpoint_id, "ep-1")
        self.assertEqual(report.stranded_nodes, [])

    def test_targeted_trust_update_only_affects_selected_node(self):
        nodes = [
            node("updated", ["ca-old"], latency=0),
            node("untouched", ["ca-old"], latency=0),
        ]
        events = [
            event(5, "update_serving_cert",
                  target_endpoint_id="ep-1", serving_cert_id="serving-new"),
            event(6, "retire_chain_ca",
                  target_endpoint_id="ep-1", ca_id="ca-old"),
            event(7, "update_serving_cert",
                  target_endpoint_id="ep-2", serving_cert_id="serving-new"),
            event(8, "retire_chain_ca",
                  target_endpoint_id="ep-2", ca_id="ca-old"),
            event(9, "update_trust_bundle",
                  target_node_ids=["updated"], ca_id="ca-new"),
        ]
        report = make_simulator(nodes, events).run()
        self.assertEqual(report.stranded_nodes, ["untouched"])
        recovered = {entry.node_id: entry for entry in report.recovery_order}
        self.assertEqual(recovered["updated"].recovered_at, 9)
        self.assertIsNone(recovered["untouched"].recovered_at)


class RollbackTest(unittest.TestCase):
    def test_endpoint_rollback_restores_connectivity(self):
        # 端点下线导致完全失联，回滚上线后按时间恢复。
        nodes = [node("n", ["ca-old"])]
        events = [
            event(5, "endpoint_down", target_endpoint_id="ep-1"),
            event(6, "endpoint_down", target_endpoint_id="ep-2"),
            event(11, "endpoint_up", target_endpoint_id="ep-1"),
        ]
        report = make_simulator(nodes, events).run()

        at_6 = snapshot_at(report, 6)
        self.assertIn("n", at_6.disconnected_nodes)
        at_11 = snapshot_at(report, 11)
        self.assertNotIn("n", at_11.disconnected_nodes)

        window = next(item for item in report.disconnections
                      if item.node_id == "n")
        self.assertEqual(window.start_time, 6)
        self.assertEqual(window.end_time, 11)
        self.assertTrue(window.resolved)
        entry = report.recovery_order[0]
        self.assertEqual(entry.node_id, "n")
        self.assertEqual(entry.recovered_at, 11)
        self.assertEqual(entry.via_endpoint_id, "ep-1")

    def test_serving_cert_rollback_restores_old_trust(self):
        # 新证书导致旧信任节点失联，回滚到旧 serving 证书后恢复。
        nodes = [node("old-only", ["ca-old"])]
        events = [
            event(5, "update_serving_cert",
                  target_endpoint_id="ep-1", serving_cert_id="serving-new"),
            event(6, "retire_chain_ca",
                  target_endpoint_id="ep-1", ca_id="ca-old"),
            event(7, "update_serving_cert",
                  target_endpoint_id="ep-2", serving_cert_id="serving-new"),
            event(8, "retire_chain_ca",
                  target_endpoint_id="ep-2", ca_id="ca-old"),
            event(14, "update_serving_cert",
                  target_endpoint_id="ep-2", serving_cert_id="serving-old"),
        ]
        report = make_simulator(nodes, events).run()

        at_8 = snapshot_at(report, 8)
        self.assertIn("old-only", at_8.disconnected_nodes)
        at_14 = snapshot_at(report, 14)
        self.assertNotIn("old-only", at_14.disconnected_nodes)
        self.assertTrue(at_14.matrix["old-only"]["ep-2"].compatible)

        window = report.disconnections[0]
        self.assertEqual((window.start_time, window.end_time), (8, 14))
        recovery = report.recovery_order[0]
        self.assertEqual(recovery.via_endpoint_id, "ep-2")
        self.assertEqual(report.stranded_nodes, [])

    def test_multi_replica_matrix_is_computed_per_endpoint(self):
        nodes = [
            node("pinned", ["ca-old"], dial=["ep-1"]),
            node("fleet", ["ca-old", "ca-new"]),
        ]
        events = [
            event(5, "update_serving_cert",
                  target_endpoint_id="ep-1", serving_cert_id="serving-new"),
            event(6, "retire_chain_ca",
                  target_endpoint_id="ep-1", ca_id="ca-old"),
        ]
        report = make_simulator(nodes, events).run()
        at_6 = snapshot_at(report, 6)
        self.assertEqual(set(at_6.matrix["pinned"].keys()), {"ep-1"})
        self.assertFalse(at_6.matrix["pinned"]["ep-1"].compatible)
        self.assertIn("pinned", at_6.disconnected_nodes)
        self.assertNotIn("fleet", at_6.disconnected_nodes)

    def test_trust_bundle_removal_then_readd(self):
        # 信任回滚：移除新 CA 后失联，重新加入后恢复。
        nodes = [node("n", ["ca-old", "ca-new"])]
        events = [
            event(5, "update_serving_cert",
                  target_endpoint_id="ep-1", serving_cert_id="serving-new"),
            event(6, "retire_chain_ca",
                  target_endpoint_id="ep-1", ca_id="ca-old"),
            event(7, "update_serving_cert",
                  target_endpoint_id="ep-2", serving_cert_id="serving-new"),
            event(8, "retire_chain_ca",
                  target_endpoint_id="ep-2", ca_id="ca-old"),
            event(10, "update_trust_bundle", ca_id="ca-new", removed=True),
            event(20, "update_trust_bundle", ca_id="ca-new", removed=False),
        ]
        report = make_simulator(nodes, events).run()
        at_10 = snapshot_at(report, 10)
        self.assertIn("n", at_10.disconnected_nodes)
        at_20 = snapshot_at(report, 20)
        self.assertNotIn("n", at_20.disconnected_nodes)
        window = report.disconnections[0]
        self.assertEqual((window.start_time, window.end_time), (10, 20))
        self.assertEqual(report.stranded_nodes, [])

    def test_initially_disconnected_node_recovery_is_recorded(self):
        # 起点即失联（无客户端证书），补发后应计入恢复顺序。
        broken = node("n", ["ca-old"], client=None)
        nodes = [broken]
        events = [
            event(3, "update_client_cert",
                  target_node_ids=["n"], client_cert_id="client-a"),
        ]
        report = make_simulator(nodes, events).run()
        entry = report.recovery_order[0]
        self.assertEqual(entry.node_id, "n")
        self.assertEqual(entry.recovered_at, 3)
        self.assertEqual(entry.via_endpoint_id, "ep-1")
        self.assertEqual(report.stranded_nodes, [])


if __name__ == "__main__":
    unittest.main()
