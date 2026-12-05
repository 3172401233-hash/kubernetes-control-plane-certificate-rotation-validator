"""按 rollout 事件推演时间轴，评估多副本握手兼容性与恢复过程。"""

import copy
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .handshake import HandshakeResult, check_handshake
from .models import (
    CertificateAuthority,
    ClientCertificate,
    Endpoint,
    KubeletNode,
    RolloutEvent,
    ServingCertificate,
)

TRUST_FAILURE_REASONS = {
    "anchor_not_trusted",
    "incomplete_chain",
    "unknown_ca_in_chain",
}


@dataclass
class TimelineSnapshot:
    time: int
    matrix: Dict[str, Dict[str, HandshakeResult]]
    connected_nodes: List[str]
    disconnected_nodes: List[str]
    phase: str = "after"

    def to_dict(self) -> dict:
        return {
            "time": self.time,
            "phase": self.phase,
            "matrix": {
                node_id: {
                    endpoint_id: {
                        "compatible": result.compatible,
                        "reason": result.reason,
                        "matched_anchor": result.matched_anchor,
                    }
                    for endpoint_id, result in endpoints.items()
                }
                for node_id, endpoints in self.matrix.items()
            },
            "connected_nodes": list(self.connected_nodes),
            "disconnected_nodes": list(self.disconnected_nodes),
        }


@dataclass
class DisconnectionWindow:
    node_id: str
    start_time: int
    end_time: Optional[int]
    reasons: List[str]
    resolved: bool

    def to_dict(self) -> dict:
        return {
            "node_id": self.node_id,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "reasons": list(self.reasons),
            "resolved": self.resolved,
        }


@dataclass
class DangerousRetirement:
    time: int
    endpoint_id: str
    retired_ca_id: str
    stranded_nodes: List[str]
    affected_nodes: List[str]

    @property
    def is_dangerous(self) -> bool:
        return bool(self.stranded_nodes)

    def to_dict(self) -> dict:
        return {
            "time": self.time,
            "endpoint_id": self.endpoint_id,
            "retired_ca_id": self.retired_ca_id,
            "stranded_nodes": list(self.stranded_nodes),
            "affected_nodes": list(self.affected_nodes),
            "is_dangerous": self.is_dangerous,
        }


@dataclass
class RecoveryEntry:
    node_id: str
    recovered_at: Optional[int]
    node_latency: int
    via_endpoint_id: Optional[str]

    def to_dict(self) -> dict:
        return {
            "node_id": self.node_id,
            "recovered_at": self.recovered_at,
            "node_latency": self.node_latency,
            "via_endpoint_id": self.via_endpoint_id,
        }


@dataclass
class RotationReport:
    timeline: List[TimelineSnapshot] = field(default_factory=list)
    disconnections: List[DisconnectionWindow] = field(default_factory=list)
    stranded_nodes: List[str] = field(default_factory=list)
    dangerous_retirements: List[DangerousRetirement] = field(default_factory=list)
    recovery_order: List[RecoveryEntry] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "timeline": [snapshot.to_dict() for snapshot in self.timeline],
            "disconnections": [window.to_dict() for window in self.disconnections],
            "stranded_nodes": list(self.stranded_nodes),
            "dangerous_retirements": [
                item.to_dict() for item in self.dangerous_retirements
            ],
            "recovery_order": [entry.to_dict() for entry in self.recovery_order],
        }


class RotationSimulator:
    """持有可变 rollout 状态并逐时刻计算握手矩阵。"""

    def __init__(
        self,
        ca_by_id: Dict[str, CertificateAuthority],
        serving_certs: Dict[str, ServingCertificate],
        client_certs: Dict[str, ClientCertificate],
        endpoints: Dict[str, Endpoint],
        nodes: Dict[str, KubeletNode],
        events: List[RolloutEvent],
    ) -> None:
        self.ca_by_id = ca_by_id
        base_serving = copy.deepcopy(serving_certs)
        self._base_serving = base_serving
        self.client_certs = client_certs
        self.endpoints = copy.deepcopy(endpoints)
        self.nodes = copy.deepcopy(nodes)
        self.events = list(events)
        # 每个副本持有独立的 serving 证书状态，退役链不影响其它副本。
        self.serving_certs = {}
        for endpoint in self.endpoints.values():
            if endpoint.serving_cert_id:
                instance = copy.deepcopy(base_serving[endpoint.serving_cert_id])
                instance.cert_id = "%s@%s" % (
                    endpoint.serving_cert_id, endpoint.endpoint_id
                )
                self.serving_certs[instance.cert_id] = instance
                endpoint.serving_cert_id = instance.cert_id
            else:
                for cert in base_serving.values():
                    self.serving_certs.setdefault(cert.cert_id, cert)

    def _dial_targets(self, node: KubeletNode) -> List[str]:
        if node.dial_endpoint_ids:
            return list(node.dial_endpoint_ids)
        return list(self.endpoints.keys())

    def _anchor_chain_uses_ca(self, anchor: Optional[str], ca_id: str) -> bool:
        """判断命中的信任锚路径上是否包含某个（被退役的）CA。"""

        if not anchor:
            return False
        if anchor == ca_id:
            return True
        current = anchor
        visited = set()
        while current and current not in visited:
            visited.add(current)
            if current == ca_id:
                return True
            ca = self.ca_by_id.get(current)
            if ca is None or ca.is_root:
                break
            current = ca.issuer_id
            if ca.alternate_issuer_id and ca.alternate_issuer_id == ca_id:
                return True
        return False

    def _node_depends_on_ca(self, row, ca_id: str) -> bool:
        """节点是否仅能通过包含给定 CA 的信任路径连接（无替代路径）。"""

        compatible = [result for result in row.values() if result.compatible]
        if not compatible:
            return False
        return all(
            self._anchor_chain_uses_ca(result.matched_anchor, ca_id)
            for result in compatible
        )

    def compatibility_matrix(self, at_time: int
                             ) -> Dict[str, Dict[str, HandshakeResult]]:
        matrix: Dict[str, Dict[str, HandshakeResult]] = {}
        for node in self.nodes.values():
            row: Dict[str, HandshakeResult] = {}
            for endpoint_id in self._dial_targets(node):
                endpoint = self.endpoints[endpoint_id]
                row[endpoint_id] = check_handshake(
                    node,
                    endpoint,
                    self.serving_certs,
                    self.client_certs,
                    self.ca_by_id,
                    at_time,
                )
            matrix[node.node_id] = row
        return matrix

    @staticmethod
    def _node_connected(row: Dict[str, HandshakeResult]) -> bool:
        return any(result.compatible for result in row.values())

    @staticmethod
    def _failure_reasons(row: Dict[str, HandshakeResult]) -> List[str]:
        reasons = {
            result.reason
            for result in row.values()
            if not result.compatible
        }
        return sorted(reasons)

    def _scheduled_events(self) -> List[Tuple[int, int, RolloutEvent, Optional[str]]]:
        scheduled: List[Tuple[int, int, RolloutEvent, Optional[str]]] = []
        for index, event in enumerate(self.events):
            if event.event_type in ("update_trust_bundle", "update_client_cert"):
                for node in self.nodes.values():
                    if event.applies_to_node(node.node_id):
                        effective = event.effective_time_for(
                            node.node_id, node.latency
                        )
                        scheduled.append((effective, index, event, node.node_id))
            else:
                scheduled.append((event.time, index, event, None))
        scheduled.sort(key=lambda item: (item[0], item[1]))
        return scheduled

    def _apply(self, event: RolloutEvent, node_id: Optional[str]) -> None:
        event_type = event.event_type
        if event_type == "update_serving_cert":
            endpoint = self.endpoints[event.target_endpoint_id]
            template = self._base_serving[event.serving_cert_id]
            instance = copy.deepcopy(template)
            instance.cert_id = "%s@%s" % (
                event.serving_cert_id, endpoint.endpoint_id
            )
            self.serving_certs[instance.cert_id] = instance
            endpoint.serving_cert_id = instance.cert_id
        elif event_type == "retire_chain_ca":
            endpoint = self.endpoints[event.target_endpoint_id]
            if endpoint.serving_cert_id:
                serving = self.serving_certs[endpoint.serving_cert_id]
                if event.ca_id in serving.chain and \
                        event.ca_id not in serving.retired_chain_ids:
                    serving.retired_chain_ids.append(event.ca_id)
        elif event_type == "update_trust_bundle":
            node = self.nodes[node_id]
            trusted = set(node.trusted_ca_ids)
            if event.removed:
                trusted.discard(event.ca_id)
            else:
                trusted.add(event.ca_id)
            node.trusted_ca_ids = sorted(trusted)
        elif event_type == "update_client_cert":
            self.nodes[node_id].client_cert_id = event.client_cert_id
        elif event_type == "endpoint_up":
            self.endpoints[event.target_endpoint_id].active = True
        elif event_type == "endpoint_down":
            self.endpoints[event.target_endpoint_id].active = False

    def _snapshot(self, at_time: int, phase: str = "after") -> TimelineSnapshot:
        matrix = self.compatibility_matrix(at_time)
        connected = sorted(
            node_id
            for node_id, row in matrix.items()
            if self._node_connected(row)
        )
        disconnected = sorted(node_id for node_id in matrix if node_id not in connected)
        return TimelineSnapshot(
            at_time, matrix, connected, disconnected, phase=phase
        )

    def _evaluate_retirement(self, event, pre_matrix, post_matrix, at_time,
                             findings) -> None:
        endpoint_id = event.target_endpoint_id
        stranded: List[str] = []
        affected: List[str] = []
        for node_id, post_row in post_matrix.items():
            after = post_row.get(endpoint_id)
            pre_row = pre_matrix.get(node_id, {})
            relied_on_ca = self._node_depends_on_ca(pre_row, event.ca_id)
            endpoint_broken = bool(
                after and not after.compatible
                and after.reason in TRUST_FAILURE_REASONS
            )
            if relied_on_ca:
                affected.append(node_id)
                if not self._node_connected(post_row):
                    stranded.append(node_id)
        findings.append(
            DangerousRetirement(
                time=at_time,
                endpoint_id=endpoint_id,
                retired_ca_id=event.ca_id,
                stranded_nodes=sorted(stranded),
                affected_nodes=sorted(affected),
            )
        )

    def _build_windows(self, snapshots: List[TimelineSnapshot]
                       ) -> Tuple[List[DisconnectionWindow], List[str]]:
        windows: List[DisconnectionWindow] = []
        open_window: Dict[str, DisconnectionWindow] = {}

        first = snapshots[0]
        for node_id in first.disconnected_nodes:
            open_window[node_id] = DisconnectionWindow(
                node_id=node_id,
                start_time=first.time,
                end_time=None,
                reasons=self._failure_reasons(first.matrix[node_id]),
                resolved=False,
            )

        for snapshot in snapshots[1:]:
            for node_id, row in snapshot.matrix.items():
                connected = self._node_connected(row)
                if connected and node_id in open_window:
                    window = open_window.pop(node_id)
                    window.end_time = snapshot.time
                    window.resolved = True
                    windows.append(window)
                elif not connected and node_id not in open_window:
                    open_window[node_id] = DisconnectionWindow(
                        node_id=node_id,
                        start_time=snapshot.time,
                        end_time=None,
                        reasons=self._failure_reasons(row),
                        resolved=False,
                    )

        windows.extend(open_window.values())
        stranded = sorted(window.node_id for window in open_window.values())
        # 同刻起止为事件内部瞬态（基线 before 与 after 之间），无实际失联时长。
        windows = [
            window
            for window in windows
            if not window.resolved or window.end_time != window.start_time
        ]
        windows.sort(key=lambda window: (window.start_time, window.node_id))
        return windows, stranded

    def _build_recovery_order(self, snapshots: List[TimelineSnapshot]
                              ) -> List[RecoveryEntry]:
        ever_disconnected = set(snapshots[0].disconnected_nodes)
        recovered: Dict[str, RecoveryEntry] = {}
        previous_connected: set = set(snapshots[0].connected_nodes)

        for snapshot in snapshots[1:]:
            connected_now = set(snapshot.connected_nodes)
            for node_id in sorted(connected_now - previous_connected):
                if node_id in ever_disconnected and node_id not in recovered:
                    via_endpoint = next(
                        (
                            endpoint_id
                            for endpoint_id, result
                            in snapshot.matrix[node_id].items()
                            if result.compatible
                        ),
                        None,
                    )
                    recovered[node_id] = RecoveryEntry(
                        node_id=node_id,
                        recovered_at=snapshot.time,
                        node_latency=self.nodes[node_id].latency,
                        via_endpoint_id=via_endpoint,
                    )
            ever_disconnected.update(snapshot.disconnected_nodes)
            previous_connected = connected_now

        entries = list(recovered.values())
        for node_id in sorted(ever_disconnected - set(recovered)):
            entries.append(
                RecoveryEntry(
                    node_id=node_id,
                    recovered_at=None,
                    node_latency=self.nodes[node_id].latency,
                    via_endpoint_id=None,
                )
            )
        entries.sort(
            key=lambda entry: (
                entry.recovered_at is None,
                entry.recovered_at if entry.recovered_at is not None else 0,
                entry.node_id,
            )
        )
        return entries

    def run(self) -> RotationReport:
        scheduled = self._scheduled_events()
        snapshots: List[TimelineSnapshot] = []
        retirement_findings: List[DangerousRetirement] = []

        if not scheduled:
            snapshots.append(self._snapshot(0, phase="before"))
        else:
            distinct_times = sorted({item[0] for item in scheduled})
            index_by_time: Dict[int, List[Tuple[int, RolloutEvent, Optional[str]]]] = {}
            for effective, _order, event, node_id in scheduled:
                index_by_time.setdefault(effective, []).append(
                    (_order, event, node_id)
                )

            baseline_time = distinct_times[0]
            snapshots.append(self._snapshot(baseline_time, phase="before"))
            for at_time in distinct_times:
                pre_snapshot = self._snapshot(at_time)
                pre_matrix = copy.deepcopy(pre_snapshot.matrix)

                group = index_by_time[at_time]
                for _order, event, node_id in group:
                    self._apply(event, node_id)

                post_snapshot = self._snapshot(at_time)
                snapshots.append(post_snapshot)
                for _order, event, _node_id in group:
                    if event.event_type == "retire_chain_ca":
                        self._evaluate_retirement(
                            event,
                            pre_matrix,
                            post_snapshot.matrix,
                            at_time,
                            retirement_findings,
                        )

        windows, stranded = self._build_windows(snapshots)
        recovery_order = self._build_recovery_order(snapshots)
        return RotationReport(
            timeline=snapshots,
            disconnections=windows,
            stranded_nodes=stranded,
            dangerous_retirements=retirement_findings,
            recovery_order=recovery_order,
        )
