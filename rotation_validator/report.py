"""把 RotationReport 渲染成人类可读文本。"""

from .simulator import RotationReport


def _mark(compatible: bool) -> str:
    return "OK " if compatible else "FAIL"


def render_report(report: RotationReport) -> str:
    lines = []
    lines.append("== 控制面 serving CA 轮换离线验证报告 ==")
    lines.append("")

    lines.append("-- 各时刻握手兼容性矩阵 --")
    for snapshot in report.timeline:
        lines.append("t=%s (%s)  失联节点: %s"
                     % (snapshot.time, snapshot.phase,
                        ",".join(snapshot.disconnected_nodes) or "无"))
        for node_id in sorted(snapshot.matrix):
            cells = []
            for endpoint_id in sorted(snapshot.matrix[node_id]):
                result = snapshot.matrix[node_id][endpoint_id]
                cells.append("%s[%s] %s"
                             % (_mark(result.compatible),
                                endpoint_id,
                                result.reason))
            lines.append("  %s -> %s" % (node_id, " | ".join(cells)))
    lines.append("")

    lines.append("-- 失联节点与窗口 --")
    if not report.disconnections:
        lines.append("无失联窗口")
    for window in report.disconnections:
        end = "未恢复" if window.end_time is None else "t=%s" % window.end_time
        lines.append(
            "  %s: 起始 t=%s, 结束 %s, 原因=%s"
            % (window.node_id, window.start_time, end, ",".join(window.reasons))
        )
    lines.append("")

    lines.append("-- 危险退役时间 --")
    dangerous = [item for item in report.dangerous_retirements if item.is_dangerous]
    if not dangerous:
        lines.append("无危险退役（旧 CA 摘除时仍有可达副本）")
    for item in dangerous:
        lines.append(
            "  t=%s 在 %s 退役 CA %s：孤立节点 %s；受影响节点 %s"
            % (item.time, item.endpoint_id, item.retired_ca_id,
               ",".join(item.stranded_nodes) or "无",
               ",".join(item.affected_nodes) or "无")
        )
    lines.append("")

    lines.append("-- 恢复顺序 --")
    if not report.recovery_order:
        lines.append("无需恢复")
    for entry in report.recovery_order:
        if entry.recovered_at is None:
            lines.append("  %s: 未恢复（节点延迟=%s）"
                         % (entry.node_id, entry.node_latency))
        else:
            lines.append(
                "  %s: t=%s 经 %s 恢复（节点延迟=%s）"
                % (entry.node_id, entry.recovered_at,
                   entry.via_endpoint_id, entry.node_latency)
            )

    lines.append("")
    lines.append("最终失联节点: %s"
                 % (",".join(report.stranded_nodes) or "无"))
    return "\n".join(lines)
