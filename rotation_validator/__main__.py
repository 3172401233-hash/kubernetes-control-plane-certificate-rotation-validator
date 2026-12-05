"""命令行入口：python -m rotation_validator scenario.json [--json]。"""

import argparse
import json
import sys

from .report import render_report
from .scenario import ScenarioError, load_scenario
from .simulator import RotationSimulator


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="离线推演 apiserver serving CA 轮换，不连接真实集群。"
    )
    parser.add_argument("scenario", help="轮换场景 JSON 文件路径")
    parser.add_argument(
        "--json",
        action="store_true",
        help="输出结构化 JSON 而非文本报告",
    )
    args = parser.parse_args(argv)

    try:
        ca_by_id, serving_certs, client_certs, endpoints, nodes, events = \
            load_scenario(args.scenario)
    except (OSError, ValueError, ScenarioError) as exc:
        print("场景加载失败: %s" % exc, file=sys.stderr)
        return 2

    report = RotationSimulator(
        ca_by_id, serving_certs, client_certs, endpoints, nodes, events
    ).run()

    if args.json:
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(render_report(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
