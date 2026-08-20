"""三方向实验数据导出为 Excel（离线分析用）。

每个实验一个 sheet（原始 summary CSV），外加「汇总」sheet（三方向核心指标）。
输出：数据/三方向实验数据.xlsx
"""

import csv
from pathlib import Path

from openpyxl import Workbook
from openpyxl.styles import Font

V7 = Path("/home/yfish/trae/code/V7大论文逻辑版-预上线")
OUT = Path("/home/yfish/trae/code/V8系统验证/数据/三方向实验数据.xlsx")

# (sheet 名, CSV 相对路径)
EXPORTS = [
    ("A1密钥恢复", "方向一/实验/实验一密钥恢复/结果/expA1_summary.csv"),
    ("A2噪声鲁棒", "方向一/实验/实验二噪声鲁棒/结果/expA2_summary.csv"),
    ("A3端到端", "方向一/实验/实验三端到端/结果/expA3_summary.csv"),
    ("A4性能对比", "方向一/实验/实验四性能对比/结果/expA4_summary.csv"),
    ("A5攻击隐私", "方向一/实验/实验五攻击隐私/结果/expA5_summary.csv"),
    ("B0发现打洞", "方向二/实验/实验零发现打洞/结果/expB1_summary.csv"),
    ("B1准入", "方向二/实验/实验一准入/结果/expB1_summary.csv"),
    ("B2扩展性", "方向二/实验/实验二扩展性/结果/expB2_summary.csv"),
    ("B3整形", "方向二/实验/实验三整形/结果/expB3_summary.csv"),
    ("B4攻击", "方向二/实验/实验四攻击/结果/expB4_summary.csv"),
    ("C0身份锚定", "方向三/实验/实验零身份锚定/结果/expC0_agent_id.csv"),
    ("C1场景审计", "方向三/实验/实验一场景审计/结果/expC1_scenarios.csv"),
    ("C2性能", "方向三/实验/实验二性能/结果/expC2_performance.csv"),
    ("C3攻击消融", "方向三/实验/实验三攻击消融/结果/expC3_attack_matrix.csv"),
    ("C4安全矩阵", "方向三/实验/实验四安全矩阵/结果/expC4_security_matrix.csv"),
]


def read_csv(path):
    p = V7 / path
    if not p.exists():
        return [], []
    with open(p, encoding="utf-8") as f:
        rows = list(csv.reader(f))
    data = [r for r in rows if r and not r[0].startswith("#")]
    header = data[0] if data else []
    body = data[1:] if data else []
    return header, body


def _pct(x):
    try:
        return f"{float(x) * 100:.1f}%"
    except (TypeError, ValueError):
        return str(x) if x is not None else "—"


def summary_rows():
    """三方向核心指标（供汇总 sheet）。"""
    out = []
    def kv(path):
        d = {}
        h, b = read_csv(path)
        if h and "metric" in h and "value" in h:
            i, j = h.index("metric"), h.index("value")
            for r in b:
                d[r[i]] = r[j]
        return d

    a1 = kv("方向一/实验/实验一密钥恢复/结果/expA1_summary.csv")
    out.append(["方向一", "A1 密钥恢复", "五图投票 KRR", _pct(a1.get("vote5_krr"))])
    out.append(["方向一", "A1 密钥恢复", "单图 KRR", _pct(a1.get("single_krr"))])
    out.append(["方向一", "A1 密钥恢复", "异人 FAR", a1.get("impostor_far", "0")])
    out.append(["方向一", "A1 密钥恢复", "EER / AUC", f"{a1.get('context_eer','0')} / {a1.get('context_auc','0')}"])

    h, b = read_csv("方向一/实验/实验二噪声鲁棒/结果/expA2_summary.csv")
    for r in b:
        out.append(["方向一", "A2 噪声鲁棒", r[0], _pct(r[2]) if len(r) > 2 else r[1]])

    a5 = kv("方向一/实验/实验五攻击隐私/结果/expA5_summary.csv")
    out.append(["方向一", "A5 攻击隐私", "攻击拦截", f"{a5.get('attacks_blocked')}/{a5.get('attacks_total')}"])

    h, b = read_csv("方向二/实验/实验四攻击/结果/expB4_summary.csv")
    for r in b:
        out.append(["方向二", "B4 攻击拦截", r[0], _pct(r[2]) if len(r) > 2 else r[1]])

    h, b = read_csv("方向三/实验/实验四安全矩阵/结果/expC4_security_matrix.csv")
    for r in b:
        if len(r) >= 3 and r[1] == "ours":
            out.append(["方向三", "C4 安全矩阵", r[0], "✓" if r[2] == "1" else r[2]])

    h, b = read_csv("方向三/实验/实验二性能/结果/expC2_performance.csv")
    for r in b:
        out.append(["方向三", "C2 性能", f"{r[0]} c={r[1]}",
                    f"p50={float(r[2]):.0f}ms qps={float(r[4]):.0f}"])

    return out


def main():
    wb = Workbook()
    wb.remove(wb.active)

    # 汇总 sheet
    ws = wb.create_sheet("汇总")
    ws.append(["方向", "实验", "指标", "值"])
    for row in summary_rows():
        ws.append(row)
    for c in ws[1]:
        c.font = Font(bold=True)

    # 每个实验一个 sheet（原始 CSV）
    for name, path in EXPORTS:
        header, body = read_csv(path)
        if not header:
            continue
        ws = wb.create_sheet(name[:31])  # sheet 名限 31 字符
        ws.append(header)
        for r in body:
            ws.append(r)
        for c in ws[1]:
            c.font = Font(bold=True)

    OUT.parent.mkdir(parents=True, exist_ok=True)
    wb.save(OUT)
    print(f"已导出: {OUT}")
    print(f"sheet 数: {len(wb.sheetnames)}")


if __name__ == "__main__":
    main()
