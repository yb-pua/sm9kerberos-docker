"""轻量 Prometheus 文本指标（无第三方依赖）。

每个进程一个 Registry；counter / gauge / histogram（固定桶）。
/metrics 输出标准 Prometheus 文本格式。
"""

import threading


class Registry:
    def __init__(self):
        self._lock = threading.Lock()
        self._counters = {}      # name -> {labels_tuple: value}
        self._gauges = {}
        self._hists = {}         # name -> (buckets, {labels: [cum..., sum, count]})
        self._help = {}

    @staticmethod
    def _key(labels):
        return tuple(sorted((labels or {}).items()))

    def _label_str(self, labels):
        if not labels:
            return ""
        return "{" + ",".join(f'{k}="{v}"' for k, v in sorted(labels.items())) + "}"

    def counter(self, name, help_text="", labels=None, add: float = 1.0):
        with self._lock:
            self._help.setdefault(name, help_text)
            d = self._counters.setdefault(name, {})
            k = self._key(labels)
            d[k] = d.get(k, 0.0) + add

    def gauge(self, name, value, help_text="", labels=None):
        with self._lock:
            self._help.setdefault(name, help_text)
            self._gauges.setdefault(name, {})[self._key(labels)] = value

    def observe(self, name, value, help_text="",
                buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0,
                         2.5, 5.0, 10.0), labels=None):
        with self._lock:
            self._help.setdefault(name, help_text)
            bks, series = self._hists.setdefault(name, (tuple(buckets), {}))
            k = self._key(labels)
            cum = series.setdefault(k, [0.0] * len(bks) + [0.0, 0.0])
            for i, b in enumerate(bks):
                if value <= b:
                    cum[i] += 1
            cum[-2] += value          # _sum
            cum[-1] += 1              # _count

    @staticmethod
    def _render_labels(key_tuple) -> str:
        if not key_tuple:
            return ""
        return "{" + ",".join(f'{k}="{v}"' for k, v in key_tuple) + "}"

    @staticmethod
    def _merge_label(key_tuple, extra_k, extra_v) -> str:
        items = sorted(list(key_tuple) + [(extra_k, extra_v)])
        return "{" + ",".join(f'{k}="{v}"' for k, v in items) + "}"

    def render(self) -> str:
        lines = []
        with self._lock:
            for name, help_text in self._help.items():
                lines.append(f"# HELP {name} {help_text}")
                if name in self._gauges:
                    lines.append(f"# TYPE {name} gauge")
                    for lk, v in self._gauges[name].items():
                        lines.append(f"{name}{self._render_labels(lk)} {v}")
                    continue
                if name in self._hists:
                    lines.append(f"# TYPE {name} histogram")
                    bks, series = self._hists[name]
                    for lk, cum in series.items():
                        for i, b in enumerate(bks):
                            lbl = self._merge_label(lk, "le", f"{b}")
                            lines.append(f"{name}_bucket{lbl} {cum[i]}")
                        lbl = self._merge_label(lk, "le", "+Inf")
                        lines.append(f"{name}_bucket{lbl} {cum[-1]}")
                        base = self._render_labels(lk)
                        lines.append(f"{name}_sum{base} {cum[-2]}")
                        lines.append(f"{name}_count{base} {cum[-1]}")
                    continue
                lines.append(f"# TYPE {name} counter")
                for lk, v in self._counters.get(name, {}).items():
                    lines.append(f"{name}{self._render_labels(lk)} {v}")
        return "\n".join(lines) + "\n"

    def snapshot(self) -> dict:
        """供网关聚合的结构化快照（仅计数器与 gauge）。"""
        with self._lock:
            counters = {name: sum(s.values())
                        for name, s in self._counters.items()}
            hist = {}
            for name, (_bks, series) in self._hists.items():
                hist[name] = sum(cum[-1] for cum in series.values())
                hist[name + "_sum"] = round(sum(cum[-2] for cum in series.values()), 6)
            gauges = {}
            for name, series in self._gauges.items():
                gauges[name] = {dict(k).get("node", ""): v
                                for k, v in series.items()}
            return {"counters": counters, "gauges": gauges, "hist": hist}


REGISTRY = Registry()
