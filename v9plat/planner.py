"""可选LLM规划适配器。

模型只产生候选工具调用，不接触票据、密钥、生物材料，也不拥有最终授权权。
"""

import json
import time
import urllib.request
from typing import Optional

from core.common import sm3


class PlannerError(RuntimeError):
    pass


class PlannerAdapter:
    def __init__(self, mode: str = "disabled", endpoint: str = "",
                 api_key: str = "", model: str = ""):
        self.mode = str(mode or "disabled").lower()
        self.endpoint = endpoint
        self.api_key = api_key
        self.model = model or "unspecified"
        if self.mode not in ("disabled", "replay", "openai_compatible"):
            raise PlannerError(f"unsupported LLM mode: {self.mode}")

    @staticmethod
    def _validate_candidate(value: dict) -> dict:
        if not isinstance(value, dict):
            raise PlannerError("planner output must be an object")
        tool = str(value.get("tool", ""))
        action = str(value.get("action", "read"))
        resource_id = str(value.get("resource_id", ""))
        arguments = value.get("arguments") or {}
        if not tool or not resource_id or action != "read" or \
                not isinstance(arguments, dict):
            raise PlannerError("invalid candidate tool call")
        if len(json.dumps(arguments, ensure_ascii=False)) > 32768:
            raise PlannerError("candidate arguments too large")
        return {"tool": tool, "action": action,
                "resource_id": resource_id, "arguments": arguments}

    def plan(self, task_text: str, tool_catalog: list,
             replay_candidate: Optional[dict] = None) -> dict:
        started = time.perf_counter()
        task_text = str(task_text or "")[:4096]
        prompt = {
            "instruction": "Select one allowed tool. Return JSON only with "
                           "tool, action=read, resource_id, arguments.",
            "task": task_text,
            "tools": tool_catalog,
        }
        prompt_bytes = json.dumps(prompt, ensure_ascii=False,
                                  sort_keys=True).encode()
        if self.mode == "disabled":
            raise PlannerError("LLM planner disabled")
        if self.mode == "replay":
            raw_obj = replay_candidate
        else:
            if not self.endpoint:
                raise PlannerError("LLM endpoint not configured")
            body = json.dumps({
                "model": self.model,
                "temperature": 0,
                "messages": [
                    {"role": "system", "content": prompt["instruction"]},
                    {"role": "user", "content": json.dumps(
                        {"task": task_text, "tools": tool_catalog},
                        ensure_ascii=False)},
                ],
                "response_format": {"type": "json_object"},
            }, ensure_ascii=False).encode("utf-8")
            req = urllib.request.Request(self.endpoint, data=body,
                                         method="POST")
            req.add_header("Content-Type", "application/json")
            if self.api_key:
                req.add_header("Authorization", f"Bearer {self.api_key}")
            try:
                with urllib.request.urlopen(req, timeout=60) as resp:
                    outer = json.loads(resp.read().decode("utf-8"))
                content = outer["choices"][0]["message"]["content"]
                raw_obj = json.loads(content)
            except Exception as e:
                raise PlannerError("LLM request or response failed") from e
        candidate = self._validate_candidate(raw_obj)
        output_bytes = json.dumps(candidate, ensure_ascii=False,
                                  sort_keys=True).encode()
        return {
            "llm_mode": self.mode,
            "model": self.model if self.mode == "openai_compatible" else
                     "deterministic-replay",
            "candidate": candidate,
            "prompt_hash": sm3(prompt_bytes).hex(),
            "output_hash": sm3(output_bytes).hex(),
            "planning_ms": round((time.perf_counter() - started) * 1000.0, 2),
        }
