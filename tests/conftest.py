"""pytest 共享 fixture：MemoryStore + 临时 SQLite DB 的 ServerRuntime。"""

import os
import sys
import tempfile

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def make_db(tmp_path):
    from platform.db import Database
    return Database(sqlite_path=str(tmp_path / "v9_test.db"))


@pytest.fixture(scope="session")
def runtime():
    """单节点共享运行时（模拟生物模式）。"""
    from platform.runtime import ServerRuntime
    rt = ServerRuntime(node_id="node-test", biometric_mode="simulated")
    yield rt
    rt.shutdown()


@pytest.fixture()
def rt_with_db(tmp_path):
    """带 SQLite 审计链的运行时。"""
    from platform.runtime import ServerRuntime
    db = make_db(tmp_path)
    rt = ServerRuntime(node_id="node-audit", store=None, db=db,
                       biometric_mode="simulated")
    yield rt
    rt.shutdown()
