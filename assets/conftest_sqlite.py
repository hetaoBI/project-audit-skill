"""测试脚手架模板：SQLite 测试库 + 配置指向 example。

为什么这么写（两个都是踩过的坑，改的时候别改回去）：

1. **配置环境变量在收集期就指向 example**。否则开发机 `config.ini` 里的开关会渗进测试——
   典型症状是"单跑某个测试文件被 401 拦，全量跑却是绿的"，因为 pytest 按字母序先加载了
   某个在模块级改 environ 的文件。把它统一钉在这里，隐性耦合就消失了。

2. **测试库一律 SQLite，但跑的是生产代码路径**。方言差异（MySQL 命名锁、Hive 专用 SQL）
   的正确处理是「把引擎换成 SQLite，让那段逻辑自己按方言放行」，而不是 mock 掉整个函数——
   mock 掉之后这块代码就不再被测试覆盖了，等于把它从测试里删除。

把 <PROJ> / app 换成本项目的实际名字后即可用。
"""
from __future__ import annotations

import os
import tempfile
from pathlib import Path

import pytest

_BACKEND_DIR = Path(__file__).resolve().parent.parent
# 必须在 import 业务模块之前设置：配置是在 import 期被读取的
os.environ["<PROJ>_CONFIG"] = str(_BACKEND_DIR / "config.ini.example")

from sqlalchemy import create_engine  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402


@pytest.fixture()
def session_factory():
    """临时文件 SQLite。跨连接可见，适合需要多个 session 的用例。

    只需要单连接时用 create_engine("sqlite://")（纯内存）更快。
    """
    from app.config import get_settings
    from app.models import Base

    get_settings.cache_clear()  # 配置有缓存时必须清，否则跨用例串味
    tf = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    tf.close()
    engine = create_engine(f"sqlite:///{tf.name}")
    Base.metadata.create_all(engine)
    yield sessionmaker(bind=engine, autoflush=False, expire_on_commit=False, future=True)
    Path(tf.name).unlink(missing_ok=True)


@pytest.fixture(autouse=True)
def _redirect_side_engines(monkeypatch):
    """把「不走 session 的那些引擎」也指向 SQLite。

    典型漏网之鱼：MySQL 命名锁、健康检查、后台任务里自己 create_engine 的地方。
    它们会真去连生产库然后失败（更糟的情况是连上了）。这里只换引擎、不 stub 逻辑。
    用不到就整段删掉。
    """
    from app.utils import db_lock

    engine = create_engine("sqlite://")
    monkeypatch.setattr(db_lock, "get_engine", lambda: engine)


def client_for(session_maker):
    """给 sessionmaker 套一个依赖注入好的 TestClient。"""
    from fastapi.testclient import TestClient

    from app.db import get_session
    from app.main import app

    def _override():
        with session_maker() as s:
            yield s

    app.dependency_overrides[get_session] = _override
    return TestClient(app)
