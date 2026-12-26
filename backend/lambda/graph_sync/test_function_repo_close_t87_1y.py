"""ENC-TSK-T87-1Y: closing a repository over a FunctionEngine flushes and releases the engine; it never reaches for engine.db."""
import os
import sys

HERE = os.path.dirname(__file__)
sys.path.insert(0, HERE)
import graph_repo as gr  # noqa: E402


class _Engine:                       # no .db on purpose: that is what the layer's own close() reads
    def __init__(self):
        self.closed = 0

    def close(self):
        self.closed += 1


class _Repo(gr._FunctionRepositoryMixin):
    def __init__(self, fail_flush=False):
        self.engine, self.order, self.fail_flush = _Engine(), [], fail_flush

    def flush(self):
        self.order.append("flush")
        if self.fail_flush:
            raise RuntimeError("flush failed")


def test_close_flushes_then_releases_the_engine():
    r = _Repo()
    r.close()
    assert r.order == ["flush"] and r.engine.closed == 1


def test_the_engine_is_released_even_when_the_flush_raises():
    r = _Repo(fail_flush=True)
    try:
        r.close()
        raise AssertionError("the flush error must surface")
    except RuntimeError:
        pass
    assert r.engine.closed == 1
