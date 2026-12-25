"""feed_query tests (ENC-TSK-V04).

The older tests in this directory were written against the corpus as it was built before the incremental refresh:
a full read after every TTL, through fakes of the project query and the documents scan. They stay exactly as they
are and exercise that path, which is kept in the function as the way back (FEED_CORPUS_INCREMENTAL=off) and is the
reference the correctness test in test_corpus_incremental_v04.py compares the incremental corpus against. Tests of
the incremental path set the switch to "on" themselves."""

import pytest


@pytest.fixture(autouse=True)
def _corpus_full_path_by_default(monkeypatch):
    monkeypatch.setenv("FEED_CORPUS_INCREMENTAL", "off")
