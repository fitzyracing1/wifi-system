import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wifi_system.bench import make_pair  # noqa: E402
from wifi_system.channel import Channel  # noqa: E402
from wifi_system.link import Link  # noqa: E402

NODE_MAC = "02:57:49:00:00:01"
CTL_MAC = "02:57:49:00:00:02"


@pytest.fixture
def pair():
    c, n = make_pair(NODE_MAC, CTL_MAC)
    yield c, n
    c.close()
    n.close()


@pytest.fixture
def clean_link(pair):
    c, n = pair
    return Link(c, n, Channel(seed=1), Channel(seed=2))
