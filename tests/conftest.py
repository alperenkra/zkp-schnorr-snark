import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from schnorr.group import GROUPS, ModPGroup  # noqa: E402

# Tiny group (p = 23, q = 11, g = 2) small enough to enumerate every transcript.
TOY = ModPGroup(name="toy-23", p=23, q=11, g=2, security_bits=0)


@pytest.fixture(params=sorted(GROUPS))
def group(request):
    return GROUPS[request.param]


@pytest.fixture
def toy():
    return TOY
