"""
What a name is made of: the words in it, and the domain under it.
"""

import re
from functools import lru_cache

from phishwatch.config import Config

SHORT = 4  # letters
# dazza-login.eastus.cloudapp.azure.com is a machine of a customer, who chose the first part
AZURE_MACHINE = ".cloudapp.azure.com"


@lru_cache(maxsize=None)
def _stands(word: str, own: bool):
    """A search for a short word where nothing but a dot, a hyphen or a number touches it."""
    word = re.escape(word)
    form = f"(?:{word}[a-z]*|[a-z]*{word})" if own else word
    return re.compile(rf"(?<![a-z0-9]){form}\d{{0,4}}(?![a-z0-9])").search


def carries(name: str, word: str, own: bool = False) -> bool:
    """
    Whether a name carries a word.

    A long word counts wherever it stands. One of four letters or fewer is also inside words that
    have nothing to do with it, as abb is in rabbit and cip in recipes, so it counts only when it
    stands alone. A short name of your own counts too where a word begins or ends with it, as in
    mzdpay and mymzd.
    """
    if word not in name:
        return False
    return len(word) > SHORT or _stands(word, own)(name) is not None


def is_own_site(name: str) -> bool:
    """Whether a name is one of the addresses under which the large clouds run their services."""
    return f".{name}".endswith(Config.OWN_SITES) and not name.endswith(AZURE_MACHINE)


def registered(name: str) -> str:
    """
    The domain that somebody registered: login.dazza.com.kw stands on dazza.com.kw.

    Under a shared host such as pages.dev it is the name that the customer chose there.
    """
    labels = name.lower().split(".")
    if name.lower().endswith(AZURE_MACHINE):
        return ".".join(labels[-5:])
    two = len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in Config.SECOND_LEVELS
    if two or ".".join(labels[-2:]) in Config.SHARED_HOSTS:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])
