import pytest

from smartaudit_analysis.pragma import PragmaError, pragmas_in, select_solc_version

AVAIL = ["0.4.26", "0.5.17", "0.6.12", "0.7.6", "0.8.19", "0.8.20", "0.8.26", "0.8.39", "0.9.0"]


@pytest.mark.parametrize(
    "pragma,expected",
    [
        ("^0.8.20", "0.8.39"),
        ("^0.8.0", "0.8.39"),
        ("0.8.19", "0.8.19"),
        ("=0.8.20", "0.8.20"),
        (">=0.7.0 <0.8.0", "0.7.6"),
        (">=0.4.22 <0.6.0", "0.5.17"),
        ("~0.6.0", "0.6.12"),
        ("^0.4.24", "0.4.26"),
        ("0.7", "0.7.6"),
        ("<0.6.0 || ^0.7.0", "0.7.6"),
        (">0.8.26 <0.9.0", "0.8.39"),
        (">=0.8.0", "0.9.0"),
    ],
)
def test_select(pragma, expected):
    assert select_solc_version([f"pragma solidity {pragma};\ncontract A {{}}"], AVAIL) == expected


def test_multiple_files_intersect():
    a = "pragma solidity ^0.8.0;"
    b = "pragma solidity <=0.8.20;"
    assert select_solc_version([a, b], AVAIL) == "0.8.20"


def test_comments_ignored():
    src = "// pragma solidity 0.4.26;\n/* pragma solidity 0.5.0; */\npragma solidity ^0.8.20;"
    assert pragmas_in(src) == ["^0.8.20"]


def test_no_pragma_takes_newest():
    assert select_solc_version(["contract A {}"], AVAIL) == "0.9.0"


def test_unsatisfiable():
    with pytest.raises(PragmaError, match="no installed solc"):
        select_solc_version(["pragma solidity 0.8.99;"], AVAIL)


def test_one_shot_iterables():
    assert select_solc_version(iter(["pragma solidity ^0.7.0;"]), iter(AVAIL)) == "0.7.6"
