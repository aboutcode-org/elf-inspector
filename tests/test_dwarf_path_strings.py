# -*- coding: utf-8 -*-
#
# Copyright (c) nexB Inc. and others. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
# See https://github.com/aboutcode-org/elf-inspector for support or download.
# See https://aboutcode.org for more information about nexB OSS projects.
#

from types import SimpleNamespace

from elf_inspector import dwarf


def make_cu(comp_dir):
    attributes = {} if comp_dir is None else {"DW_AT_comp_dir": SimpleNamespace(value=comp_dir)}
    return SimpleNamespace(get_top_DIE=lambda: SimpleNamespace(attributes=attributes))


def test_get_comp_dir_decodes_bytes_and_keeps_str():
    assert dwarf.get_comp_dir(make_cu(b"/src/app")) == "/src/app"
    assert dwarf.get_comp_dir(make_cu("/src/app")) == "/src/app"


def test_get_comp_dir_is_empty_when_missing_or_empty():
    assert dwarf.get_comp_dir(make_cu(None)) == ""
    assert dwarf.get_comp_dir(make_cu(b"")) == ""
    assert dwarf.get_comp_dir(make_cu("")) == ""


def test_get_full_path_joins_comp_dir_and_name():
    die = SimpleNamespace(
        cu=make_cu(b"/src/app"),
        attributes={"DW_AT_name": SimpleNamespace(value=b"main.c")},
    )
    assert dwarf.get_full_path(die) == "/src/app/main.c"


def test_get_full_path_without_comp_dir_or_name():
    die = SimpleNamespace(cu=make_cu(None), attributes={"DW_AT_name": SimpleNamespace(value=b"main.c")})
    assert dwarf.get_full_path(die) == "main.c"
    die = SimpleNamespace(cu=make_cu(b"/src/app"), attributes={})
    assert dwarf.get_full_path(die) == "/src/app/"
