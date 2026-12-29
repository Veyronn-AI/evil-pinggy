from __future__ import annotations

import pytest

from evil_pinggy import stores


def test_resolve_local_path_relative_uses_loot_dir() -> None:
    resolved = stores.resolve_local_path("subdir/tool.bin")
    assert resolved == (stores.LOOT_DIR / "subdir" / "tool.bin").resolve()


def test_resolve_local_path_rejects_empty_and_nul() -> None:
    with pytest.raises(ValueError):
        stores.resolve_local_path("   ")
    with pytest.raises(ValueError):
        stores.resolve_local_path("evil\x00name")


def test_list_loot_files_lists_newest_first() -> None:
    stores.ensure_state()
    first = stores.LOOT_DIR / "older.txt"
    second = stores.LOOT_DIR / "nested" / "newer.txt"
    second.parent.mkdir(parents=True, exist_ok=True)
    first.write_bytes(b"one")
    second.write_bytes(b"two-two")
    listing = stores.list_loot_files(limit=50)
    paths = [item["path"] for item in listing]
    assert "older.txt" in paths
    assert "nested/newer.txt" in paths
    nested = next(item for item in listing if item["path"] == "nested/newer.txt")
    assert nested["bytes"] == 7
    assert nested["absolute_path"] == str(second.resolve())
