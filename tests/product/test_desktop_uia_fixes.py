"""Unit tests for ChatGPT 'Files and folders' upload menu & Gemini focus fallback fixes."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from agent_mesh.chatgpt_desktop_ui_adapter import Win32ChatGptDriver
from agent_mesh.gemini_desktop_ui_adapter import GeminiDesktopUIAdapter, UIAdapterError


@pytest.mark.parametrize("menu_label", ["Файлы и папки", "Files and folders"])
def test_chatgpt_attach_file_activates_retries_and_matches_new_menu_label(
    tmp_path: Path, menu_label: str
) -> None:
    sample = tmp_path / "bundle.zip"
    sample.write_bytes(b"PK")

    drv = Win32ChatGptDriver.__new__(Win32ChatGptDriver)
    states = [
        {"buttons": [{"n": "Добавить файлы и другое", "x": 100, "y": 200, "w": 20, "h": 20}]},
        {"buttons": [{"n": "Добавить файлы и другое", "x": 100, "y": 200, "w": 20, "h": 20}]},
        {"buttons": [{"n": menu_label, "x": 120, "y": 140, "w": 80, "h": 24}]},
    ]
    clicks: list[tuple[int, int]] = []
    activated: list[int] = []

    with (
        patch.object(drv, "activate", side_effect=lambda h: activated.append(h) or True),
        patch.object(drv, "probe_page", side_effect=states),
        patch.object(drv, "click", side_effect=lambda x, y: clicks.append((x, y))),
        patch.object(drv, "_wait_file_dialog", return_value=0),
        patch("agent_mesh.chatgpt_desktop_ui_adapter.time.sleep"),
    ):
        with pytest.raises(Exception, match="CHATGPT_FILE_DIALOG_NOT_FOUND"):
            drv.attach_file(42, sample)

    assert activated == [42]
    assert clicks == [(110, 210), (160, 152)]


def test_gemini_submit_focuses_on_false_new_chat_and_on_retry(tmp_path: Path) -> None:
    driver = MagicMock()
    driver.read_chat_title.return_value = "Active"
    driver.read_latest_reply.return_value = "prev"
    adapter = GeminiDesktopUIAdapter(MagicMock(), tmp_path, driver=driver)

    with (
        patch.object(
            adapter,
            "submit_prompt_text",
            side_effect=[UIAdapterError("Input Edit element not found in RootWebArea"), True],
        ) as submit_mock,
        patch("agent_mesh.gemini_desktop_ui_adapter.time.sleep"),
    ):
        used, title, prev, verified = adapter._submit_with_new_chat_fallback(
            99, prompt="hello", title_prefix="[T]", new_chat=False
        )

    assert used == "hello "
    assert title == "Active"
    assert prev == "prev"
    assert verified is True
    assert submit_mock.call_count == 2
    assert driver.focus_window.call_args_list == [((99,),), ((99,),)]
