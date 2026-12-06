"""Tests for the shared, isolated, incremental homepage block system.

The scenarios mirror the incidents in the task story:

* the same batch of blocks is identical on every instance and an edit is
  visible on the next read (shared file store + revision sync);
* edits survive a backend restart and truncated/corrupt files recover from
  the atomic backup;
* old single-column raw-HTML records (JSON/CSV/tuple/Chinese aliases and
  ``{}`` brace remnants) decode into renderable ``html`` blocks;
* one failing block only produces its own error cell while other blocks
  and form blocks keep rendering (per-cell isolation);
* 200 blocks render as flat sibling cells and a single edit produces a
  one-cell patch with exactly one renderer invocation.

The Pyramid views are exercised end-to-end with WebTest and two apps
sharing one store file to simulate two machines.
"""

from __future__ import annotations
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import pytest
import subprocess
import sys
import threading
import time
from webtest import TestApp

from pyramid.blocks import (
    BLOCKS_CLIENT_JS,
    BlockStore,
    BlockValidationError,
    PageComposer,
    decode_legacy_file,
    decode_legacy_records,
    normalize_block_data,
    sanitize_block_id,
    set_block_store,
)
from pyramid.config import Configurator

SRC_DIR = Path(__file__).resolve().parents[1] / "src"

CHILD_STORE_CODE = """
import json
import sys
sys.path.insert(0, sys.argv[2])
from pyramid.blocks import BlockStore

store = BlockStore(sys.argv[1])
parent = store.get_block("parent-block")
store.upsert(
    "child-block",
    type="text",
    data={"content": "child-write-from-process"},
)
print("RESULT " + json.dumps({
    "seen_parent": parent.data.get("content") if parent else None,
    "revision": store.current_revision(),
}))
"""


def text_block(block_id, content, **extra):
    data = {"content": content}
    data.update(extra)
    return {"id": block_id, "type": "text", "data": data}


def html_block(block_id, html, **extra):
    data = {"html": html}
    data.update(extra)
    return {"id": block_id, "type": "html", "data": data}


FORM_SPEC = {
    "id": "contact-form",
    "type": "form",
    "data": {
        "action": "/forms/contact/submit",
        "method": "post",
        "submit_label": "提交订阅",
        "fields": [
            {
                "name": "email",
                "label": "邮箱",
                "type": "email",
                "required": True,
                "placeholder": "you@example.com",
            },
            {"name": "message", "label": "留言", "type": "textarea"},
        ],
    },
}


class TestBlockModel:
    def test_strict_from_dict_rejects_bad_id(self):
        from pyramid.blocks import Block

        with pytest.raises(BlockValidationError):
            Block.from_dict({"id": "bad id!"})

    def test_sanitize_id_makes_storage_safe(self):
        assert sanitize_block_id("Hello World!") == "Hello-World"
        assert sanitize_block_id("<script>") == "script"
        assert sanitize_block_id("", fallback="fallback") == "fallback"

    def test_clone_deep_copies_data(self):
        from pyramid.blocks import Block

        block = Block(id="a", data={"nested": [1]})
        clone = block.clone()
        clone.data["nested"].append(2)
        assert block.data["nested"] == [1]

    def test_form_field_name_validated(self):
        with pytest.raises(BlockValidationError):
            normalize_block_data("form", {"fields": [{"name": "bad name"}]})

    def test_heading_level_clamped(self):
        data = normalize_block_data("heading", {"title": "T", "level": 99})
        assert data["level"] == 6
        data = normalize_block_data("heading", {"title": "T", "level": "x"})
        assert data["level"] == 2


class TestStorePersistence:
    def test_memory_store_upsert_bumps_revisions(self):
        store = BlockStore()
        first = store.upsert("hero", type="text", data={"content": "第一句"})
        assert first.revision == 1
        assert store.current_revision() == 1
        second = store.upsert("hero", data={"content": "第二句"})
        assert second.revision == 2
        assert store.current_revision() == 2
        assert store.get_block("hero").data["content"] == "第二句"
        assert store.list_blocks()[0].id == "hero"

    def test_file_store_survives_restart(self, tmp_path):
        path = tmp_path / "blocks.json"
        store = BlockStore(path)
        store.upsert("hero", type="html", data={"html": "<p>旧文</p>"})
        store.upsert("note", type="text", data={"content": "备忘内容"})

        reopened = BlockStore(path)
        hero = reopened.get_block("hero")
        note = reopened.get_block("note")
        assert hero is not None and hero.data["html"] == "<p>旧文</p>"
        assert note is not None and note.data["content"] == "备忘内容"
        assert reopened.current_revision() == 2

        envelope = json.loads(path.read_text(encoding="utf-8"))
        assert envelope["format"] == "pyramid-content-blocks"
        assert envelope["version"] == 1
        assert [block["id"] for block in envelope["blocks"]] == [
            "hero",
            "note",
        ]
        assert not list(tmp_path.glob("*.tmp"))

    def test_truncated_main_recovers_from_backup_and_quarantines(
        self, tmp_path
    ):
        path = tmp_path / "blocks.json"
        store = BlockStore(path)
        store.upsert("good", data={"content": "version-one"})
        store.upsert("good", data={"content": "version-two"})
        assert (tmp_path / "blocks.json.bak").exists()

        raw = path.read_text(encoding="utf-8")
        path.write_text(raw[: len(raw) // 2], encoding="utf-8")

        recovered = BlockStore(path)
        block = recovered.get_block("good")
        assert block is not None
        assert block.data["content"] == "version-one"
        assert recovered.recovery_notes
        quarantined = list(tmp_path.glob("blocks.json.corrupt-*"))
        assert quarantined, "corrupt main file must be preserved"

        healed = json.loads(path.read_text(encoding="utf-8"))
        assert healed["format"] == "pyramid-content-blocks"

        recovered.upsert("good", data={"content": "version-three"})
        again = BlockStore(path)
        assert again.get_block("good").data["content"] == "version-three"

    def test_garbage_file_without_backup_starts_empty(self, tmp_path):
        path = tmp_path / "blocks.json"
        path.write_text("{this is not json", encoding="utf-8")
        store = BlockStore(path)
        assert store.list_blocks() == []
        assert list(tmp_path.glob("blocks.json.corrupt-*"))
        store.upsert("new", data={"content": "after-recovery"})
        assert BlockStore(path).get_block("new") is not None

    def test_concurrent_store_instances_merge_without_lost_updates(
        self, tmp_path
    ):
        path = tmp_path / "blocks.json"

        def worker(worker_id):
            local_store = BlockStore(path)
            for index in range(15):
                local_store.upsert(
                    f"w{worker_id}-b{index}",
                    type="text",
                    data={"content": f"{worker_id}-{index}"},
                )

        threads = [
            threading.Thread(target=worker, args=(worker_id,))
            for worker_id in range(8)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)
            assert not thread.is_alive()

        final = BlockStore(path)
        assert len(final.list_blocks()) == 8 * 15
        for worker_id in range(8):
            for index in range(15):
                block = final.get_block(f"w{worker_id}-b{index}")
                assert block is not None
                assert block.data["content"] == f"{worker_id}-{index}"

    def test_two_instances_see_same_batch_and_next_edit(self, tmp_path):
        path = tmp_path / "blocks.json"
        machine_a = BlockStore(path)
        machine_b = BlockStore(path)

        machine_a.upsert("hero", data={"content": "甲机上的旧文"})
        assert machine_b.get_block("hero").data["content"] == "甲机上的旧文"

        edited = "编辑改了两句话：第一句是新的。第二句也是新的。"
        machine_a.upsert("hero", data={"content": edited})
        assert machine_b.get_block("hero").data["content"] == edited
        assert machine_b.snapshot().revision == machine_a.snapshot().revision
        assert machine_a.canonical_batch() == machine_b.canonical_batch()

    def test_separate_processes_share_the_store(self, tmp_path):
        path = tmp_path / "shared.json"
        parent = BlockStore(path)
        parent.upsert("parent-block", data={"content": "parent-write"})

        environment = dict(os.environ, PYTHONPATH=str(SRC_DIR))
        result = subprocess.run(
            [sys.executable, "-c", CHILD_STORE_CODE, str(path), str(SRC_DIR)],
            capture_output=True,
            text=True,
            env=environment,
            timeout=60,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        result_lines = [
            line
            for line in result.stdout.splitlines()
            if line.startswith("RESULT ")
        ]
        assert result_lines, result.stdout
        payload = json.loads(result_lines[-1][len("RESULT ") :])
        assert payload["seen_parent"] == "parent-write"

        reopened = BlockStore(path)
        child = reopened.get_block("child-block")
        assert child is not None
        assert child.data["content"] == "child-write-from-process"

    def test_delete_records_tombstone(self, tmp_path):
        store = BlockStore(tmp_path / "b.json")
        store.upsert("doomed", data={"content": "x"})
        assert store.delete_block("doomed") is True
        assert store.delete_block("doomed") is False
        changes = store.changes_since(0)
        assert changes.deleted_ids == ["doomed"]
        assert store.get_block("doomed") is None


class TestLegacyCompatibility:
    def test_raw_html_strings_render_verbatim(self):
        report = decode_legacy_records(
            ["<p>第一段旧 HTML</p>", "<div><h2>旧标题</h2></div>"]
        )
        assert report.imported == 2
        assert all(block.type == "html" for block in report.blocks)

        store = BlockStore()
        store.import_legacy(
            ["<p>第一段旧 HTML</p>", "<div><h2>旧标题</h2></div>"]
        )
        page = PageComposer(store).render_page()
        assert "<p>第一段旧 HTML</p>" in page
        assert "<div><h2>旧标题</h2></div>" in page
        assert "&lt;p&gt;" not in page

    def test_dict_rows_use_all_content_aliases_and_chinese_columns(self):
        records = [
            {"id": "old-1", "html": "<p>html 列</p>"},
            {"block_id": "old-2", "content": "<p>content 列</p>"},
            {"编号": "old-3", "内容": "<p>中文内容列</p>"},
            {
                "key": "old-4",
                "body": "<section>body 列</section>",
                "position": 3,
            },
            {"id": "old-5", "markup": "<em>markup</em>"},
        ]
        report = decode_legacy_records(records)
        assert report.skipped == 0, report.errors
        assert [block.id for block in report.blocks] == [
            "old-1",
            "old-2",
            "old-3",
            "old-4",
            "old-5",
        ]

        store = BlockStore()
        store.import_legacy(records)
        page = PageComposer(store).render_page()
        for fragment in (
            "<p>html 列</p>",
            "<p>content 列</p>",
            "<p>中文内容列</p>",
            "<section>body 列</section>",
            "<em>markup</em>",
        ):
            assert fragment in page
        old_four = PageComposer(store).render_block_cell("old-4")
        assert 'data-position="3"' in old_four

    def test_tuple_and_sequence_rows(self):
        records = [
            ("a", "<p>id-html 行</p>"),
            ("<p>只有 HTML 的行</p>",),
            (2, "c", "<p>位置-id-html 行</p>"),
        ]
        report = decode_legacy_records(records)
        assert report.skipped == 0, report.errors
        store = BlockStore()
        store.import_legacy(records)
        page = PageComposer(store).render_page()
        assert "<p>id-html 行</p>" in page
        assert "<p>只有 HTML 的行</p>" in page
        assert "<p>位置-id-html 行</p>" in page
        assert store.get_block("c").position == 2

    def test_wrappers_table_dump_and_double_encoded_cells(self):
        records = [
            {"blocks": [{"id": "wrapped", "html": "<p>wrapper</p>"}]},
            {
                "columns": ["id", "html"],
                "rows": [["table-row", "<p>table dump</p>"]],
            },
            {
                "id": "double",
                "html": json.dumps({"html": "<p>double encoded</p>"}),
            },
        ]
        report = decode_legacy_records(records)
        assert report.skipped == 0, report.errors
        store = BlockStore()
        store.import_legacy(records)
        page = PageComposer(store).render_page()
        assert "<p>wrapper</p>" in page
        assert "<p>table dump</p>" in page
        assert "<p>double encoded</p>" in page

    def test_brace_remnants_become_quiet_cells_not_literal_braces(self):
        records = [
            {"id": "brace-1", "html": "{}"},
            {"id": "brace-2", "column": "{ }"},
            {"id": "real", "html": "<p>真正的旧内容还在</p>"},
        ]
        report = decode_legacy_records(records)
        assert report.placeholders == 2
        store = BlockStore()
        store.import_legacy(records)
        composer = PageComposer(store)

        brace_cell = composer.render_block_cell("brace-1")
        assert "{}" not in brace_cell
        assert 'data-block-error="1"' not in brace_cell

        page = composer.render_page()
        assert "<p>真正的旧内容还在</p>" in page
        assert "{}" not in page

    def test_legacy_csv_file(self, tmp_path):
        csv_path = tmp_path / "old-column.csv"
        csv_path.write_text(
            "id,content\n" 'csv-1,"<p>CSV 单列旧文</p>"\n',
            encoding="utf-8",
        )
        report = decode_legacy_file(csv_path)
        assert report.with_content == 1
        assert report.blocks[0].id == "csv-1"
        store = BlockStore()
        store.import_legacy(report.blocks)
        assert "<p>CSV 单列旧文</p>" in PageComposer(store).render_page()

    def test_legacy_import_is_idempotent_by_stable_ids(self):
        records = [{"id": "stable", "html": "<p>v1</p>"}]
        store = BlockStore()
        first = store.import_legacy(records)
        second = store.import_legacy(records)
        assert first.imported == 1
        assert second.imported == 1
        assert len(store.list_blocks()) == 1
        assert store.get_block("stable").revision == 2


class TestRenderIsolation:
    def _store_with_mixed_blocks(self):
        store = BlockStore()
        store.replace_all(
            [
                html_block("good-1", "<p>好块一的内容</p>"),
                {"id": "broken", "type": "unknown-kind", "data": {}},
                FORM_SPEC,
                text_block("good-2", "好块二的内容"),
            ]
        )
        return store

    def test_unknown_block_breaks_only_its_cell(self):
        store = self._store_with_mixed_blocks()
        composer = PageComposer(store)
        page = composer.render_page()

        assert "好块一的内容" in page
        assert "好块二的内容" in page
        assert 'data-block-id="broken"' in page
        assert 'data-block-error="1"' in page
        assert 'data-block-form="contact-form"' in page
        assert 'name="email"' in page
        assert "提交订阅" in page
        assert composer.last_stats["errors"] == 1
        assert [error["id"] for error in composer.errors] == ["broken"]

        broken_cell = composer.render_block_cell("broken")
        assert broken_cell is not None
        assert 'data-block-error="1"' in broken_cell
        assert "重试" in broken_cell
        assert "好块一的内容" in composer.render_block_cell("good-1")

    def test_raising_renderer_is_contained(self):
        store = BlockStore()
        store.replace_all(
            [
                text_block("before", "前面的好块"),
                {"id": "evil", "type": "evil-type", "data": {"content": "x"}},
                text_block("after", "后面的好块"),
            ]
        )
        composer = PageComposer(store)

        def evil_renderer(block, context):
            raise RuntimeError("simulated truncated render")

        composer.register_renderer("evil-type", evil_renderer)
        page = composer.render_page()
        assert "前面的好块" in page
        assert "后面的好块" in page
        assert 'data-block-id="evil"' in page
        assert 'data-block-error="1"' in page

    def test_fixed_block_renders_again_after_new_revision(self):
        store = self._store_with_mixed_blocks()
        composer = PageComposer(store)
        assert 'data-block-error="1"' in composer.render_block_cell("broken")

        store.upsert("broken", type="html", data={"html": "<p>坏块修好啦</p>"})
        cell = composer.render_block_cell("broken")
        assert "<p>坏块修好啦</p>" in cell
        assert 'data-block-error="1"' not in cell

    def test_text_block_escapes_markup(self):
        store = BlockStore()
        store.upsert(
            "xss", type="text", data={"content": "<script>alert(1)</script>"}
        )
        cell = PageComposer(store).render_block_cell("xss")
        assert "<script>alert(1)</script>" not in cell
        assert "&lt;script&gt;" in cell

    def test_debug_mode_reports_renderer_detail(self):
        store = self._store_with_mixed_blocks()
        composer = PageComposer(store, debug=True)
        page = composer.render_page()
        assert "no renderer" in page


class FlatCellParser(HTMLParser):
    """Record whether every data-block-id section is a direct child of main."""

    def __init__(self):
        super().__init__()
        self.stack = []
        self.cell_parents = []
        self.cell_count = 0

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if attributes.get("data-block-id") is not None:
            self.cell_count += 1
            self.cell_parents.append(self.stack[-1] if self.stack else None)
        self.stack.append(tag)

    def handle_endtag(self, tag):
        if self.stack and self.stack[-1] == tag:
            self.stack.pop()


class TestIncrementalComposition:
    def _two_hundred_store(self):
        store = BlockStore()
        store.replace_all(
            [
                text_block(f"b{index:03d}", f"第 {index} 块的正文")
                for index in range(200)
            ]
        )
        return store

    def test_full_page_renders_all_flat_cells_once(self):
        store = self._two_hundred_store()
        composer = PageComposer(store)
        started = time.perf_counter()
        page = composer.render_page()
        elapsed = time.perf_counter() - started

        assert page.count('data-block-id="b') == 200
        assert sum(composer.renderer_calls.values()) == 200
        assert elapsed < 2.0

        parser = FlatCellParser()
        parser.feed(f"<main>{page}</main>")
        assert parser.cell_count == 200
        assert all(parent == "main" for parent in parser.cell_parents)

    def test_single_edit_patches_only_that_cell(self):
        store = self._two_hundred_store()
        composer = PageComposer(store)
        composer.render_page()
        client_revision = store.current_revision()

        edited = "编辑改了两句话：新的第一句。\n新的第二句。"
        store.upsert("b100", type="text", data={"content": edited})

        started = time.perf_counter()
        patch = composer.render_patch(client_revision)
        patch_elapsed = time.perf_counter() - started

        assert set(patch["cells"].keys()) == {"b100"}
        assert "新的第一句" in patch["cells"]["b100"]
        assert sum(composer.renderer_calls.values()) == 201
        assert patch_elapsed < 0.5
        json.dumps(patch, ensure_ascii=False)

        fresh_patch = composer.render_patch(patch["revision"])
        assert fresh_patch["cells"] == {}
        assert fresh_patch["removed"] == []

        calls_before_rerender = sum(composer.renderer_calls.values())
        composer.render_page()
        assert sum(composer.renderer_calls.values()) == calls_before_rerender

    def test_new_block_patch_contains_only_new_cell(self):
        store = self._two_hundred_store()
        composer = PageComposer(store)
        composer.render_page()
        revision = store.current_revision()

        store.upsert("b200", type="text", data={"content": "第 201 块"})
        patch = composer.render_patch(revision)
        assert set(patch["cells"].keys()) == {"b200"}
        assert patch["order"][-1] == "b200"

    def test_delete_patch_reports_removed_id(self):
        store = self._two_hundred_store()
        composer = PageComposer(store)
        composer.render_page()
        revision = store.current_revision()

        assert store.delete_block("b000") is True
        patch = composer.render_patch(revision)
        assert patch["removed"] == ["b000"]
        assert "b000" not in patch["cells"]

    def test_patch_since_zero_returns_every_cell(self):
        store = self._two_hundred_store()
        composer = PageComposer(store)
        patch = composer.render_patch(0)
        assert len(patch["cells"]) == 200

    def test_reorder_patch_carries_order_without_rerendering_cells(self):
        store = self._two_hundred_store()
        composer = PageComposer(store)
        composer.render_page()
        revision = store.current_revision()

        reversed_ids = list(reversed(store.order_ids()))
        store.reorder(reversed_ids)
        patch = composer.render_patch(revision)
        assert patch["order"] == reversed_ids
        assert patch["cells"] == {}


class TestPyramidViews:
    @pytest.fixture
    def app_factory(self, tmp_path):
        def make(store=None):
            store_path = tmp_path / "blocks.json"
            if store is None:
                store = BlockStore(store_path)
            config = Configurator(
                settings={"blocks.store_path": str(store_path)}
            )
            config.include("pyramid.blocks")
            set_block_store(config.registry, store)
            app = config.make_wsgi_app()
            return TestApp(app), store

        return make

    def test_homepage_document_contains_cells_and_client(self, app_factory):
        store = BlockStore()
        store.replace_all(
            [
                html_block("hero", "<p>首页主块你好</p>"),
                FORM_SPEC,
            ]
        )
        app, _ = app_factory(store=store)
        response = app.get("/")
        assert response.status_code == 200
        assert "text/html" in response.content_type
        assert "首页主块你好" in response.text
        assert 'data-homepage' in response.text
        assert "/api/blocks/patch" in response.text
        assert "BlocksClient" in response.text

    def test_client_javascript_route(self, app_factory):
        app, _ = app_factory()
        response = app.get("/blocks-client.js")
        assert response.status_code == 200
        assert "javascript" in response.content_type
        assert "applyPatch" in response.text
        assert "/api/blocks/patch" in response.text
        assert "replaceWith" in response.text
        assert BLOCKS_CLIENT_JS in response.text

    def test_upsert_updates_one_cell_and_patch_flow(self, app_factory):
        app, store = app_factory()
        response = app.post_json(
            "/api/blocks/hero",
            {"type": "html", "data": {"html": "<p>编辑器写入的新文</p>"}},
        )
        body = response.json
        assert body["ok"] is True
        assert body["revision"] == 1
        assert 'data-block-id="hero"' in body["cell"]
        assert "编辑器写入的新文" in body["cell"]

        homepage = app.get("/")
        assert "编辑器写入的新文" in homepage.text

        patch = app.get("/api/blocks/patch?since=0").json
        assert "hero" in patch["cells"]

        updated = app.post_json(
            "/api/blocks/hero",
            {"type": "text", "data": {"content": "改了两句话的新内容"}},
        ).json
        assert updated["block"]["revision"] == 2
        incremental = app.get(
            f"/api/blocks/patch?since={body['revision']}"
        ).json
        assert set(incremental["cells"].keys()) == {"hero"}
        assert "改了两句话的新内容" in incremental["cells"]["hero"]

    def test_invalid_payload_returns_400(self, app_factory):
        app, _ = app_factory()
        response = app.post_json(
            "/api/blocks/bad-form",
            {"type": "form", "data": {"fields": [{"name": "bad name"}]}},
            status=400,
        )
        assert response.json["ok"] is False

    def test_broken_block_over_http_keeps_page_and_form_working(
        self, app_factory
    ):
        app, _ = app_factory()
        app.post_json(
            "/api/blocks/good",
            {"type": "html", "data": {"html": "<p>完好的块</p>"}},
        )
        app.post_json(
            "/api/blocks/mystery",
            {"type": "future-type", "data": {}},
        )
        app.post_json("/api/blocks/contact-form", FORM_SPEC)

        homepage = app.get("/")
        assert homepage.status_code == 200
        assert "完好的块" in homepage.text
        assert 'data-block-id="mystery"' in homepage.text
        assert 'data-block-error="1"' in homepage.text
        assert 'data-block-form="contact-form"' in homepage.text

        submitted = app.post(
            "/forms/contact-form/submit",
            {"email": "reader@example.com", "message": "你好"},
        )
        assert submitted.status_code == 200
        assert submitted.json["ok"] is True
        assert submitted.json["values"]["email"] == "reader@example.com"

        missing = app.post(
            "/forms/contact-form/submit",
            {"email": ""},
            status=422,
        )
        assert missing.json["ok"] is False
        assert "email" in missing.json["errors"]

    def test_two_apps_share_one_store_like_two_machines(self, tmp_path):
        store_path = tmp_path / "shared-home.json"
        store_a = BlockStore(store_path)
        config_a = Configurator(
            settings={"blocks.store_path": str(store_path)}
        )
        config_a.include("pyramid.blocks")
        set_block_store(config_a.registry, store_a)
        app_a = TestApp(config_a.make_wsgi_app())

        store_b = BlockStore(store_path)
        config_b = Configurator(
            settings={"blocks.store_path": str(store_path)}
        )
        config_b.include("pyramid.blocks")
        set_block_store(config_b.registry, store_b)
        app_b = TestApp(config_b.make_wsgi_app())

        app_a.post_json(
            "/api/blocks/hero",
            {"type": "html", "data": {"html": "<p>甲机编辑的共享内容</p>"}},
        )

        patch_b = app_b.get("/api/blocks/patch?since=0").json
        assert "hero" in patch_b["cells"]
        assert "甲机编辑的共享内容" in patch_b["cells"]["hero"]
        assert "甲机编辑的共享内容" in app_b.get("/").text

    def test_single_cell_route_and_missing_block(self, app_factory):
        app, store = app_factory()
        store.upsert("solo", type="text", data={"content": "单格内容"})
        response = app.get("/blocks/solo")
        assert response.status_code == 200
        assert "单格内容" in response.text
        app.get("/blocks/missing", status=404)

    def test_patch_with_non_numeric_since_defaults_to_zero(self, app_factory):
        app, _ = app_factory()
        app.post_json(
            "/api/blocks/one",
            {"type": "text", "data": {"content": "x"}},
        )
        response = app.get("/api/blocks/patch?since=not-a-number")
        assert response.status_code == 200
        assert "one" in response.json["cells"]

    def test_form_json_submission(self, app_factory):
        app, _ = app_factory()
        app.post_json("/api/blocks/contact-form", FORM_SPEC)
        response = app.post_json(
            "/forms/contact-form/submit",
            {"email": "json@example.com", "message": "via json"},
        )
        assert response.json["ok"] is True
        assert response.json["values"]["message"] == "via json"
