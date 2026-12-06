.. _blocks_module:

:mod:`pyramid.blocks`
---------------------

Block-based homepage composition
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

A content-site home page is assembled from many independent **blocks**
(cells): a hero, a paragraph, a legacy HTML column, a subscription form and
so on.  The :mod:`pyramid.blocks` module replaces a pipeline that
concatenated HTML columns and reassembled the whole page for every edit
with a small, explicit composition model:

- :class:`~pyramid.blocks.BlockStore` is the single source of truth for an
  ordered, revisioned batch of blocks.  It persists to one JSON file (put
  that file on a shared volume for a multi-instance deployment) using
  atomic temp-file + ``fsync`` + rename commits and cross-process advisory
  locks.  A store checks the file identity on every read, so a change
  committed by one instance is observed by every other instance on its
  next read; a restart simply loads the file again.
- :func:`~pyramid.blocks.decode_legacy_records` reads the old format in
  which raw HTML was stuffed into a single column -- plain strings,
  ``(id, html)`` rows, JSON/CSV exports, wrapper/table dumps, double-encoded
  cells and the ``{}`` / ``{ }`` brace remnants left by a failed dict
  render -- and turns them into ``html`` blocks that render the legacy
  markup verbatim.
- :class:`~pyramid.blocks.PageComposer` renders each block into its own
  ``<section class="block-cell" data-block-id="...">``.  Rendering is
  isolated per cell: a failing renderer (or an unknown block type) produces
  a fallback cell marked ``data-block-error="1"`` instead of blanking the
  page, while neighbouring blocks and form blocks still render.
- Cell HTML is cached by ``(block id, block revision, block type)``.
  :meth:`~pyramid.blocks.PageComposer.render_patch` returns only the cells
  whose ``commit_revision`` is newer than the client's last revision (plus
  deleted ids and the current order).  The bundled vanilla-JS client polls
  the patch endpoint and replaces just the matching
  ``[data-block-id]`` node; adding the 200th block never re-renders the
  other 199.

A corrupted or truncated store file is quarantined as
``<store>.corrupt-<timestamp>`` and the previous ``<store>.bak`` is recovered
automatically; individual invalid records are skipped and reported rather
than taking down the process.

Enabling the views
~~~~~~~~~~~~~~~~~~

.. code-block:: python

    from pyramid.config import Configurator

    settings = {
        "blocks.store_path": "/srv/shared/homepage-blocks.json",
        "blocks.debug": "false",
    }
    config = Configurator(settings=settings)
    config.include("pyramid.blocks")
    app = config.make_wsgi_app()

If ``blocks.store_path`` is not configured, the store defaults to
``blocks-store.json`` in the process working directory (or the
``PYRAMID_BLOCKS_STORE`` environment variable).  For tests or embedded use,
create a :class:`~pyramid.blocks.BlockStore` and attach it with
:func:`~pyramid.blocks.set_block_store` on the registry before building the
app.

Routes registered by ``includeme``:

.. list-table::
   :header-rows: 1

   * - Route
     - Method
     - Purpose
   * - ``/``
     - GET
     - Full homepage document with every cell and the patch client.
   * - ``/blocks/{block_id}``
     - GET
     - One cell's HTML fragment (used by the error-cell retry button).
   * - ``/blocks-client.js``
     - GET
     - The bundled patch-swapping client script.
   * - ``/api/blocks/patch?since=<revision>``
     - GET
     - JSON patch with only changed cells, removed ids and current order.
   * - ``/api/blocks/{block_id}``
     - POST/PUT
     - Create or update one block (JSON or form payload); returns the new
       block, store revision and the refreshed cell HTML.
   * - ``/forms/{form_id}/submit``
     - POST
     - Submit a declarative ``form`` block; validates required fields and
       returns JSON (``422`` with field errors when validation fails).

Editor flow example:

.. code-block:: bash

    curl -X POST http://localhost:6543/api/blocks/hero \
        -H 'Content-Type: application/json' \
        -d '{"type": "html", "data": {"html": "<p>New two sentences.</p>"}}'

Every instance sharing ``blocks.store_path`` then serves the new cell on
its next read, and browsers polling ``/api/blocks/patch`` swap only that
cell.

API Reference
~~~~~~~~~~~~~

.. automodule:: pyramid.blocks
   :members:
   :show-inheritance:
