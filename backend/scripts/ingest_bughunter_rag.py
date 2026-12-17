#!/usr/bin/env python3
"""Ingest the Claude-BugHunter skill corpus into the hybrid RAG store.

Each ``skills/<name>/SKILL.md`` becomes one RagSource + RagDocument, chunked and
embedded (deterministic-hash-v1, 384-dim) through the stock ``RagIngestionPipeline``
and persisted into the ``detection_templates`` GLOBAL collection with
``tenant_id = NULL`` so every tenant can read it (hybrid_search global read-through).

Idempotent-ish: pass ``--purge`` to delete the existing BugHunter rows (matched by
``uri`` prefix ``bughunter://``) before re-ingesting, so re-runs do not duplicate.

Usage (inside the argus-backend container):
    python scripts/ingest_bughunter_rag.py /tmp/bughunter_skills [--purge]
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

from sqlalchemy import delete, select

from src.db.models import gen_uuid
from src.db.session import async_session_factory
from src.rag.ingestion import (
    EMBEDDING_DIMS,
    EMBEDDING_MODEL_ID,
    RagIngestionPipeline,
)
from src.rag.models import (
    RagChunk,
    RagDocument,
    RagEmbedding,
    RagSource,
)
from src.rag.schemas import CollectionName

# Register every ORM table in Base.metadata so cross-table FKs (rag_* -> tenants /
# engagements) resolve at flush time — same import set alembic/env.py uses.
import src.db.models_recon  # noqa: E402,F401 — engagements, recon models
import src.db.models_web_workbench  # noqa: E402,F401
import src.execution_mode.models  # noqa: E402,F401
import src.quick.models  # noqa: E402,F401
import src.cairn.models  # noqa: E402,F401
import src.cairn.directives.models  # noqa: E402,F401
import src.cairn.workers.models  # noqa: E402,F401
import src.findings.models  # noqa: E402,F401
import src.intel.dark_web.models  # noqa: E402,F401
import src.orchestration.coverage.models  # noqa: E402,F401

COLLECTION = CollectionName.DETECTION_TEMPLATES
URI_PREFIX = "bughunter://"


async def _purge(session) -> int:
    """Delete prior BugHunter rows (by uri prefix); cascades to docs/chunks/embeddings."""
    source_ids = (
        await session.execute(
            select(RagSource.id).where(RagSource.uri.like(f"{URI_PREFIX}%"))
        )
    ).scalars().all()
    if not source_ids:
        return 0
    # Chunks/documents/embeddings cascade on source delete (FK ondelete=CASCADE).
    await session.execute(delete(RagSource).where(RagSource.id.in_(source_ids)))
    return len(source_ids)


async def main(skills_dir: str, purge: bool) -> int:
    root = Path(skills_dir)
    files = sorted(root.glob("*/SKILL.md"))
    if not files:
        print(f"ERROR: no */SKILL.md under {root}", file=sys.stderr)
        return 2

    pipeline = RagIngestionPipeline()
    n_sources = n_chunks = n_emb = 0

    async with async_session_factory() as session:
        if purge:
            purged = await _purge(session)
            print(f"purged prior bughunter sources: {purged}")

        for f in files:
            skill = f.parent.name
            content = f.read_text(encoding="utf-8", errors="replace")
            result = pipeline.ingest(
                tenant_id=None,
                engagement_id=None,
                collection=COLLECTION,
                uri=f"{URI_PREFIX}{skill}",
                title=skill,
                content=content,
                mode="production",
                trust_level="signed",
                content_class="playbook",
                taxonomy_ids=[skill],
                metadata={"source_repo": "Claude-BugHunter", "skill": skill},
            )

            s = result.source
            session.add(
                RagSource(
                    id=s.id,
                    tenant_id=None,
                    engagement_id=None,
                    collection=COLLECTION.value,
                    uri=s.uri,
                    title=s.title,
                    trust_level=s.trust_level,
                    content_class=s.content_class,
                    version=s.version,
                    metadata_=dict(s.metadata),
                )
            )
            await session.flush()  # source must exist before its document (no relationship ordering)
            d = result.document
            session.add(
                RagDocument(
                    id=d.id,
                    tenant_id=None,
                    engagement_id=None,
                    source_id=d.source_id,
                    content_hash=d.content_hash,
                    title=d.title,
                    mime_type=d.mime_type,
                    artifact_ref=d.artifact_ref,
                    metadata_=dict(d.metadata),
                    published_at=d.published_at,
                )
            )
            # These ORM models declare no relationship(), so the unit-of-work has
            # no inter-mapper dependency edge to order parent-before-child inserts.
            # Flush in explicit FK order: source+document -> chunks -> embeddings.
            await session.flush()

            for chunk in result.chunks:
                session.add(
                    RagChunk(
                        id=chunk.id,
                        tenant_id=None,
                        engagement_id=None,
                        document_id=chunk.document_id,
                        source_id=chunk.source_id,
                        collection=COLLECTION.value,
                        chunk_index=chunk.chunk_index,
                        content=chunk.content,
                        content_hash=chunk.content_hash,
                        trust_level=chunk.trust_level,
                        content_class=chunk.content_class,
                        taxonomy_ids=list(chunk.taxonomy_ids),
                        fts_text=chunk.metadata.get("fts_text"),
                        metadata_=dict(chunk.metadata),
                    )
                )
            await session.flush()

            for chunk, embedding in zip(result.chunks, result.embeddings, strict=True):
                session.add(
                    RagEmbedding(
                        id=gen_uuid(),
                        chunk_id=chunk.id,
                        tenant_id=None,
                        model_id=EMBEDDING_MODEL_ID,
                        dimensions=EMBEDDING_DIMS,
                        embedding_json=list(embedding),
                    )
                )
                n_chunks += 1
                n_emb += 1
            await session.flush()
            n_sources += 1

        await session.commit()

    print(
        f"ingested sources={n_sources} chunks={n_chunks} embeddings={n_emb} "
        f"collection={COLLECTION.value} model={EMBEDDING_MODEL_ID} dims={EMBEDDING_DIMS}"
    )
    return 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("skills_dir")
    ap.add_argument("--purge", action="store_true")
    args = ap.parse_args()
    raise SystemExit(asyncio.run(main(args.skills_dir, args.purge)))
