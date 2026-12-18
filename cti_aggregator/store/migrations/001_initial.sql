-- 001: initial schema (Phase 1).
-- Timestamps are ISO-8601 UTC text ('YYYY-MM-DDTHH:MM:SSZ'), which sorts correctly.
-- Phase 2 adds stories, CVEs and threat actors in later migrations.

CREATE TABLE sources (
    id          INTEGER PRIMARY KEY,
    name        TEXT    NOT NULL UNIQUE,
    url         TEXT    NOT NULL,
    category    TEXT    NOT NULL,
    enabled     INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    added_at    TEXT    NOT NULL,
    updated_at  TEXT    NOT NULL
);

CREATE TABLE fetch_runs (
    id            INTEGER PRIMARY KEY,
    started_at    TEXT    NOT NULL,
    finished_at   TEXT,
    status        TEXT    NOT NULL DEFAULT 'running'
                  CHECK (status IN ('running', 'ok', 'partial', 'failed')),
    articles_new  INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE fetch_run_sources (
    run_id      INTEGER NOT NULL REFERENCES fetch_runs(id) ON DELETE CASCADE,
    source_id   INTEGER NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
    ok          INTEGER NOT NULL CHECK (ok IN (0, 1)),
    error       TEXT,
    items_seen  INTEGER NOT NULL DEFAULT 0,
    items_new   INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (run_id, source_id)
) WITHOUT ROWID;

CREATE TABLE articles (
    id             INTEGER PRIMARY KEY,
    source_id      INTEGER NOT NULL REFERENCES sources(id),
    url            TEXT    NOT NULL,
    url_canonical  TEXT    NOT NULL UNIQUE,
    title          TEXT    NOT NULL,
    summary        TEXT    NOT NULL DEFAULT '',
    published_at   TEXT,              -- NULL when the feed gave no usable date
    fetched_at     TEXT    NOT NULL
);
CREATE INDEX idx_articles_sort   ON articles (COALESCE(published_at, fetched_at));
CREATE INDEX idx_articles_source ON articles (source_id);

CREATE TABLE keywords (
    id    INTEGER PRIMARY KEY,
    term  TEXT NOT NULL UNIQUE COLLATE NOCASE
);

CREATE TABLE article_keywords (
    article_id  INTEGER NOT NULL REFERENCES articles(id) ON DELETE CASCADE,
    keyword_id  INTEGER NOT NULL REFERENCES keywords(id) ON DELETE CASCADE,
    PRIMARY KEY (article_id, keyword_id)
) WITHOUT ROWID;
CREATE INDEX idx_article_keywords_kw ON article_keywords (keyword_id);
