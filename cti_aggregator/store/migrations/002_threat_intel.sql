-- 002: Phase 2 threat-intel enrichment: stories, CVEs (NVD/KEV/EPSS), threat actors.

-- Same-event coverage from different outlets is grouped into a story.
CREATE TABLE stories (
    id                  INTEGER PRIMARY KEY,
    first_seen          TEXT    NOT NULL,
    last_seen           TEXT    NOT NULL,
    article_count       INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX idx_stories_last_seen ON stories (last_seen);

ALTER TABLE articles ADD COLUMN story_id INTEGER REFERENCES stories(id) ON DELETE SET NULL;
-- Bumped when enrichment logic changes, so older articles get re-processed.
ALTER TABLE articles ADD COLUMN enriched_version INTEGER NOT NULL DEFAULT 0;
CREATE INDEX idx_articles_story    ON articles (story_id);
CREATE INDEX idx_articles_enriched ON articles (enriched_version);

-- One row per CVE we know about (mentioned in an article and/or in CISA KEV).
CREATE TABLE cves (
    cve_id            TEXT PRIMARY KEY CHECK (cve_id GLOB 'CVE-[0-9][0-9][0-9][0-9]-[0-9]*'),
    first_seen        TEXT NOT NULL,
    -- NVD
    description       TEXT,
    cvss_score        REAL CHECK (cvss_score IS NULL OR (cvss_score >= 0 AND cvss_score <= 10)),
    cvss_severity     TEXT,
    cvss_version      TEXT,
    cvss_type         TEXT,             -- 'Primary' (NVD) or 'Secondary' (CNA)
    cwe               TEXT,
    nvd_status        TEXT,
    nvd_published     TEXT,
    nvd_checked_at    TEXT,
    -- CISA Known Exploited Vulnerabilities
    kev_date_added    TEXT,
    kev_due_date      TEXT,
    kev_vendor        TEXT,
    kev_product       TEXT,
    kev_name          TEXT,
    kev_description   TEXT,
    kev_ransomware    INTEGER CHECK (kev_ransomware IN (0, 1)),
    -- FIRST EPSS
    epss              REAL CHECK (epss IS NULL OR (epss >= 0 AND epss <= 1)),
    epss_percentile   REAL CHECK (epss_percentile IS NULL OR (epss_percentile >= 0 AND epss_percentile <= 1)),
    epss_date         TEXT,
    epss_checked_at   TEXT
);
CREATE INDEX idx_cves_kev_added ON cves (kev_date_added);

CREATE TABLE article_cves (
    article_id  INTEGER NOT NULL REFERENCES articles(id) ON DELETE CASCADE,
    cve_id      TEXT    NOT NULL REFERENCES cves(cve_id) ON DELETE CASCADE,
    PRIMARY KEY (article_id, cve_id)
) WITHOUT ROWID;
CREATE INDEX idx_article_cves_cve ON article_cves (cve_id);

-- Threat actors (MISP galaxy: threat-actor + MITRE ATT&CK intrusion sets) and their aliases.
CREATE TABLE actors (
    id           INTEGER PRIMARY KEY,
    name         TEXT NOT NULL UNIQUE,
    mitre_id     TEXT,
    country      TEXT,
    description  TEXT,
    source       TEXT NOT NULL
);

CREATE TABLE actor_aliases (
    actor_id    INTEGER NOT NULL REFERENCES actors(id) ON DELETE CASCADE,
    alias       TEXT    NOT NULL,
    match_mode  TEXT    NOT NULL CHECK (match_mode IN ('exact', 'context')),
    PRIMARY KEY (actor_id, alias)
) WITHOUT ROWID;

CREATE TABLE article_actors (
    article_id     INTEGER NOT NULL REFERENCES articles(id) ON DELETE CASCADE,
    actor_id       INTEGER NOT NULL REFERENCES actors(id) ON DELETE CASCADE,
    matched_alias  TEXT    NOT NULL,
    PRIMARY KEY (article_id, actor_id)
) WITHOUT ROWID;
CREATE INDEX idx_article_actors_actor ON article_actors (actor_id);

-- Bookkeeping for reference-data downloads (refresh intervals, HTTP caching, errors).
CREATE TABLE intel_sources (
    name          TEXT PRIMARY KEY,
    last_attempt  TEXT,
    last_success  TEXT,
    etag          TEXT,
    last_modified TEXT,
    content_hash  TEXT,
    items         INTEGER,
    last_error    TEXT
);
