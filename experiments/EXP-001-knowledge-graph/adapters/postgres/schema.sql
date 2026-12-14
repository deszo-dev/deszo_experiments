CREATE SCHEMA kg01;
SET search_path TO kg01;
CREATE TABLE journal (position integer PRIMARY KEY, cutoff timestamptz NOT NULL);
CREATE TABLE entities (
    doc jsonb NOT NULL, id text GENERATED ALWAYS AS (doc->>'id') STORED PRIMARY KEY
);
CREATE TABLE concepts (LIKE entities INCLUDING ALL);
CREATE TABLE predicates (LIKE entities INCLUDING ALL);
CREATE TABLE sources (LIKE entities INCLUDING ALL);
CREATE TABLE archive (LIKE entities INCLUDING ALL, FOREIGN KEY(id) REFERENCES entities);
CREATE TABLE relations (
    LIKE entities INCLUDING ALL,
    src text GENERATED ALWAYS AS (doc->>'src') STORED NOT NULL,
    dst text GENERATED ALWAYS AS (doc->>'dst') STORED NOT NULL,
    kind text GENERATED ALWAYS AS (doc->>'kind') STORED NOT NULL,
    CHECK (src <> dst)
);
CREATE INDEX edges ON relations (src, kind);
CREATE TABLE assertions (
    LIKE entities INCLUDING ALL,
    subject text GENERATED ALWAYS AS (doc#>>'{body,subject_id}') STORED NOT NULL REFERENCES entities,
    predicate text GENERATED ALWAYS AS ((doc#>>'{body,predicate_id}') || '@' ||
                                        (doc#>>'{body,predicate_version}')) STORED NOT NULL REFERENCES predicates,
    CHECK ((doc#>>'{body,quantifier}') IN ('exact','none','exists'))
);
CREATE INDEX by_subject ON assertions(subject,predicate);
CREATE TABLE versions (
    LIKE entities INCLUDING ALL,
    source text GENERATED ALWAYS AS (doc->>'source') STORED NOT NULL REFERENCES sources ON DELETE CASCADE
);
CREATE UNIQUE INDEX source_content ON versions (source, (doc->>'sha256'));
CREATE TABLE evidence (
    LIKE entities INCLUDING ALL,
    version_id text GENERATED ALWAYS AS (doc->>'version') STORED NOT NULL REFERENCES versions ON DELETE CASCADE
);
CREATE TABLE observations (
    LIKE entities INCLUDING ALL,
    assertion text GENERATED ALWAYS AS (doc->>'assertion') STORED NOT NULL REFERENCES assertions,
    evidence_id text GENERATED ALWAYS AS (doc->>'evidence') STORED NOT NULL REFERENCES evidence ON DELETE CASCADE
);
CREATE UNIQUE INDEX by_check ON observations(assertion, evidence_id, (doc->>'check_id'));
CREATE TABLE events (
    LIKE entities INCLUDING ALL,
    assertion text GENERATED ALWAYS AS (doc->>'assertion') STORED NOT NULL REFERENCES assertions ON DELETE CASCADE
);
CREATE TABLE attempts (
    LIKE entities INCLUDING ALL,
    subject text GENERATED ALWAYS AS (doc->>'subject') STORED NOT NULL REFERENCES entities
);
CREATE INDEX by_attempt_subject ON attempts(subject);
CREATE TABLE certificates (LIKE attempts INCLUDING ALL, FOREIGN KEY(subject) REFERENCES entities);
CREATE TABLE research (LIKE entities INCLUDING ALL);

CREATE TABLE cached (
    answer jsonb NOT NULL,
    id text GENERATED ALWAYS AS (answer->>'id') STORED PRIMARY KEY
);
CREATE TABLE audit (restriction text NOT NULL);

-- Every proof contributor owns an invalidation dependency. The incoming
-- source FK also prevents re-inserting a stale result after erasure.
CREATE TABLE cache_sources (
    source text REFERENCES sources ON DELETE RESTRICT,
    result text REFERENCES cached ON DELETE CASCADE,
    PRIMARY KEY(source, result)
);
CREATE TABLE research_sources (
    source text REFERENCES sources ON DELETE RESTRICT,
    result text REFERENCES research ON DELETE CASCADE,
    PRIMARY KEY(source, result)
);
CREATE INDEX by_cache_result ON cache_sources(result);
CREATE INDEX by_research_result ON research_sources(result);

CREATE FUNCTION track_proof() RETURNS trigger
LANGUAGE plpgsql SET search_path=kg01 AS $$
DECLARE
    links jsonb;
BEGIN
    IF TG_TABLE_NAME='cached' THEN
        links := NEW.answer->'proof';
        DELETE FROM cache_sources WHERE result=NEW.id;
        INSERT INTO cache_sources SELECT DISTINCT x->>'source',NEW.id FROM jsonb_array_elements(links) x;
    ELSE
        links := NEW.doc->'facts';
        DELETE FROM research_sources WHERE result=NEW.id;
        INSERT INTO research_sources SELECT DISTINCT x->>'source',NEW.id FROM jsonb_array_elements(links) x;
    END IF;
    IF links IS NULL OR EXISTS (
        SELECT FROM jsonb_array_elements(links) x WHERE NOT EXISTS (
            SELECT FROM observations o
            JOIN evidence e ON e.id=o.evidence_id JOIN versions v ON v.id=e.version_id
            WHERE o.id=x->>'observation' AND o.assertion=x->>'assertion'
              AND e.id=x->>'evidence' AND v.id=x->>'source_version' AND v.source=x->>'source'
        )
    ) THEN
        RAISE EXCEPTION 'Broken proof lineage' USING ERRCODE='23503';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER cache_lineage AFTER INSERT OR UPDATE ON cached
    FOR EACH ROW EXECUTE FUNCTION track_proof();
CREATE TRIGGER research_lineage AFTER INSERT OR UPDATE ON research
    FOR EACH ROW EXECUTE FUNCTION track_proof();

CREATE FUNCTION invalidate_proof() RETURNS trigger
LANGUAGE plpgsql SET search_path=kg01 AS $$
BEGIN
    DELETE FROM cached c USING cache_sources d WHERE d.source=OLD.id AND c.id=d.result;
    DELETE FROM research r USING research_sources d WHERE d.source=OLD.id AND r.id=d.result;
    RETURN OLD;
END $$;
CREATE TRIGGER erase_proof BEFORE DELETE ON sources
    FOR EACH ROW EXECUTE FUNCTION invalidate_proof();
