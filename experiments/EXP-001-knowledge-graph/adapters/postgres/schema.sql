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
    CHECK (src <> dst),
    CHECK (kind IN ('instance_of','part_of','related_to','subclass_of','subproperty_of')),
    entity_src text GENERATED ALWAYS AS
        (CASE WHEN doc->>'kind' IN ('instance_of','part_of','related_to') THEN doc->>'src' END) STORED REFERENCES entities,
    concept_src text GENERATED ALWAYS AS
        (CASE WHEN doc->>'kind'='subclass_of' THEN doc->>'src' END) STORED REFERENCES concepts,
    concept_dst text GENERATED ALWAYS AS
        (CASE WHEN doc->>'kind'<>'subproperty_of' THEN doc->>'dst' END) STORED REFERENCES concepts,
    predicate_src text GENERATED ALWAYS AS
        (CASE WHEN doc->>'kind'='subproperty_of' THEN doc->>'src' END) STORED REFERENCES predicates,
    predicate_dst text GENERATED ALWAYS AS
        (CASE WHEN doc->>'kind'='subproperty_of' THEN doc->>'dst' END) STORED REFERENCES predicates
);
CREATE INDEX edges ON relations (src, kind);
CREATE TABLE assertions (
    LIKE entities INCLUDING ALL,
    subject text GENERATED ALWAYS AS (doc#>>'{body,subject_id}') STORED NOT NULL REFERENCES entities,
    predicate text GENERATED ALWAYS AS ((doc#>>'{body,predicate_id}') || '@' ||
                                        (doc#>>'{body,predicate_version}')) STORED NOT NULL REFERENCES predicates,
    entity_object text GENERATED ALWAYS AS
        (CASE WHEN doc#>>'{body,object,kind}'='entity_ref' THEN doc#>>'{body,object,id}' END) STORED REFERENCES entities,
    concept_object text GENERATED ALWAYS AS
        (CASE WHEN doc#>>'{body,object,kind}'='concept_ref' THEN doc#>>'{body,object,id}' END) STORED REFERENCES concepts,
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
    assertion text GENERATED ALWAYS AS (doc->>'assertion') STORED NOT NULL REFERENCES assertions ON DELETE CASCADE,
    replacement text GENERATED ALWAYS AS (doc->>'replacement') STORED REFERENCES assertions ON DELETE CASCADE
);
CREATE TABLE attempts (
    LIKE entities INCLUDING ALL,
    subject text GENERATED ALWAYS AS (doc->>'subject') STORED NOT NULL REFERENCES entities
);
CREATE INDEX by_attempt_subject ON attempts(subject);
CREATE TABLE certificates (
    LIKE attempts INCLUDING ALL, FOREIGN KEY(subject) REFERENCES entities,
    predicate text GENERATED ALWAYS AS (doc->>'predicate') STORED NOT NULL REFERENCES predicates
);
CREATE TABLE research (LIKE entities INCLUDING ALL);

-- Check only actual inserts, after ON CONFLICT has eliminated redeliveries.
-- Direct and staged writers serialize with journal publication. Under the
-- writer's READ COMMITTED isolation an overlapping seal is visible after lock.
CREATE FUNCTION guard_publication() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, kg01 AS $$
DECLARE last_sealed integer;
BEGIN
    IF NOT EXISTS (SELECT FROM incoming) THEN RETURN NULL; END IF;
    LOCK TABLE kg01.journal IN SHARE ROW EXCLUSIVE MODE;
    SELECT coalesce(max(position),0) INTO last_sealed FROM kg01.journal;
    IF EXISTS (SELECT FROM incoming WHERE coalesce((doc->>'at')::integer,1) <= last_sealed) THEN
        RAISE EXCEPTION 'Cannot append to sealed knowledge snapshot' USING ERRCODE='23514';
    END IF;
    RETURN NULL;
END $$;
DO $$
DECLARE bucket text;
BEGIN
    FOREACH bucket IN ARRAY ARRAY['entities','assertions','observations','events','attempts','certificates','relations']
    LOOP
        EXECUTE format('CREATE TRIGGER seal_guard AFTER INSERT ON kg01.%I
                       REFERENCING NEW TABLE AS incoming FOR EACH STATEMENT EXECUTE FUNCTION kg01.guard_publication()',bucket);
    END LOOP;
END $$;

-- Add the self-reference after the other tables have copied the common id/doc layout.
ALTER TABLE entities ADD COLUMN parent text GENERATED ALWAYS AS (doc->>'parent') STORED REFERENCES entities,
    ADD CHECK (parent <> id);

CREATE FUNCTION check_signature() RETURNS trigger
LANGUAGE plpgsql SET search_path=kg01 AS $$
BEGIN
    IF NOT EXISTS (
        SELECT FROM entities e JOIN predicates p ON p.doc->>'subject'=e.doc->>'kind'
        WHERE e.id=NEW.subject AND p.id=NEW.predicate
          AND ((p.doc->>'object'='quantity' AND NEW.doc#>>'{body,object,kind}'='quantity')
            OR (p.doc->>'object'='reference' AND coalesce(NEW.entity_object,NEW.concept_object) IS NOT NULL))
    ) THEN
        RAISE EXCEPTION 'Invalid predicate signature' USING ERRCODE='23503';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER assertion_types AFTER INSERT OR UPDATE ON assertions
    FOR EACH ROW EXECUTE FUNCTION check_signature();

CREATE FUNCTION check_items() RETURNS trigger
LANGUAGE plpgsql SET search_path=kg01 AS $$
BEGIN
    IF jsonb_typeof(NEW.doc->'items') IS DISTINCT FROM 'array' OR EXISTS (
        SELECT FROM jsonb_array_elements_text(NEW.doc->'items') item
        WHERE NOT EXISTS (SELECT FROM entities WHERE id=item)
    ) THEN
        RAISE EXCEPTION 'Unknown certificate item' USING ERRCODE='23503';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER certificate_items AFTER INSERT OR UPDATE ON certificates
    FOR EACH ROW EXECUTE FUNCTION check_items();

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
    payload jsonb;
    scope text;
BEGIN
    IF TG_TABLE_NAME='cached' THEN
        payload := NEW.answer;
        links := payload->'proof';
    ELSE
        payload := NEW.doc;
        links := payload->'facts';
    END IF;
    scope := payload->>'access';
    IF jsonb_typeof(links) IS DISTINCT FROM 'array' OR jsonb_typeof(payload->'access') IS DISTINCT FROM 'string'
       OR scope='' THEN
        RAISE EXCEPTION 'Missing proof or scope' USING ERRCODE='23514';
    END IF;
    IF EXISTS (
        SELECT FROM jsonb_array_elements(links) x WHERE NOT EXISTS (
            SELECT FROM observations o JOIN assertions a ON a.id=o.assertion
            JOIN evidence e ON e.id=o.evidence_id JOIN versions v ON v.id=e.version_id
            JOIN sources s ON s.id=v.source
            WHERE o.id=x->>'observation'
              AND a.doc#>>'{body,access_scope}'=scope AND s.doc->>'access'=scope
              AND (TG_TABLE_NAME='research' OR a.subject=payload->>'subject')
              AND s.doc->>'origin'<>''
              AND x=jsonb_build_object(
                  'assertion',a.id, 'observation',o.id, 'evidence',e.id,
                  'source_version',v.id, 'source',s.id, 'origin',s.doc->'origin',
                  'object',a.doc#>'{body,object}', 'polarity',a.doc#>'{body,polarity}',
                  'quantifier',a.doc#>'{body,quantifier}')
        )
    ) THEN
        RAISE EXCEPTION 'Broken proof lineage' USING ERRCODE='23503';
    END IF;
    IF TG_TABLE_NAME='cached' THEN
        IF jsonb_typeof(payload->'edges') IS DISTINCT FROM 'array'
          OR jsonb_typeof(payload->'parts') IS DISTINCT FROM 'array'
          OR (links='[]'::jsonb AND (payload->>'status' IN ('SATISFIED','PARTIAL','CONFLICT')
              OR (payload->>'status'='EXPLICIT_NEGATIVE' AND payload->>'certificate' IS NULL))) THEN
            RAISE EXCEPTION 'Incomplete assessment' USING ERRCODE='23514';
        END IF;
        IF (payload->>'certificate' IS NOT NULL AND NOT EXISTS (
                SELECT FROM certificates c WHERE c.id=payload#>>'{certificate,id}'
                  AND c.doc=payload->'certificate' AND c.doc->>'access'=scope
                  AND c.subject=payload->>'subject'
            )) OR EXISTS (
                SELECT FROM jsonb_array_elements(payload->'edges') edge WHERE NOT EXISTS (
                    SELECT FROM relations r WHERE r.id=edge->>'id' AND r.doc->>'access'=scope
                      AND r.doc->>'state'='approved' AND r.doc->'version'=edge->'version'
                )
            ) OR EXISTS (
                SELECT FROM jsonb_array_elements(payload->'parts') part
                WHERE part->>'attempt' IS NOT NULL AND NOT EXISTS (
                    SELECT FROM attempts t WHERE t.id=part->>'attempt' AND t.doc->>'access'=scope
                      AND t.subject=payload->>'subject' AND t.doc->>'part'=part->>'part'
                )
            ) THEN
            RAISE EXCEPTION 'Invalid cache reference' USING ERRCODE='23503';
        END IF;
        DELETE FROM cache_sources WHERE result=NEW.id;
        INSERT INTO cache_sources SELECT DISTINCT x->>'source',NEW.id FROM jsonb_array_elements(links) x;
    ELSE
        DELETE FROM research_sources WHERE result=NEW.id;
        INSERT INTO research_sources SELECT DISTINCT x->>'source',NEW.id FROM jsonb_array_elements(links) x;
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
