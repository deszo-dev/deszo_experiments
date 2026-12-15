-- Single P1 reader in a disposable database. The trusted writer owns the schema.
CREATE ROLE fixture_reader NOLOGIN;
GRANT USAGE ON SCHEMA kg01 TO fixture_reader;
GRANT SELECT ON journal, entities, relations, assertions, observations, evidence, versions,
    sources, events, attempts, certificates, cached TO fixture_reader;
GRANT INSERT ON observations TO fixture_reader;

-- Work from sources up to assertions. A public assertion with only private
-- evidence must be indistinguishable from an absent one, even for count(*).
ALTER TABLE sources ENABLE ROW LEVEL SECURITY;
CREATE POLICY reader ON sources FOR SELECT TO fixture_reader USING (doc->>'access'='public_fixture');
ALTER TABLE versions ENABLE ROW LEVEL SECURITY;
CREATE POLICY reader ON versions FOR SELECT TO fixture_reader USING
    (EXISTS (SELECT FROM sources WHERE id=versions.source));
ALTER TABLE evidence ENABLE ROW LEVEL SECURITY;
CREATE POLICY reader ON evidence FOR SELECT TO fixture_reader USING
    (EXISTS (SELECT FROM versions WHERE id=evidence.version_id));
-- Assertions themselves depend on visible observations. Break the RLS cycle
-- with a fixed-scope boolean over the complete, authorized chain. The helper
-- cannot be used to enumerate assertions or remain usable after revocation.
CREATE FUNCTION kg01.fixture_reader_observation_visible(observation_id text)
RETURNS boolean STABLE SECURITY DEFINER LANGUAGE sql
SET search_path = pg_catalog, pg_temp AS $$
    SELECT has_table_privilege('fixture_reader','kg01.observations','SELECT')
       AND has_table_privilege('fixture_reader','kg01.assertions','SELECT')
       AND has_table_privilege('fixture_reader','kg01.sources','SELECT')
       AND has_table_privilege('fixture_reader','kg01.versions','SELECT')
       AND has_table_privilege('fixture_reader','kg01.evidence','SELECT')
       AND EXISTS (
           SELECT 1 FROM kg01.observations o
           JOIN kg01.assertions a ON a.id=o.assertion
           JOIN kg01.evidence e ON e.id=o.evidence_id
           JOIN kg01.versions v ON v.id=e.version_id
           JOIN kg01.sources s ON s.id=v.source
           WHERE o.id=observation_id AND a.doc#>>'{body,access_scope}'='public_fixture'
                 AND s.doc->>'access'='public_fixture'
       )
$$;
REVOKE ALL ON FUNCTION kg01.fixture_reader_observation_visible(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION kg01.fixture_reader_observation_visible(text) TO fixture_reader;
ALTER TABLE observations ENABLE ROW LEVEL SECURITY;
CREATE POLICY reader ON observations FOR SELECT TO fixture_reader USING
    (kg01.fixture_reader_observation_visible(id) AND EXISTS (SELECT FROM evidence WHERE id=observations.evidence_id));
ALTER TABLE assertions ENABLE ROW LEVEL SECURITY;
CREATE POLICY reader ON assertions FOR SELECT TO fixture_reader USING
    (doc#>>'{body,access_scope}'='public_fixture'
     AND EXISTS (SELECT FROM observations WHERE assertion=assertions.id));

ALTER TABLE cached ENABLE ROW LEVEL SECURITY;
CREATE POLICY reader ON cached FOR SELECT TO fixture_reader USING
    (answer->>'access'='public_fixture' AND NOT EXISTS (
        SELECT FROM jsonb_array_elements(answer->'proof') x
        WHERE NOT kg01.fixture_reader_observation_visible(x->>'observation')
    ));
-- An explicit permissive policy is still required before granting access to research.
ALTER TABLE research ENABLE ROW LEVEL SECURITY;
CREATE POLICY fixture_reader_dependencies ON research AS RESTRICTIVE FOR SELECT TO fixture_reader USING
    (doc->>'access'='public_fixture' AND NOT EXISTS (
        SELECT FROM jsonb_array_elements(doc->'facts') x
        WHERE NOT kg01.fixture_reader_observation_visible(x->>'observation')
    ));
ALTER TABLE relations ENABLE ROW LEVEL SECURITY;
CREATE POLICY reader ON relations FOR SELECT TO fixture_reader USING (doc->>'access'='public_fixture');
ALTER TABLE events ENABLE ROW LEVEL SECURITY;
CREATE POLICY reader ON events FOR SELECT TO fixture_reader USING
    (doc->>'access'='public_fixture' AND EXISTS (SELECT FROM assertions WHERE id=events.assertion)
     AND (doc->>'replacement' IS NULL OR EXISTS (SELECT FROM assertions WHERE id=events.doc->>'replacement')));
ALTER TABLE attempts ENABLE ROW LEVEL SECURITY;
CREATE POLICY reader ON attempts FOR SELECT TO fixture_reader USING (doc->>'access'='public_fixture');
ALTER TABLE certificates ENABLE ROW LEVEL SECURITY;
CREATE POLICY reader ON certificates FOR SELECT TO fixture_reader USING (doc->>'access'='public_fixture');
