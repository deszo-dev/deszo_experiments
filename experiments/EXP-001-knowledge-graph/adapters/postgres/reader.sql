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
ALTER TABLE observations ENABLE ROW LEVEL SECURITY;
CREATE POLICY reader ON observations FOR SELECT TO fixture_reader USING
    (EXISTS (SELECT FROM evidence WHERE id=observations.evidence_id));
ALTER TABLE assertions ENABLE ROW LEVEL SECURITY;
CREATE POLICY reader ON assertions FOR SELECT TO fixture_reader USING
    (doc#>>'{body,access_scope}'='public_fixture'
     AND EXISTS (SELECT FROM observations WHERE assertion=assertions.id));

ALTER TABLE cached ENABLE ROW LEVEL SECURITY;
CREATE POLICY reader ON cached FOR SELECT TO fixture_reader USING (answer->>'access'='public_fixture');
ALTER TABLE relations ENABLE ROW LEVEL SECURITY;
CREATE POLICY reader ON relations FOR SELECT TO fixture_reader USING (doc->>'access'='public_fixture');
ALTER TABLE events ENABLE ROW LEVEL SECURITY;
CREATE POLICY reader ON events FOR SELECT TO fixture_reader USING (doc->>'access'='public_fixture');
ALTER TABLE attempts ENABLE ROW LEVEL SECURITY;
CREATE POLICY reader ON attempts FOR SELECT TO fixture_reader USING (doc->>'access'='public_fixture');
ALTER TABLE certificates ENABLE ROW LEVEL SECURITY;
CREATE POLICY reader ON certificates FOR SELECT TO fixture_reader USING (doc->>'access'='public_fixture');
