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
    source text PRIMARY KEY REFERENCES sources ON DELETE CASCADE,
    answer jsonb NOT NULL
);
CREATE TABLE audit (restriction text NOT NULL);
