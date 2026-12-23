-- 1. Python + PostgreSQL + (Django или FastAPI), свежие remote/hybrid вакансии.
--    Контакты только с высоким приоритетом; дата — самой вакансии, если она указана.
WITH matching_stack AS (
    SELECT vs.message_id
    FROM vacancy_skills AS vs
    JOIN skills AS s ON s.id = vs.skill_id
    WHERE s.name IN ('Python', 'PostgreSQL', 'Django', 'FastAPI')
    GROUP BY vs.message_id
    HAVING MAX(s.name = 'Python') = 1
       AND MAX(s.name = 'PostgreSQL') = 1
       AND MAX(s.name IN ('Django', 'FastAPI')) = 1
)
SELECT v.vacancy_published_date, v.date_source, v.posted_utc,
       v.role_title, v.seniority, v.work_format, v.channel_handle,
       v.post_url,
       GROUP_CONCAT(DISTINCT c.kind || ': ' || c.value) AS contacts
FROM matching_stack AS x
JOIN vacancy_search AS v ON v.message_id = x.message_id
LEFT JOIN contacts AS c ON c.message_id = v.message_id AND c.priority >= 3
WHERE v.vacancy_published_date >= '2026-09-01'
  AND v.work_format IN ('remote', 'hybrid')
GROUP BY v.message_id
ORDER BY v.vacancy_published_date DESC, v.posted_at DESC
LIMIT 100;

-- 2. Точное пересечение Node.js + TypeScript + Kubernetes, но без PHP.
--    Пример составного условия для стека через нормализованные связи.
WITH stack AS (
    SELECT vs.message_id
    FROM vacancy_skills AS vs
    JOIN skills AS s ON s.id = vs.skill_id
    WHERE s.name IN ('Node.js', 'TypeScript', 'Kubernetes', 'PHP')
    GROUP BY vs.message_id
    HAVING MAX(s.name = 'Node.js') = 1
       AND MAX(s.name = 'TypeScript') = 1
       AND MAX(s.name = 'Kubernetes') = 1
       AND MAX(s.name = 'PHP') = 0
)
SELECT v.vacancy_published_date, v.role_title, v.post_url,
       c.kind, c.value AS contact, c.priority
FROM stack AS x
JOIN vacancy_search AS v ON v.message_id = x.message_id
JOIN contacts AS c ON c.message_id = v.message_id AND c.priority >= 3
WHERE v.seniority IN ('middle', 'senior', 'lead')
ORDER BY v.vacancy_published_date DESC, c.priority DESC
LIMIT 100;

-- 3. Поиск точной фразы в полном тексте распознанных вакансий.
SELECT v.vacancy_published_date, v.role_title, v.post_url,
       snippet(messages_fts, 0, '[', ']', '…', 20) AS excerpt
FROM messages_fts
JOIN vacancy_search AS v ON v.message_id = messages_fts.rowid
WHERE messages_fts MATCH '"computer vision" AND Python'
ORDER BY v.vacancy_published_date DESC
LIMIT 50;

-- 4. Проверка возможных пропусков классификатора среди ВСЕХ постов.
--    Отсутствие строки в vacancies означает, что пост не классифицирован как вакансия.
SELECT datetime(m.posted_at, 'unixepoch') AS posted_utc,
       m.post_url, substr(m.body, 1, 500) AS excerpt
FROM messages_fts
JOIN messages AS m ON m.id = messages_fts.rowid
LEFT JOIN vacancies AS v ON v.message_id = m.id
WHERE messages_fts MATCH '"ищем разработчика"'
  AND v.message_id IS NULL
ORDER BY m.posted_at DESC
LIMIT 50;

-- 5. Самые частые навыки в вакансиях за выбранный период.
SELECT s.name, COUNT(*) AS vacancy_count
FROM vacancy_skills AS vs
JOIN skills AS s ON s.id = vs.skill_id
JOIN vacancies AS v ON v.message_id = vs.message_id
WHERE v.vacancy_published_date >= '2026-09-01'
GROUP BY s.id
ORDER BY vacancy_count DESC
LIMIT 30;

-- 6. Сколько вакансий имеют исходную дату публикации отдельно от даты поста.
SELECT date_source, COUNT(*) AS vacancies
FROM vacancies
GROUP BY date_source;
