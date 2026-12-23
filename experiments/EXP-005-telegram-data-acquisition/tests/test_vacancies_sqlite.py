import unittest
import sqlite3

from tools.build_vacancies_sqlite import (
    INDEXES,
    job_paths,
    SCHEMA,
    classify_post,
    extract_contacts,
    extract_original_published_date,
    extract_salary,
    extract_skills,
)


class VacancyExtractionTests(unittest.TestCase):
    def test_vacancy_and_resume_are_separate(self):
        vacancy = "#вакансия #nodejs\nВакансия: Backend Developer\nКомпания: Example\nЗП: 200 000 ₽\nКонтакт: @example_hr"
        resume = "#резюме #nodejs\nBackend Developer. Ищу работу. Контакт: @candidate_name"
        self.assertIsNotNone(classify_post(vacancy))
        self.assertIsNone(classify_post(resume))

    def test_job_without_vacancy_hashtag(self):
        body = "Senior Software Engineer Python ML\nМы ищем инженера в команду.\nТребования: Python, Docker.\nОтклик: hr@example.com"
        self.assertIsNotNone(classify_post(body))

    def test_plural_vacancy_digest(self):
        body = "#вакансии: на проект нужны специалисты. DevOps engineer (Linux, Ansible), QA Engineer (Java). Контакт: hr@example.com"
        self.assertIsNotNone(classify_post(body))

    def test_skill_boundaries_and_aliases(self):
        skills = extract_skills("JavaScript, TypeScript, Node.js, NestJS, PostgreSQL, C++, C# and .NET; Golang")
        self.assertNotIn("Java", skills)
        for name in ("JavaScript", "TypeScript", "Node.js", "NestJS", "PostgreSQL", "C++", "C#", ".NET", "Go"):
            self.assertIn(name, skills)
        self.assertIn("Linux", extract_skills("lınux administrator"))

    def test_explicit_original_publication_date(self):
        self.assertEqual(extract_original_published_date("Дата публикации: 29.09.2026\nВакансия"), "2026-09-29")
        self.assertEqual(extract_original_published_date("Published on 2026-09-28"), "2026-09-28")
        self.assertEqual(extract_original_published_date("Опубликовано 12 сентября 2025"), "2025-09-12")
        self.assertIsNone(extract_original_published_date("Старт проекта 29.09.2026"))

    def test_contacts_prioritize_application_channel(self):
        body = "Компания ищет Python developer.\nДля отклика пишите @team_hr или hr@example.com\n👉 @ownchannel\nhttps://career.habr.com/vacancies/1000"
        contacts = extract_contacts(body, "ownchannel")
        by_value = {item[1]: item for item in contacts}
        self.assertIn("@team_hr", by_value)
        self.assertIn("hr@example.com", by_value)
        self.assertIn("https://career.habr.com/vacancies/1000", by_value)
        self.assertNotIn("@ownchannel", by_value)
        self.assertGreaterEqual(by_value["@team_hr"][4], 4)

    def test_salary_range(self):
        self.assertEqual(
            extract_salary("Зарплатная вилка: от 160 000 до 220 000 рублей"),
            ("Зарплатная вилка: от 160 000 до 220 000 рублей", 160000, 220000, "RUB", None),
        )

    def test_documented_sql_runs_against_schema(self):
        db = sqlite3.connect(":memory:")
        try:
            db.executescript(SCHEMA)
            db.executescript(INDEXES)
            db.execute("CREATE VIRTUAL TABLE messages_fts USING fts5(body, content='messages', content_rowid='id')")
            query_file = job_paths.QUERIES
            buffer = ""
            count = 0
            for line in query_file.read_text(encoding="utf-8").splitlines(keepends=True):
                buffer += line
                if sqlite3.complete_statement(buffer):
                    db.execute(buffer).fetchall()
                    buffer = ""
                    count += 1
            self.assertEqual(count, 6)
            self.assertFalse(buffer.strip())
        finally:
            db.close()


if __name__ == "__main__":
    unittest.main()
