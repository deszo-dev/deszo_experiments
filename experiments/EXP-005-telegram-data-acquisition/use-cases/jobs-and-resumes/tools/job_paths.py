"""Location of the standalone EXP-005 checkout for direct Python script calls."""
from pathlib import Path
import sys

CASE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(CASE.parents[1] / "src"))
from tga_paths import data_directory

DATA = data_directory()
QUERIES = CASE / "sql" / "vacancies_queries.sql"
DATABASE = DATA / "databases" / "job_vacancies.sqlite"
MANIFEST = DATA / "tg_chats" / "_bulk_jobs_2026-09-29" / "manifest.json"
