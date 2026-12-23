"""Build a searchable SQLite index from completed Telegram *channel* exports.

Only manifest entries marked channel/completed and explicitly verified legacy
channels are read. Group/private-chat exports and downloader work files are not.
The import is resumable at source-file boundaries; source files are never edited.
"""

from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse


if __package__:
    from . import job_paths
else:
    import job_paths

DEFAULT_MANIFEST = job_paths.MANIFEST
DEFAULT_LEGACY = job_paths.DATA / "datasets" / "legacy_job_channels.json"
DEFAULT_DB = job_paths.DATABASE


# Aliases are intentionally explicit: bare "go", "r", "c", and "js" produce
# many false hits in natural-language vacancy descriptions.
SKILL_ALIASES: dict[str, tuple[str, ...]] = {
    "Python": ("python", "питон"),
    "JavaScript": ("javascript", "java script", "ecmascript"),
    "TypeScript": ("typescript",),
    "Java": ("java",),
    "Kotlin": ("kotlin",),
    "Go": ("golang", "go lang", "go language"),
    "Rust": ("rust",),
    "C++": ("c++", "cpp"),
    "C#": ("c#", "csharp"),
    "PHP": ("php",),
    "Ruby": ("ruby",),
    "Scala": ("scala",),
    "Swift": ("swift",),
    "Objective-C": ("objective-c", "objc"),
    "Dart": ("dart",),
    "SQL": ("sql",),
    "Bash": ("bash",),
    "PowerShell": ("powershell",),
    "Haskell": ("haskell",),
    "Elixir": ("elixir",),
    "Erlang": ("erlang",),
    "Lua": ("lua",),
    "Solidity": ("solidity",),
    "1C": ("1c", "1с", "1с:предприятие"),
    "React": ("react", "reactjs", "react.js"),
    "Next.js": ("next.js", "nextjs"),
    "Vue.js": ("vue", "vue.js", "vuejs"),
    "Nuxt.js": ("nuxt", "nuxt.js", "nuxtjs"),
    "Angular": ("angular", "angularjs"),
    "Svelte": ("svelte",),
    "Node.js": ("node.js", "nodejs", "node js"),
    "NestJS": ("nestjs", "nest.js", "nest js"),
    "Express.js": ("express.js", "expressjs"),
    "Fastify": ("fastify",),
    "Django": ("django",),
    "FastAPI": ("fastapi",),
    "Flask": ("flask",),
    "Spring Boot": ("spring boot", "springboot"),
    "Spring": ("spring",),
    ".NET": (".net", "dotnet"),
    "ASP.NET": ("asp.net", "aspnet"),
    "Laravel": ("laravel",),
    "Symfony": ("symfony",),
    "Ruby on Rails": ("ruby on rails", "rails", "ror"),
    "React Native": ("react native", "react-native"),
    "Flutter": ("flutter",),
    "Android": ("android",),
    "iOS": ("ios",),
    "Unity": ("unity",),
    "Unreal Engine": ("unreal engine", "unreal"),
    "Qt": ("qt",),
    "Electron": ("electron",),
    "PostgreSQL": ("postgresql", "postgres", "postgre sql"),
    "MySQL": ("mysql",),
    "MariaDB": ("mariadb",),
    "MongoDB": ("mongodb", "mongo db"),
    "Redis": ("redis",),
    "ClickHouse": ("clickhouse",),
    "Elasticsearch": ("elasticsearch", "elastic search"),
    "OpenSearch": ("opensearch",),
    "Kafka": ("kafka", "apache kafka"),
    "RabbitMQ": ("rabbitmq",),
    "Airflow": ("airflow", "apache airflow"),
    "Spark": ("apache spark", "pyspark", "spark"),
    "Hadoop": ("hadoop",),
    "Snowflake": ("snowflake",),
    "BigQuery": ("bigquery", "big query"),
    "Greenplum": ("greenplum",),
    "Oracle Database": ("oracle db", "oracle database", "oracle sql"),
    "MS SQL Server": ("mssql", "sql server"),
    "SQLite": ("sqlite",),
    "dbt": ("dbt",),
    "Pandas": ("pandas",),
    "NumPy": ("numpy",),
    "TensorFlow": ("tensorflow",),
    "PyTorch": ("pytorch", "torch"),
    "MLflow": ("mlflow",),
    "OpenCV": ("opencv",),
    "LLM": ("llm", "llms", "большие языковые модели"),
    "LangChain": ("langchain",),
    "RAG": ("rag", "retrieval augmented generation"),
    "NLP": ("nlp",),
    "OCR": ("ocr",),
    "Docker": ("docker",),
    "Kubernetes": ("kubernetes", "k8s"),
    "Terraform": ("terraform",),
    "Ansible": ("ansible",),
    "AWS": ("aws", "amazon web services"),
    "GCP": ("gcp", "google cloud platform"),
    "Azure": ("azure",),
    "Linux": ("linux",),
    "Git": ("git",),
    "GitLab CI": ("gitlab ci", "gitlab-ci"),
    "GitHub Actions": ("github actions",),
    "Jenkins": ("jenkins",),
    "CI/CD": ("ci/cd", "cicd"),
    "Nginx": ("nginx",),
    "Prometheus": ("prometheus",),
    "Grafana": ("grafana",),
    "Helm": ("helm",),
    "Argo CD": ("argocd", "argo cd"),
    "OpenShift": ("openshift",),
    "Cloudflare": ("cloudflare",),
    "REST": ("rest api", "restful", "rest"),
    "GraphQL": ("graphql",),
    "gRPC": ("grpc",),
    "HTML": ("html", "html5"),
    "CSS": ("css", "css3"),
    "Sass": ("sass", "scss"),
    "Tailwind CSS": ("tailwind", "tailwindcss"),
    "Figma": ("figma",),
    "Selenium": ("selenium",),
    "Playwright": ("playwright",),
    "Cypress": ("cypress",),
    "Jest": ("jest",),
    "Pytest": ("pytest",),
    "Appium": ("appium",),
    "Postman": ("postman",),
    "Web3": ("web3",),
    "Ethereum": ("ethereum",),
    "TON": ("ton blockchain", "ton network"),
    "Bitrix": ("bitrix", "битрикс"),
    "WordPress": ("wordpress",),
}

def normalize_alias(value: str) -> str:
    # Python's Unicode IGNORECASE equates Turkish dotless i with Latin i.
    return value.casefold().replace("ı", "i").replace("i\u0307", "i")


ALIAS_TO_SKILL = {
    normalize_alias(alias): name
    for name, aliases in SKILL_ALIASES.items()
    for alias in aliases
}
ALTERNATION = "|".join(re.escape(alias) for alias in sorted(ALIAS_TO_SKILL, key=len, reverse=True))
SKILL_RE = re.compile(rf"(?<![\w])(?:{ALTERNATION})(?![\w])", re.IGNORECASE)
GO_ROLE_RE = re.compile(r"\bgo\s+(?:developer|engineer|разработчик|lang(?:uage)?)\b", re.IGNORECASE)
TAG_RE = re.compile(r"(?<!\w)#([\w.+-]{2,64})", re.UNICODE)

ROLE_RE = re.compile(
    r"(?:developer|engineer|architect|analyst|scientist|designer|devops|sre|qa|tester|"
    r"product\s+manager|project\s+manager|data\s+engineer|recruiter|разработчик|"
    r"разработчиц[ауые]|программист|инженер|аналитик|дизайнер|тестировщик|"
    r"администратор|менеджер\s+продукт|продакт|рекрутер|верстальщик|"
    r"копирайтер|маркетолог|специалист|лид\s+команды|тимлид|системный\s+админ)",
    re.IGNORECASE,
)
RESUME_RE = re.compile(
    r"(?:#(?:резюме|resume|cv)\b|^\s*(?:📃\s*)?(?:резюме|resume|cv)\b|"
    r"\bищу\s+(?:работу|проект|команду|вакансию)\b|\bopen\s+to\s+work\b|"
    r"\blooking\s+for\s+(?:a\s+)?job\b)",
    re.IGNORECASE | re.MULTILINE,
)
VACANCY_RE = re.compile(
    r"(?:#(?:вакансия|вакансии|vacancy|vacancies|hiring)\b|"
    r"\bвакансия\s*[:«\-—]|\bвакансии\s+(?:нет|такие)\b|"
    r"\b(?:пачка|подборка|список)\s+вакансий\b|"
    r"\b(?:требуется|требуются|ищем|ищет|приглашаем|нанимаем)\b|"
    r"\b(?:we(?:'|’| a)re\s+hiring|hiring\s+now|looking\s+for\s+(?:an?\s+)?"
    r"(?:developer|engineer|designer|analyst|specialist|manager)|job\s+opening|"
    r"open\s+position|apply\s+now)\b|(?:career\.habr\.com/vacancies/|"
    r"hh\.ru/vacancy/|linkedin\.com/jobs/view/))",
    re.IGNORECASE,
)
STRUCTURE_RE = (
    re.compile(r"(?:требования|requirements|обязанности|responsibilities|задачи)\s*[:\n]", re.IGNORECASE),
    re.compile(r"(?:зарплат|з/п|оплата|оклад|salary|compensation|\b[₽$€₸]\b)", re.IGNORECASE),
    re.compile(r"(?:удал[её]н|remote|гибрид|hybrid|формат работы|work format|location|локация)", re.IGNORECASE),
    re.compile(r"(?:контакт|отклик|отправ[ьи]|apply|recruiter|hr\s*[:@]|email\s*[:]|пишите)", re.IGNORECASE),
    re.compile(r"(?:компания|company|работодатель|our team|наша команда)", re.IGNORECASE),
)
EVENT_RE = re.compile(r"(?:вебинар|открытый урок|курс|конференц|митап|webinar|workshop)", re.IGNORECASE)

EMAIL_RE = re.compile(r"(?<![\w.])([A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,})(?![\w.])", re.IGNORECASE)
HANDLE_RE = re.compile(r"(?<![\w.@])@([A-Za-z][A-Za-z0-9_]{4,31})\b")
URL_RE = re.compile(r"\bhttps?://[^\s<>\[\]{}\"']+", re.IGNORECASE)
PHONE_RE = re.compile(r"(?<!\d)(\+\d{1,3}[\s()\-]*\d[\d\s()\-]{7,17}\d)(?!\d)")
CONTACT_HINT_RE = re.compile(r"(?:контакт|отклик|отправ|пиши|связ|hr\b|рекрутер|recruit|apply|email|резюме|cv\b|direct|личн|лс\b)", re.IGNORECASE)
CONTACT_NEGATIVE_RE = re.compile(r"(?:подписыва|наш\s+канал|our\s+channel|репост|реклам|источник)", re.IGNORECASE)
JOB_LINK_RE = re.compile(r"(?:/vacanc(?:y|ies|ies/)|/jobs?/|/careers?/|/apply(?:/|\?|$)|/job-)", re.IGNORECASE)
PUBLISHED_DATE_RE = re.compile(
    r"(?:дата\s+(?:публикации|размещения|вакансии)|опубликован[ао]?|"
    r"published(?:\s+on)?|posted(?:\s+on)?|posting\s+date)\s*[:：-]?\s*"
    r"(\d{4}-\d{1,2}-\d{1,2}|\d{1,2}[./-]\d{1,2}[./-]\d{2,4}|"
    r"\d{1,2}\s+(?:января|февраля|марта|апреля|мая|июня|июля|августа|сентября|октября|ноября|декабря)\s+\d{4})",
    re.IGNORECASE,
)
RU_MONTHS = {
    "января": 1, "февраля": 2, "марта": 3, "апреля": 4,
    "мая": 5, "июня": 6, "июля": 7, "августа": 8,
    "сентября": 9, "октября": 10, "ноября": 11, "декабря": 12,
}


@dataclass(frozen=True)
class Source:
    peer_id: int
    handle: str | None
    title: str
    category: str | None
    path: Path
    batch: str


def discover_sources(manifest_path: Path | None, legacy_path: Path) -> list[Source]:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path else {"items": []}
    sources: dict[int, Source] = {}
    for item in manifest["items"]:
        if item.get("kind") != "channel" or item.get("status") != "completed":
            continue
        peer_id = int(item["peer_id"])
        path = Path(item["output_file"])
        if not path.is_file():
            raise FileNotFoundError(f"Completed channel export is missing: {path}")
        sources[peer_id] = Source(peer_id, item.get("handle"), item["title"], item.get("category"), path, "bulk_2026-09-29")

    for item in json.loads(legacy_path.read_text(encoding="utf-8")):
        peer_id = int(item["peer_id"])
        if peer_id in sources:
            continue  # The fresh batch supersedes the older copy of this channel.
        candidates = list((job_paths.DATA / "tg_chats").glob(f"*__{peer_id}/tdl-export.json"))
        if len(candidates) != 1:
            raise FileNotFoundError(f"Expected one verified legacy channel export for {peer_id}, got {len(candidates)}")
        sources[peer_id] = Source(peer_id, item.get("handle"), item["title"], "legacy", candidates[0], "legacy")
    return sorted(sources.values(), key=lambda x: (x.batch != "bulk_2026-09-29", x.peer_id))


def classify_post(body: str) -> tuple[int, str] | None:
    if not body or len(body.strip()) < 28:
        return None
    head = body[:2400]
    if RESUME_RE.search(head[:450]):
        return None
    strong = bool(VACANCY_RE.search(head[:1200]))
    role = bool(ROLE_RE.search(head[:380]))
    cues = sum(bool(p.search(head)) for p in STRUCTURE_RE)
    score = (4 if strong else 0) + (2 if role else 0) + cues
    if EVENT_RE.search(head[:400]) and not strong:
        score -= 3
    if strong and (role or cues >= 2):
        return score, "high"
    if score >= 5 and role and cues >= 2:
        return score, "medium"
    if strong and score >= 5:
        return score, "medium"
    return None


def extract_skills(body: str) -> dict[str, str]:
    found: dict[str, str] = {}
    for match in SKILL_RE.finditer(body):
        alias = match.group(0)
        name = ALIAS_TO_SKILL[normalize_alias(alias)]
        found.setdefault(name, alias)
    if "Go" not in found:
        match = GO_ROLE_RE.search(body)
        if match:
            found["Go"] = match.group(0)
    return found


def extract_tags(body: str) -> set[str]:
    return {m.group(1).casefold() for m in TAG_RE.finditer(body)}


def role_title(body: str) -> str | None:
    for raw_line in body.splitlines()[:15]:
        line = raw_line.strip(" \t*•—-–🔹📌💼🔥👨‍💻👩‍💻")
        if not line or line.startswith("#") and not ROLE_RE.search(line):
            continue
        if ROLE_RE.search(line) and not line.lower().startswith(("требования", "requirements")):
            return line[:240]
    return None


ROLE_FAMILY_PATTERNS = (
    ("fullstack", re.compile(r"full[ -]?stack|фуллст[еэ]к", re.IGNORECASE)),
    ("frontend", re.compile(r"front[ -]?end|фронтенд|фронт[ -]?энд|верстальщик", re.IGNORECASE)),
    ("backend", re.compile(r"back[ -]?end|бэкенд|бекенд", re.IGNORECASE)),
    ("data_engineering", re.compile(r"data engineer|дата инженер|инженер данных", re.IGNORECASE)),
    ("data_science", re.compile(r"data scien|data scientist|дата саентист|специалист по данным", re.IGNORECASE)),
    ("ml_ai", re.compile(r"ml engineer|machine learning engineer|ai engineer|инженер машинного обучения|llm engineer", re.IGNORECASE)),
    ("devops_sre", re.compile(r"devops|\bsre\b|platform engineer", re.IGNORECASE)),
    ("qa", re.compile(r"\bqa\b|quality assurance|тестировщик|automation engineer", re.IGNORECASE)),
    ("mobile", re.compile(r"mobile developer|android developer|ios developer|мобильн.{0,18}разработчик", re.IGNORECASE)),
    ("design", re.compile(r"designer|дизайнер|ux/ui|ui/ux", re.IGNORECASE)),
    ("analytics", re.compile(r"analyst|аналитик|business intelligence|\bbi\b", re.IGNORECASE)),
    ("product", re.compile(r"product manager|продакт", re.IGNORECASE)),
    ("project", re.compile(r"project manager|проджект", re.IGNORECASE)),
    ("security", re.compile(r"security engineer|безопасност|pentest|пентест", re.IGNORECASE)),
    ("recruiting", re.compile(r"recruiter|рекрутер|hr manager", re.IGNORECASE)),
    ("development", re.compile(r"developer|разработчик|программист|software engineer", re.IGNORECASE)),
)


def extract_role_family(title: str | None) -> str | None:
    if not title:
        return None
    for family, pattern in ROLE_FAMILY_PATTERNS:
        if pattern.search(title):
            return family
    return None


def extract_seniority(body: str) -> str | None:
    match = re.search(r"\b(intern|internship|стаж[её]р|junior|джун|middle|мидл|senior|сеньор|lead|тимлид|team\s*lead|staff|principal)\b", body[:800], re.IGNORECASE)
    if not match:
        return None
    word = match.group(1).casefold()
    for level, variants in {
        "intern": ("intern", "internship", "стаж"),
        "junior": ("junior", "джун"),
        "middle": ("middle", "мидл"),
        "senior": ("senior", "сеньор"),
        "lead": ("lead", "тимлид", "staff", "principal"),
    }.items():
        if any(word.startswith(v) for v in variants):
            return level
    return None


def extract_work_format(body: str) -> str | None:
    head = body[:1100]
    remote = bool(re.search(r"remote|удал[её]н|дистанцион", head, re.IGNORECASE))
    hybrid = bool(re.search(r"hybrid|гибрид", head, re.IGNORECASE))
    office = bool(re.search(r"on[ -]?site|офис|office", head, re.IGNORECASE))
    if hybrid or remote and office:
        return "hybrid"
    if remote:
        return "remote"
    if office:
        return "onsite"
    return None


def extract_labeled_field(body: str, labels: str) -> str | None:
    match = re.search(rf"(?im)^\s*(?:{labels})\s*[:：]\s*([^\n\r]{{2,120}})", body[:1800])
    return match.group(1).strip() if match else None


def extract_salary(body: str) -> tuple[str | None, int | None, int | None, str | None, str | None]:
    for line in body.splitlines()[:24]:
        if not re.search(r"зарплат|зарплатная|з/п|оклад|salary|compensation|доход|оплата|[₽$€₸₴]|\b(?:rub|usd|eur|kzt|uah)\b", line, re.IGNORECASE):
            continue
        raw = line.strip()[:200]
        currency = None
        if re.search(r"₽|руб|\brub\b", raw, re.IGNORECASE):
            currency = "RUB"
        elif re.search(r"\$|\busd\b|доллар", raw, re.IGNORECASE):
            currency = "USD"
        elif re.search(r"€|\beur\b|евро", raw, re.IGNORECASE):
            currency = "EUR"
        elif re.search(r"₸|тенге|\bkzt\b", raw, re.IGNORECASE):
            currency = "KZT"
        elif re.search(r"₴|грн|\buah\b", raw, re.IGNORECASE):
            currency = "UAH"
        period = None
        if re.search(r"/\s*(?:час|hour|hr\b)|в\s+час|per\s+hour", raw, re.IGNORECASE):
            period = "hour"
        elif re.search(r"/\s*(?:год|year)|в\s+год|per\s+year|annum", raw, re.IGNORECASE):
            period = "year"
        elif re.search(r"/\s*(?:мес|month)|в\s+мес|per\s+month", raw, re.IGNORECASE):
            period = "month"
        numbers = re.findall(r"(?<!\d)(?:\d{1,3}(?:[\s\u00a0]\d{3})+|\d{3,7})(?!\d)", raw)
        amounts = [int(re.sub(r"\D", "", value)) for value in numbers[:2]]
        if not amounts:
            return raw, None, None, currency, period
        if len(amounts) >= 2 and re.search(r"[-–—]|\bдо\b|\bto\b", raw, re.IGNORECASE):
            low, high = sorted(amounts[:2])
            return raw, low, high, currency, period
        if re.search(r"\bдо\s+\d", raw, re.IGNORECASE):
            return raw, None, amounts[0], currency, period
        return raw, amounts[0], None, currency, period
    return None, None, None, None, None


def extract_original_published_date(body: str) -> str | None:
    """Only accept a full date explicitly labeled as the vacancy's publication date."""
    match = PUBLISHED_DATE_RE.search(body[:3000])
    if not match:
        return None
    raw = match.group(1).strip().casefold()
    try:
        if re.fullmatch(r"\d{4}-\d{1,2}-\d{1,2}", raw):
            year, month, day = (int(part) for part in raw.split("-"))
        elif re.fullmatch(r"\d{1,2}[./-]\d{1,2}[./-]\d{2,4}", raw):
            day, month, year = (int(part) for part in re.split(r"[./-]", raw))
            if year < 100:
                year += 2000
        else:
            day_s, month_s, year_s = raw.split()
            day, month, year = int(day_s), RU_MONTHS[month_s], int(year_s)
        if not 2010 <= year <= 2100:
            return None
        return datetime(year, month, day).date().isoformat()
    except (ValueError, KeyError):
        return None


def build_vacancy_row(message_id: int, body: str, posted_at: int | None, score: int, confidence: str) -> tuple:
    title = role_title(body)
    salary_raw, salary_min, salary_max, currency, period = extract_salary(body)
    original_date = extract_original_published_date(body)
    telegram_date = datetime.fromtimestamp(posted_at, timezone.utc).date().isoformat() if posted_at else None
    vacancy_date = original_date or telegram_date
    date_source = "original_text" if original_date else "telegram_post" if telegram_date else "unknown"
    return (
        message_id, title, extract_role_family(title),
        extract_labeled_field(body, r"компания|company|работодатель"),
        extract_seniority(body), extract_work_format(body),
        extract_labeled_field(body, r"город|локация|location|city"),
        salary_raw, salary_min, salary_max, currency, period,
        original_date, vacancy_date, date_source, score, confidence,
    )


def _contact_context(body: str, start: int, end: int) -> str:
    line_start = body.rfind("\n", 0, start) + 1
    line_end = body.find("\n", end)
    if line_end == -1:
        line_end = len(body)
    return body[line_start:line_end].strip()[:250]


def extract_contacts(body: str, source_handle: str | None) -> list[tuple[str, str, str, str, int]]:
    found: dict[tuple[str, str], tuple[str, str, str, str, int]] = {}
    own = source_handle.casefold() if source_handle else None

    def add(kind: str, value: str, norm: str, context: str, priority: int) -> None:
        key = (kind, norm)
        old = found.get(key)
        if old is None or priority > old[4]:
            found[key] = (kind, value, norm, context, priority)

    for m in EMAIL_RE.finditer(body):
        value = m.group(1)
        context = _contact_context(body, m.start(), m.end())
        priority = 4 if CONTACT_HINT_RE.search(context) else 3
        add("email", value, value.casefold(), context, priority)

    for m in URL_RE.finditer(body):
        value = m.group(0).rstrip(".,;:!?)]}»”")
        parsed = urlparse(value)
        host = (parsed.hostname or "").casefold()
        path = parsed.path.strip("/")
        context = _contact_context(body, m.start(), m.end())
        if host in {"t.me", "telegram.me", "www.t.me"}:
            username = path.split("/", 1)[0]
            if re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{4,31}", username) and username.casefold() != own:
                priority = 4 if CONTACT_HINT_RE.search(context) else 1
                if CONTACT_NEGATIVE_RE.search(context):
                    priority = 0
                add("telegram", "@" + username, username.casefold(), context, priority)
            continue
        priority = 4 if JOB_LINK_RE.search(parsed.path) or CONTACT_HINT_RE.search(context) else 1
        if CONTACT_NEGATIVE_RE.search(context):
            priority = 0
        kind = "apply_url" if priority >= 4 else "url"
        add(kind, value, value.casefold(), context, priority)

    for m in HANDLE_RE.finditer(body):
        username = m.group(1)
        if username.casefold() == own:
            continue
        context = _contact_context(body, m.start(), m.end())
        priority = 4 if CONTACT_HINT_RE.search(context) else 1
        if CONTACT_NEGATIVE_RE.search(context):
            priority = 0
        add("telegram", "@" + username, username.casefold(), context, priority)

    for m in PHONE_RE.finditer(body):
        value = m.group(1).strip()
        digits = re.sub(r"\D", "", value)
        if not 10 <= len(digits) <= 15:
            continue
        context = _contact_context(body, m.start(), m.end())
        priority = 4 if CONTACT_HINT_RE.search(context) else 2
        add("phone", value, "+" + digits, context, priority)

    return list(found.values())


SCHEMA = """
CREATE TABLE IF NOT EXISTS metadata (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sources (
    peer_id INTEGER PRIMARY KEY,
    handle TEXT,
    title TEXT NOT NULL,
    category TEXT,
    source_url TEXT,
    export_path TEXT NOT NULL,
    batch TEXT NOT NULL,
    file_size INTEGER NOT NULL,
    file_mtime_ns INTEGER NOT NULL,
    imported_messages INTEGER,
    imported_at TEXT
);
CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY,
    source_id INTEGER NOT NULL REFERENCES sources(peer_id),
    telegram_message_id INTEGER NOT NULL,
    posted_at INTEGER,
    body TEXT NOT NULL,
    media_file TEXT,
    post_url TEXT,
    UNIQUE(source_id, telegram_message_id)
);
CREATE TABLE IF NOT EXISTS vacancies (
    message_id INTEGER PRIMARY KEY REFERENCES messages(id),
    role_title TEXT,
    role_family TEXT,
    employer TEXT,
    seniority TEXT,
    work_format TEXT,
    location TEXT,
    salary_raw TEXT,
    salary_min INTEGER,
    salary_max INTEGER,
    salary_currency TEXT,
    salary_period TEXT,
    original_published_date TEXT,
    vacancy_published_date TEXT,
    date_source TEXT NOT NULL CHECK(date_source IN ('original_text', 'telegram_post', 'unknown')),
    classifier_score INTEGER NOT NULL,
    confidence TEXT NOT NULL CHECK(confidence IN ('high', 'medium'))
);
CREATE TABLE IF NOT EXISTS skills (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS skill_aliases (
    alias TEXT PRIMARY KEY COLLATE NOCASE,
    skill_id INTEGER NOT NULL REFERENCES skills(id)
);
CREATE TABLE IF NOT EXISTS vacancy_skills (
    message_id INTEGER NOT NULL REFERENCES vacancies(message_id),
    skill_id INTEGER NOT NULL REFERENCES skills(id),
    matched_alias TEXT NOT NULL,
    PRIMARY KEY(message_id, skill_id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS vacancy_tags (
    message_id INTEGER NOT NULL REFERENCES vacancies(message_id),
    tag TEXT NOT NULL,
    PRIMARY KEY(message_id, tag)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS contacts (
    id INTEGER PRIMARY KEY,
    message_id INTEGER NOT NULL REFERENCES vacancies(message_id),
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    normalized_value TEXT NOT NULL,
    context TEXT,
    priority INTEGER NOT NULL,
    UNIQUE(message_id, kind, normalized_value)
);
CREATE VIEW IF NOT EXISTS vacancy_search AS
SELECT v.message_id, m.posted_at, datetime(m.posted_at, 'unixepoch') AS posted_utc,
       m.post_url, s.handle AS channel_handle, s.title AS channel_title,
       v.role_title, v.role_family, v.employer, v.seniority,
       v.work_format, v.location, v.salary_raw, v.salary_min,
       v.salary_max, v.salary_currency, v.salary_period,
       v.original_published_date, v.vacancy_published_date, v.date_source,
       v.classifier_score, v.confidence, m.body
FROM vacancies AS v
JOIN messages AS m ON m.id = v.message_id
JOIN sources AS s ON s.peer_id = m.source_id;
"""

INDEXES = """
CREATE INDEX IF NOT EXISTS idx_sources_handle ON sources(handle);
CREATE INDEX IF NOT EXISTS idx_messages_date ON messages(posted_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_messages_source_date ON messages(source_id, posted_at DESC);
CREATE INDEX IF NOT EXISTS idx_vacancies_role ON vacancies(role_family, seniority, work_format, message_id);
CREATE INDEX IF NOT EXISTS idx_vacancies_salary ON vacancies(salary_currency, salary_period, salary_min);
CREATE INDEX IF NOT EXISTS idx_vacancies_published_date ON vacancies(vacancy_published_date DESC, message_id DESC);
CREATE INDEX IF NOT EXISTS idx_skills_name ON skills(name);
CREATE INDEX IF NOT EXISTS idx_vacancy_skills_skill ON vacancy_skills(skill_id, message_id);
CREATE INDEX IF NOT EXISTS idx_vacancy_tags_tag ON vacancy_tags(tag, message_id);
CREATE INDEX IF NOT EXISTS idx_contacts_message_priority ON contacts(message_id, priority DESC);
CREATE INDEX IF NOT EXISTS idx_contacts_kind_value ON contacts(kind, normalized_value, message_id);
"""


def initialize(conn: sqlite3.Connection) -> dict[str, int]:
    conn.executescript(SCHEMA)
    for name, aliases in SKILL_ALIASES.items():
        conn.execute("INSERT OR IGNORE INTO skills(name) VALUES (?)", (name,))
        skill_id = conn.execute("SELECT id FROM skills WHERE name = ?", (name,)).fetchone()[0]
        conn.executemany("INSERT OR IGNORE INTO skill_aliases(alias, skill_id) VALUES (?, ?)", ((a, skill_id) for a in aliases))
    conn.commit()
    return dict(conn.execute("SELECT name, id FROM skills"))


def import_source(conn: sqlite3.Connection, source: Source, skill_ids: dict[str, int], next_id: int) -> tuple[int, int, int, int]:
    stat = source.path.stat()
    old = conn.execute("SELECT file_size, file_mtime_ns, imported_messages FROM sources WHERE peer_id = ?", (source.peer_id,)).fetchone()
    if old is not None and old[2] is not None:
        if old[0] != stat.st_size or old[1] != stat.st_mtime_ns:
            raise RuntimeError(f"Previously imported source changed; refusing a stale mix: {source.path}")
        return next_id, 0, 0, 0

    with source.path.open("r", encoding="utf-8-sig") as file:
        archive = json.load(file)
    if not isinstance(archive, dict) or not isinstance(archive.get("messages"), list):
        raise ValueError(f"Unexpected export format: {source.path}")

    if str(archive.get("id")) != str(source.peer_id):
        raise ValueError("Source peer does not match channel data")
    message_rows: list[tuple] = []
    vacancy_rows: list[tuple] = []
    skill_rows: list[tuple] = []
    tag_rows: list[tuple] = []
    contact_rows: list[tuple] = []
    seen_telegram_ids: set[int] = set()
    vacancy_count = 0
    contact_count = 0

    for item in archive["messages"]:
        if not isinstance(item, dict) or "id" not in item:
            continue
        telegram_id = int(item["id"])
        if telegram_id in seen_telegram_ids:
            continue
        seen_telegram_ids.add(telegram_id)
        next_id += 1
        body = item.get("text") or ""
        if not isinstance(body, str):
            body = json.dumps(body, ensure_ascii=False)
        posted_at = item.get("date")
        posted_at = int(posted_at) if isinstance(posted_at, (int, float)) else None
        post_url = f"https://t.me/{source.handle}/{telegram_id}" if source.handle else None
        message_rows.append((next_id, source.peer_id, telegram_id, posted_at, body, item.get("file"), post_url))

        result = classify_post(body)
        if result is None:
            continue
        vacancy_count += 1
        score, confidence = result
        vacancy_rows.append(build_vacancy_row(next_id, body, posted_at, score, confidence))
        for name, alias in extract_skills(body).items():
            skill_rows.append((next_id, skill_ids[name], alias))
        for tag in extract_tags(body):
            tag_rows.append((next_id, tag))
        for kind, value, norm, context, priority in extract_contacts(body, source.handle):
            contact_rows.append((next_id, kind, value, norm, context, priority))
            contact_count += 1

    # One transaction per export: a crash cannot leave a half-imported channel.
    with conn:
        conn.execute(
            """INSERT OR REPLACE INTO sources
               (peer_id,handle,title,category,source_url,export_path,batch,file_size,file_mtime_ns,imported_messages,imported_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,datetime('now'))""",
            (source.peer_id, source.handle, source.title, source.category,
             f"https://t.me/{source.handle}" if source.handle else None,
             str(source.path), source.batch, stat.st_size, stat.st_mtime_ns, len(message_rows)),
        )
        conn.executemany("INSERT INTO messages VALUES (?,?,?,?,?,?,?)", message_rows)
        conn.executemany("INSERT INTO vacancies VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", vacancy_rows)
        conn.executemany("INSERT INTO vacancy_skills VALUES (?,?,?)", skill_rows)
        conn.executemany("INSERT INTO vacancy_tags VALUES (?,?)", tag_rows)
        conn.executemany("INSERT INTO contacts(message_id,kind,value,normalized_value,context,priority) VALUES (?,?,?,?,?,?)", contact_rows)
    return next_id, len(message_rows), vacancy_count, contact_count


def backfill_unclassified(conn: sqlite3.Connection, skill_ids: dict[str, int]) -> None:
    """Apply newer classifier rules to preserved posts from an older partial build."""
    print("Rechecking previously unclassified messages with updated rules...", flush=True)
    cursor_id = 0
    scanned = added = 0
    while True:
        rows = conn.execute(
            """SELECT m.id, m.body, m.posted_at, s.handle
               FROM messages AS m
               JOIN sources AS s ON s.peer_id = m.source_id
               LEFT JOIN vacancies AS v ON v.message_id = m.id
               WHERE m.id > ? AND v.message_id IS NULL
               ORDER BY m.id LIMIT 2000""",
            (cursor_id,),
        ).fetchall()
        if not rows:
            break
        vacancy_rows: list[tuple] = []
        skill_rows: list[tuple] = []
        tag_rows: list[tuple] = []
        contact_rows: list[tuple] = []
        for message_id, body, posted_at, handle in rows:
            result = classify_post(body)
            if result is None:
                continue
            score, confidence = result
            vacancy_rows.append(build_vacancy_row(message_id, body, posted_at, score, confidence))
            for name, alias in extract_skills(body).items():
                skill_rows.append((message_id, skill_ids[name], alias))
            for tag in extract_tags(body):
                tag_rows.append((message_id, tag))
            for kind, value, norm, context, priority in extract_contacts(body, handle):
                contact_rows.append((message_id, kind, value, norm, context, priority))
        with conn:
            conn.executemany("INSERT INTO vacancies VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", vacancy_rows)
            conn.executemany("INSERT INTO vacancy_skills VALUES (?,?,?)", skill_rows)
            conn.executemany("INSERT INTO vacancy_tags VALUES (?,?)", tag_rows)
            conn.executemany("INSERT INTO contacts(message_id,kind,value,normalized_value,context,priority) VALUES (?,?,?,?,?,?)", contact_rows)
        scanned += len(rows)
        added += len(vacancy_rows)
        cursor_id = rows[-1][0]
        if scanned % 100000 < len(rows):
            print(f"Backfill: checked {scanned:,} non-vacancy posts; added {added:,} vacancies", flush=True)
    print(f"Backfill complete: checked {scanned:,}; added {added:,} vacancies", flush=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--legacy", type=Path, default=DEFAULT_LEGACY)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--legacy-only", action="store_true", help="Use only the verified local channels, in a separate database")
    parser.add_argument("--limit-sources", type=int, help="For a small smoke test; never marks the database complete")
    args = parser.parse_args(argv)
    if args.legacy_only:
        args.manifest = None
    elif not args.manifest.is_file():
        parser.error("No batch manifest. Use --legacy-only to index the separate local sample.")
    if args.output is None:
        args.output = DEFAULT_DB.with_name("job_vacancies_legacy.sqlite") if args.legacy_only else DEFAULT_DB
    sources = discover_sources(args.manifest, args.legacy)
    if not sources:
        parser.error("No channel exports found")
    if args.limit_sources is not None:
        if args.limit_sources <= 0:
            parser.error("--limit-sources must be positive")
        sources = sources[:args.limit_sources]
    args.output.parent.mkdir(parents=True, exist_ok=True)
    print(f"Sources: {len(sources)} verified channels; output: {args.output}", flush=True)

    conn = sqlite3.connect(args.output)
    try:
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA journal_mode=DELETE")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA cache_size=-65536")
        conn.execute("PRAGMA temp_store=MEMORY")
        conn.execute("PRAGMA busy_timeout=30000")
        skill_ids = initialize(conn)
        scope = "legacy-only" if args.legacy_only else "batch"
        prior_scope = conn.execute("SELECT value FROM metadata WHERE key='scope'").fetchone()
        if prior_scope and prior_scope[0] != scope:
            raise RuntimeError("Incompatible data scope. Choose a separate output file.")
        conn.execute("INSERT OR REPLACE INTO metadata(key,value) VALUES ('scope',?)", (scope,))
        prior_version_row = conn.execute("SELECT value FROM metadata WHERE key='classifier_version'").fetchone()
        prior_version = prior_version_row[0] if prior_version_row else None
        prior_complete_row = conn.execute("SELECT value FROM metadata WHERE key='build_complete'").fetchone()
        prior_complete = prior_complete_row[0] if prior_complete_row else None
        prior_sources = conn.execute("SELECT COUNT(*) FROM sources WHERE imported_messages IS NOT NULL").fetchone()[0]
        conn.execute("INSERT OR REPLACE INTO metadata(key,value) VALUES ('build_complete','0')")
        conn.commit()
        next_id = conn.execute("SELECT COALESCE(MAX(id),0) FROM messages").fetchone()[0]
        new_messages = new_vacancies = new_contacts = new_sources = 0
        start = time.monotonic()
        for i, source in enumerate(sources, 1):
            next_id, m, v, c = import_source(conn, source, skill_ids, next_id)
            if m or v or c:
                new_sources += 1
                new_messages += m
                new_vacancies += v
                new_contacts += c
            if i % 10 == 0 or i == len(sources):
                print(f"{i}/{len(sources)} sources | +{new_messages:,} messages | +{new_vacancies:,} vacancies | +{new_contacts:,} contacts | {time.monotonic()-start:.0f}s", flush=True)

        if prior_sources and prior_version != "2":
            backfill_unclassified(conn, skill_ids)
        print("Building SQL indexes and full-text index...", flush=True)
        conn.executescript(INDEXES)
        conn.execute("CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(body, content='messages', content_rowid='id', tokenize='unicode61 remove_diacritics 2')")
        if new_sources or prior_complete != "1":
            conn.execute("INSERT INTO messages_fts(messages_fts) VALUES ('rebuild')")
        conn.execute("ANALYZE")
        if args.limit_sources is None:
            conn.execute("INSERT OR REPLACE INTO metadata(key,value) VALUES ('build_complete','1')")
        conn.execute("INSERT OR REPLACE INTO metadata(key,value) VALUES ('built_at_utc',datetime('now'))")
        conn.execute("INSERT OR REPLACE INTO metadata(key,value) VALUES ('classifier_version','2')")
        conn.commit()
        check = conn.execute("PRAGMA quick_check").fetchone()[0]
        if check != "ok":
            raise RuntimeError(f"SQLite quick_check failed: {check}")
        totals = {
            "sources": conn.execute("SELECT COUNT(*) FROM sources WHERE imported_messages IS NOT NULL").fetchone()[0],
            "messages": conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0],
            "vacancies": conn.execute("SELECT COUNT(*) FROM vacancies").fetchone()[0],
            "contacts": conn.execute("SELECT COUNT(*) FROM contacts").fetchone()[0],
            "skills": conn.execute("SELECT COUNT(*) FROM skills").fetchone()[0],
            "size_bytes": args.output.stat().st_size,
            "quick_check": check,
        }
        print(json.dumps(totals, ensure_ascii=False), flush=True)
        return 0
    finally:
        conn.close()


if __name__ == "__main__":
    sys.exit(main())
