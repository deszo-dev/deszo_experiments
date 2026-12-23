"""Extract resume-like Telegram posts into one Markdown file per resume.

The Telegram exports in this workspace can be hundreds of megabytes and store
all messages in one JSON array.  This script parses that array incrementally so
the largest chat never has to be loaded into memory in full.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime
import hashlib
import json
from pathlib import Path
import re
import sys
import unicodedata
from typing import Any, Iterator


if __package__:
    from . import job_paths
else:
    import job_paths

_exclusions = job_paths.DATA / "datasets" / "resume_exclusions.json"
EXCLUDED_CHAT_IDS = set(json.loads(_exclusions.read_text(encoding="utf-8"))) if _exclusions.is_file() else set()

# A cheap substring gate avoids running two dozen regular expressions over
# ordinary chat messages that cannot possibly be candidate profiles.
CANDIDATE_HINTS = (
    "#резюм",
    "#resume",
    "#peзюм",
    "#cv",
    "#ищу",
    "#opentowork",
    "#open_to_work",
    "#jobseeker",
    "#seekingjob",
    "ищу работу",
    "ищу позицию",
    "ищу вакансию",
    "ищет работу",
    "в поиске работы",
    "нахожусь в поиске",
    "рассматриваю предложения",
    "рассматриваю вакансии",
    "открыт к предложениям",
    "открыта к предложениям",
    "looking for a job",
    "looking for a role",
    "looking for a position",
    "open to work",
    "curriculum vitae",
    "резюме",
    "resume",
    "формат работы",
    "work format",
    "ожидания по зарплате",
    "зарплатные ожидания",
    "salary expectation",
    "обо мне:",
    "about me:",
    "занятость:",
    "employment:",
    "опыт работы:",
    "experience:",
)

STRONG_RESUME_TAG_RE = re.compile(
    r"(?iu)(?<!\w)#(?:резюм[её]|resume|[рp][еe]зюм[её])\b"
)
CV_TAG_RE = re.compile(r"(?iu)(?<!\w)#cv\b")
JOBSEEKER_TAG_RE = re.compile(
    r"(?iu)(?<!\w)#(?:"
    r"ищу(?:_?работу)?|ищуработу|ищу_работу|"
    r"opentowork|open_to_work|jobseeker|seekingjob"
    r")\b"
)
SEEKING_RE = re.compile(
    r"(?iu)\b(?:"
    r"ищу\s+(?:новую\s+)?(?:работу|позицию|вакансию|проект)|"
    r"ищет\s+(?:новую\s+)?работу|"
    r"нахожусь\s+в\s+поиске\s+(?:новой\s+)?(?:работы|позиции|вакансии|проекта)|"
    r"в\s+поиске\s+(?:новой\s+)?работы|"
    r"рассматриваю\s+(?:новые\s+)?(?:предложения|вакансии|позиции)|"
    r"открыт(?:а)?\s+к\s+(?:новым\s+)?(?:предложениям|вакансиям|работе)|"
    r"looking\s+for\s+(?:a\s+)?(?:job|role|position)|"
    r"seeking\s+(?:a\s+)?(?:job|role|position)|"
    r"open\s+to\s+(?:work|opportunities)"
    r")\b"
)
RESUME_HEADING_RE = re.compile(
    r"(?imu)^\s*(?:📄\s*)?(?:резюме|resume|curriculum\s+vitae)\s*(?::|$)"
)
VACANCY_TAG_RE = re.compile(
    r"(?imu)(?:"
    r"(?<!\w)#(?:вакансия|vacancy|hiring)\b|"
    r"^\s*вакансия\b|"
    r"^\s*(?:вакансия|компания|company|заказчик|работодатель|"
    r"зп\s+вилка|зарплатная\s+вилка|salary\s+range)\s*:"
    r")"
)
EMPLOYER_RE = re.compile(
    r"(?imu)(?:"
    r"^\s*(?:вакансия|company|заказчик|работодатель)\s*:|^\s*компания\b|"
    r"\b(?:"
    r"мы\s+ищем|ищем\b|"
    r"ищем\s+(?:разработчика|программиста|специалиста|инженера|"
    r"аналитика|менеджера|дизайнера|сотрудника|кандидата)|"
    r"(?:компания|команда|агентство|агенство).{0,80}(?:ищет|в\s+поисках)|"
    r"представляю\s+рекрут|(?:находимся|находится)\s+в\s+поиске|"
    r"ищу\s+(?!работу\b|позицию\b|вакансию\b|проект\b).{0,40}(?:"
    r"разработчика|программиста|специалиста|инженера|аналитика|менеджера|"
    r"дизайнера|сотрудника|кандидата)|"
    r"требу(?:ется|ются)|открыта\s+вакансия|новая\s+вакансия|"
    r"требуемые\s+навыки|описание\s+вакансии|"
    r"о\s+компании(?:\s+и\s+команде)?\s*:|вам\s+предстоит|"
    r"приглашает\s+к\s+сотрудничеству|hiring\s*:|we[’']?re\s+hiring|"
    r"looking\s+for\s+(?:a\s+)?[A-ZА-Я]|"
    r"кто\s+мы\b|что\s+предстоит\s+делать|"
    r"требования\s*:|обязанности\s*:|"
    r"что\s+(?:мы\s+)?предлагаем|откликнуться\s+на\s+вакансию|"
    r"we(?:'re|\s+are)?\s+hiring|we\s+are\s+looking\s+for|"
    r"requirements\s*:|responsibilities\s*:|job\s+description\s*:"
    r"))"
)
META_RESUME_RE = re.compile(
    r"(?iu)\b(?:"
    r"разбор\s+резюме|провер(?:ю|ка|ить)\s+резюме|"
    r"состав(?:лю|ить|ление)\s+резюме|как\s+(?:составить|написать)\s+резюме|"
    r"помогу\s+(?:с\s+)?резюме|присылайте\s+резюме|отправляйте\s+резюме|"
    r"жду\s+(?:ваше\s+)?резюме|resume\s+(?:review|tips|service)"
    r"|#?резюме\s+присылайте|(?:resume|cv)\s+(?:to|at)\s+[\w.+-]+@"
    r")\b"
)
TAG_SUBSCRIPTION_RE = re.compile(
    r"(?iu)\b(?:подписка|подписаться)\s+на\s+#(?:вакансия|резюме|resume)\b"
)
CHAT_META_RE = re.compile(
    r"(?isu)(?:"
    r"\bтеги\s*:.*?#вакансия.*?#резюме|"
    r"(?:дополнительный\s+)?чат.{0,140}(?:вакансии\s+и\s+резюме|"
    r"для\s+поиска\s+работы\s+и\s+кандидатов)"
    r")"
)
FIRST_PERSON_RE = re.compile(
    r"(?iu)\b(?:я|мне|мой|моя|мои|готов|готова|работал|работала|"
    r"занимался|занималась|i\s+am|i'm|my|i\s+have|i've)\b"
)
NEGATED_SEEKING_RE = re.compile(
    r"(?iu)\b(?:не\s+ищу\s+работу|not\s+looking\s+for\s+(?:a\s+)?job)\b"
)
CONTACT_VALUE_RE = re.compile(
    r"(?iu)(?:"
    r"@[A-Za-z0-9_]{4,}|(?:^|\s)[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}|"
    r"https?://(?:www\.)?(?:github\.com|linkedin\.com|hh\.ru/resume|"
    r"career\.habr\.com|behance\.net|dribbble\.com)/"
    r")"
)
EXPERIENCE_VALUE_RE = re.compile(
    r"(?iu)(?:"
    r"\bопыт(?:а|ом|\s+работы)?\b.{0,30}\d|"
    r"\b\d+(?:[.,]\d+)?\+?\s*(?:лет|года?|месяц(?:а|ев)?|years?|months?)\b"
    r")"
)
OWN_RESUME_RE = re.compile(
    r"(?iu)\b(?:мо[её]\s+резюме|прикрепляю\s+(?:сво[её]\s+)?резюме|"
    r"my\s+(?:resume|cv))"
)
AVAILABLE_PROFILE_RE = re.compile(
    r"(?iu)\b(?:"
    r"свобод(?:ен|на)\s+(?:разработчик|специалист|инженер)|"
    r"доступ(?:ен|на|ны)\s+(?:разработчик|специалист|инженер|\d+\s+человек)|"
    r"готов[аы]?\s+приступить\s+к\s+(?:работе|проекту)|"
    r"available\s+(?:developer|engineer|specialist)|available\s+for\s+(?:work|projects?)"
    r")\b"
)

FIELD_PATTERNS: dict[str, re.Pattern[str]] = {
    "position": re.compile(
        r"(?iu)\b(?:позиция|желаемая\s+должность|desired\s+role|position)\s*:"
    ),
    "work_format": re.compile(
        r"(?iu)\b(?:формат\s+работы|формат|location|work\s+format)\s*:"
    ),
    "employment": re.compile(
        r"(?iu)\b(?:занятость|тип\s+занятости|employment|availability)\s*:"
    ),
    "salary_expectations": re.compile(
        r"(?iu)\b(?:ожидания\s+по\s+зарплате|зарплатные\s+ожидания|"
        r"ожидаемая\s+зарплата|salary\s+expectations?|expected\s+salary)\s*:"
    ),
    "experience": re.compile(
        r"(?iu)\b(?:опыт\s+работы|коммерческий\s+опыт|опыт|experience)\s*:"
    ),
    "contacts": re.compile(
        r"(?iu)\b(?:контакты?|для\s+связи|telegram|телеграм|e-?mail|почта)\s*:"
    ),
    "about": re.compile(r"(?iu)\b(?:обо\s+мне|о\s+себе|about\s+me|summary)\s*:"),
    "skills": re.compile(
        r"(?iu)\b(?:ключевые\s+навыки|навыки|стек|технологии|skills|tech\s+stack)\s*:"
    ),
    "education": re.compile(r"(?iu)\b(?:образование|education)\s*:"),
    "languages": re.compile(r"(?iu)\b(?:языки|английский|languages|english)\s*:"),
    "portfolio": re.compile(r"(?iu)\b(?:портфолио|portfolio|github|linkedin)\s*:"),
}

REASON_PRIORITY = {
    "resume_tag": 0,
    "seeking_phrase": 1,
    "jobseeker_tag": 2,
    "resume_heading": 3,
    "cv_profile": 4,
    "candidate_fields": 5,
}


@dataclass(frozen=True)
class Occurrence:
    chat: str
    source_file: str
    message_id: str
    date: str
    reason: str


@dataclass
class ResumeRecord:
    text: str
    digest: str
    occurrences: list[Occurrence] = field(default_factory=list)

    @property
    def best_reason(self) -> str:
        return min(
            (item.reason for item in self.occurrences),
            key=lambda value: REASON_PRIORITY.get(value, 99),
        )


def iter_messages(path: Path, chunk_size: int = 1 << 20) -> Iterator[dict[str, Any]]:
    """Yield objects from a top-level ``messages`` JSON array incrementally."""

    decoder = json.JSONDecoder()
    buffer = ""
    position = 0
    eof = False
    started = False

    with path.open("r", encoding="utf-8-sig") as source:
        while True:
            if not eof and (not started or len(buffer) - position < chunk_size // 2):
                more = source.read(chunk_size)
                if more:
                    buffer = buffer[position:] + more
                    position = 0
                else:
                    eof = True

            if not started:
                match = re.search(r'"messages"\s*:\s*\[', buffer)
                if match is None:
                    if eof:
                        return
                    continue
                position = match.end()
                started = True

            while position < len(buffer) and buffer[position] in " \r\n\t,":
                position += 1

            if position < len(buffer) and buffer[position] == "]":
                return

            try:
                value, end = decoder.raw_decode(buffer, position)
            except json.JSONDecodeError:
                if eof:
                    raise ValueError(f"Invalid or truncated messages array in {path}")
                more = source.read(chunk_size)
                if more:
                    buffer = buffer[position:] + more
                    position = 0
                else:
                    eof = True
                continue

            position = end
            if isinstance(value, dict):
                yield value

            if position > chunk_size:
                buffer = buffer[position:]
                position = 0


def flatten_text(value: Any) -> str:
    """Support both tdl strings and Telegram Desktop text-entity arrays."""

    if isinstance(value, str):
        return value
    if not isinstance(value, list):
        return "" if value is None else str(value)

    parts: list[str] = []
    for item in value:
        if isinstance(item, str):
            parts.append(item)
        elif isinstance(item, dict):
            text = item.get("text", "")
            if isinstance(text, str):
                parts.append(text)
    return "".join(parts)


def clean_text(value: Any) -> str:
    text = flatten_text(value)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = text.replace("\x00", "")
    return text.strip()


def candidate_fields(text: str) -> set[str]:
    return {name for name, pattern in FIELD_PATTERNS.items() if pattern.search(text)}


def profile_evidence_score(text: str, fields: set[str]) -> int:
    """Count independent signs that a job-seeking phrase is an actual profile."""

    score = min(len(fields), 3)
    score += bool(CONTACT_VALUE_RE.search(text))
    score += bool(EXPERIENCE_VALUE_RE.search(text))
    score += bool(OWN_RESUME_RE.search(text))
    score += len(text) >= 180
    score += len(text) >= 500
    return score


def classify_resume(text: str) -> str | None:
    """Return a transparent match reason, or ``None`` for non-resumes."""

    if len(text) < 35:
        return None
    folded = text.casefold()
    if not any(hint in folded for hint in CANDIDATE_HINTS):
        return None

    fields = candidate_fields(text)
    strong_tag = bool(STRONG_RESUME_TAG_RE.search(text))
    seeking_match = SEEKING_RE.search(text)
    seeking = bool(seeking_match)
    jobseeker_tag = bool(JOBSEEKER_TAG_RE.search(text))
    resume_heading = bool(RESUME_HEADING_RE.search(text))
    cv_tag = bool(CV_TAG_RE.search(text))
    vacancy_tag = bool(VACANCY_TAG_RE.search(text))
    employer = bool(EMPLOYER_RE.search(text))
    meta = bool(META_RESUME_RE.search(text))

    if strong_tag:
        # A vacancy that happens to mention a resume is not a candidate profile.
        employer_override = bool(
            (seeking_match is not None and seeking_match.start() < 600)
            or (
                (match := FIELD_PATTERNS["salary_expectations"].search(text))
                is not None
                and match.start() < 1000
            )
            or (
                (match := FIELD_PATTERNS["about"].search(text)) is not None
                and match.start() < 1000
            )
            or (
                (match := FIELD_PATTERNS["portfolio"].search(text)) is not None
                and match.start() < 1000
            )
            or (
                (match := OWN_RESUME_RE.search(text)) is not None
                and match.start() < 1000
            )
            or AVAILABLE_PROFILE_RE.search(text)
        )
        short_profile = bool(
            employer_override
            or (
                CONTACT_VALUE_RE.search(text)
                and EXPERIENCE_VALUE_RE.search(text)
            )
        )
        if TAG_SUBSCRIPTION_RE.search(text) or CHAT_META_RE.search(text):
            return None
        if len(text) < 120 and not short_profile:
            return None
        if meta and vacancy_tag and not employer_override:
            return None
        if vacancy_tag and employer and not employer_override:
            return None
        if meta and len(fields) < 2 and not seeking:
            return None
        return "resume_tag"

    if seeking:
        substantive_profile = bool(
            fields
            or CONTACT_VALUE_RE.search(text)
            or EXPERIENCE_VALUE_RE.search(text)
            or OWN_RESUME_RE.search(text)
        )
        if (
            NEGATED_SEEKING_RE.search(text)
            or not substantive_profile
            or profile_evidence_score(text, fields) < 2
            or (
                seeking_match is not None
                and seeking_match.start() > 300
                and not fields
                and not CONTACT_VALUE_RE.search(text)
                and not OWN_RESUME_RE.search(text)
            )
        ):
            return None
        if meta or vacancy_tag or employer:
            return None
        return "seeking_phrase"

    if jobseeker_tag and len(fields) >= 2:
        candidate_evidence = (
            "salary_expectations" in fields
            and bool({"about", "contacts"} & fields)
            and len(fields) >= 3
        )
        if not employer and (not vacancy_tag or candidate_evidence):
            return "jobseeker_tag"

    if resume_heading and not (vacancy_tag or employer or meta) and len(fields) >= 2:
        return "resume_heading"

    required_profile_fields = {"experience", "contacts"}
    rich_profile = (
        required_profile_fields.issubset(fields)
        and ("salary_expectations" in fields or FIRST_PERSON_RE.search(text))
        and len(fields) >= 4
    )

    # In ML chats #CV normally means Computer Vision, so it is never enough by
    # itself.  It needs an otherwise resume-shaped profile.
    if cv_tag and rich_profile and not (vacancy_tag or employer):
        return "cv_profile"

    if rich_profile and len(fields) >= 5 and not (vacancy_tag or employer or meta):
        return "candidate_fields"

    return None


def normalized_digest(text: str) -> str:
    normalized = unicodedata.normalize("NFKC", text)
    normalized = normalized.replace("\u200b", "").replace("\ufeff", "")
    normalized = re.sub(r"\s+", " ", normalized).strip().casefold()
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def message_date(message: dict[str, Any]) -> str:
    value = message.get("date_unixtime", message.get("date", ""))
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(value, tz=UTC).isoformat()
        except (OverflowError, OSError, ValueError):
            return str(value)
    if isinstance(value, str) and value.isdigit() and len(value) >= 9:
        try:
            return datetime.fromtimestamp(int(value), tz=UTC).isoformat()
        except (OverflowError, OSError, ValueError):
            pass
    return str(value)


def message_id(message: dict[str, Any]) -> str:
    value = message.get("id", "unknown")
    return re.sub(r"[^0-9A-Za-z_-]+", "_", str(value)).strip("_") or "unknown"


def discover_json_files(input_root: Path) -> tuple[list[tuple[Path, Path]], list[str]]:
    sources: list[tuple[Path, Path]] = []
    excluded: list[str] = []
    for folder in sorted(
        (item for item in input_root.iterdir() if item.is_dir()),
        key=lambda item: item.name.casefold(),
    ):
        match = re.search(r"__(\d+)$", folder.name)
        chat_id = match.group(1) if match else ""
        if chat_id in EXCLUDED_CHAT_IDS:
            excluded.append(folder.name)
            continue
        for json_file in sorted(folder.glob("*.json"), key=lambda item: item.name.casefold()):
            sources.append((folder, json_file))
    return sources, excluded


def scan(
    input_root: Path,
) -> tuple[list[ResumeRecord], dict[str, Any]]:
    sources, excluded = discover_json_files(input_root)
    records_by_digest: dict[str, ResumeRecord] = {}
    global_counts: Counter[str] = Counter()
    reason_counts: Counter[str] = Counter()
    chat_counts: dict[str, Counter[str]] = defaultdict(Counter)

    for folder, source_file in sources:
        chat_counter = chat_counts[folder.name]
        for message in iter_messages(source_file):
            global_counts["messages_scanned"] += 1
            chat_counter["messages_scanned"] += 1

            text = clean_text(message.get("text", ""))
            if not text:
                global_counts["empty_messages"] += 1
                continue

            reason = classify_resume(text)
            if reason is None:
                continue

            global_counts["resume_postings"] += 1
            reason_counts[reason] += 1
            chat_counter["resume_postings"] += 1
            chat_counter[f"reason_{reason}"] += 1

            digest = normalized_digest(text)
            occurrence = Occurrence(
                chat=folder.name,
                source_file=source_file.name,
                message_id=message_id(message),
                date=message_date(message),
                reason=reason,
            )
            record = records_by_digest.get(digest)
            if record is None:
                records_by_digest[digest] = ResumeRecord(
                    text=text,
                    digest=digest,
                    occurrences=[occurrence],
                )
            else:
                record.occurrences.append(occurrence)

    records = list(records_by_digest.values())
    records.sort(
        key=lambda record: (
            record.occurrences[0].chat.casefold(),
            record.occurrences[0].message_id,
            record.digest,
        )
    )
    global_counts["unique_resumes"] = len(records)
    global_counts["duplicate_postings"] = (
        global_counts["resume_postings"] - global_counts["unique_resumes"]
    )

    report: dict[str, Any] = {
        "input_root": str(input_root.resolve()),
        "excluded_folders": excluded,
        "source_json_files": len(sources),
        **dict(global_counts),
        "matches_by_reason": dict(sorted(reason_counts.items())),
        "chats": {
            chat: dict(counts)
            for chat, counts in sorted(chat_counts.items(), key=lambda item: item[0].casefold())
        },
    }
    return records, report


def yaml_scalar(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    return json.dumps(str(value), ensure_ascii=False)


def markdown_for(record: ResumeRecord) -> str:
    first = record.occurrences[0]
    metadata = {
        "source_chat": first.chat,
        "source_file": first.source_file,
        "source_message_id": first.message_id,
        "source_date": first.date,
        "match_reason": record.best_reason,
        "duplicate_postings": len(record.occurrences) - 1,
        "content_sha256": record.digest,
    }
    frontmatter = ["---"]
    frontmatter.extend(f"{key}: {yaml_scalar(value)}" for key, value in metadata.items())
    frontmatter.extend(["---", "", record.text, ""])
    return "\n".join(frontmatter)


def write_output(
    records: list[ResumeRecord],
    report: dict[str, Any],
    output_root: Path,
) -> None:
    if output_root.exists() and any(output_root.iterdir()):
        raise FileExistsError(
            f"Output directory is not empty; refusing to overwrite it: {output_root}"
        )
    output_root.mkdir(parents=True, exist_ok=True)

    manifest_path = output_root / "_manifest.jsonl"
    with manifest_path.open("w", encoding="utf-8", newline="\n") as manifest:
        for index, record in enumerate(records, start=1):
            first = record.occurrences[0]
            chat_match = re.search(r"__(\d+)$", first.chat)
            chat_id = chat_match.group(1) if chat_match else "chat"
            filename = f"resume_{index:06d}__{chat_id}_{first.message_id}.md"
            (output_root / filename).write_text(markdown_for(record), encoding="utf-8", newline="\n")
            manifest_entry = {
                "file": filename,
                "content_sha256": record.digest,
                "sources": [item.__dict__ for item in record.occurrences],
            }
            manifest.write(json.dumps(manifest_entry, ensure_ascii=False) + "\n")

    final_report = {**report, "output_root": str(output_root.resolve()), "md_files": len(records)}
    (output_root / "_summary.json").write_text(
        json.dumps(final_report, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def run_self_test() -> None:
    examples = [
        (
            "#резюме #frontend\nПозиция: Frontend Developer\nОпыт: 4 года\n"
            "Контакты: @person\nОжидания по зарплате: 3000 USD",
            "resume_tag",
        ),
        (
            "#vacancy #cv #computer_vision\nWe are hiring a Computer Vision Engineer\n"
            "Requirements: Python and PyTorch",
            None,
        ),
        (
            "Я ищу работу AI-креатором. Более года создаю рекламные ролики. "
            "Портфолио: https://example.test\nКонтакты: @ai_creator",
            "seeking_phrase",
        ),
        ("Нет, я не ищу работу, я модерирую вакансии тут", None),
        ("Ищу работу Дейвом, чтобы наняли как Дейва", None),
        (
            "Мы ищем backend-разработчика. Обязанности: разработка API. "
            "Отправляйте резюме рекрутеру.",
            None,
        ),
        (
            "#ищу\nВакансия: Бизнес-аналитик\nКомпания: Example Corp\n"
            "Занятость: полная\nФормат работы: удаленно",
            None,
        ),
        (
            "Вакансия: AI Developer\nМы ищем инженера. Команда открыта к предложениям. "
            "Контакты: @recruiter",
            None,
        ),
        (
            "#вакансия #резюме\nФормат работы: офис\nЗанятость: полная\n"
            "Должность: Junior Frontend Developer\nРассматриваю вакансии. "
            "GitHub: https://example.test",
            "resume_tag",
        ),
        (
            "#резюме\nВакансия: Junior JavaScript Developer\nФормат работы: офис\n"
            "Занятость: полная\nОбо мне: https://hh.ru/resume/example\n"
            "Контакты: @candidate",
            "resume_tag",
        ),
        (
            "#вакансия #резюме\nКомпания: Example Corp\nМы ищем разработчика.\n"
            "Формат работы: удаленно\nКонтакты: @recruiter",
            None,
        ),
        (
            "#резюме #outstaff\nCompany: Example Vendor\nСвободен разработчик React.\n"
            "Формат работы: удаленно\nЗанятость: полная\nГотов приступить к проекту.",
            "resume_tag",
        ),
        (
            "JavaScript Jobs — чат для поиска работы и кандидатов.\n"
            "Теги: #вакансия, #резюме, #remote, #fulltime.\n"
            "В каждой вакансии указывайте вилку.",
            None,
        ),
        (
            "#вакансия #резюме\nИщу React-разработчика!\nФормат работы: офис.\n"
            "Вам предстоит разрабатывать интерфейсы.",
            None,
        ),
        (
            "Позиция: Backend Developer\nФормат работы: удалённо\nЗанятость: полная\n"
            "Ожидания по зарплате: 250000 ₽\nОпыт работы: 5 лет\n"
            "Контакты: @backend_person\nСтек: Python, PostgreSQL",
            "candidate_fields",
        ),
    ]
    for text, expected in examples:
        actual = classify_resume(text)
        if actual != expected:
            raise AssertionError(f"Expected {expected!r}, got {actual!r} for {text!r}")


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=job_paths.DATA / "tg_chats")
    parser.add_argument("--output", type=Path, default=job_paths.DATA / "generated" / "tg_resumes_md")
    parser.add_argument(
        "--write",
        action="store_true",
        help="Write Markdown files. Without this flag, only print the scan report.",
    )
    parser.add_argument("--self-test", action="store_true")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    run_self_test()
    if args.self_test:
        print("self-test: ok")
        return 0
    if not args.input.is_dir():
        raise NotADirectoryError(args.input)

    records, report = scan(args.input)
    if args.write:
        write_output(records, report, args.output)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
