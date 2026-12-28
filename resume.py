"""Local, best-effort English resume extraction. Never send documents to third parties."""

import io
import re
import zipfile
from datetime import date
from pathlib import Path
from xml.etree import ElementTree

LIMIT = 4 * 1024 * 1024


def read_docx(data):
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        if (
            len(z.infolist()) > 2500
            or sum(i.file_size for i in z.infolist()) > 40 * 1024**2
        ):
            raise ValueError("Document is too large after decompression.")
        pages = []
        for file in sorted(z.namelist()):
            if not re.fullmatch(r"word/(?:document|header\d+|footer\d+)\.xml", file):
                continue
            xml = z.read(file)
            if b"<!DOCTYPE" in xml.upper() or b"<!ENTITY" in xml.upper():
                raise ValueError("Unsupported Word document.")
            root = ElementTree.fromstring(xml)
            texts = []
            for p in root.findall(".//{*}p"):
                texts.append(
                    "".join(
                        (t.text or "")
                        if t.tag.endswith("}t")
                        else " "
                        if t.tag.endswith(("}tab", "}br"))
                        else ""
                        for t in p.iter()
                    )
                )
            pages.append("\n".join(texts))
        if "word/document.xml" not in z.namelist():
            raise ValueError("Invalid Word document.")
        return "\n".join(pages[::-1])


# PDFium is not thread-safe within a function instance.
import threading

import pypdfium2 as pdfium

PDF_LOCK = threading.Lock()


def read_pdf(data, allow_ocr):
    with PDF_LOCK, pdfium.PdfDocument(data) as doc:
        chunks = []
        for i in range(min(len(doc), 15)):
            page = doc[i]
            try:
                layer = page.get_textpage()
                chunks.append(layer.get_text_bounded()[:120000])
                layer.close()
            finally:
                page.close()
        text = "\n".join(chunks).replace("\x00", "")
        if not allow_ocr or len(text.strip()) > 60:
            return text, False
        from tesserocr import PyTessBaseAPI

        pages = []
        with PyTessBaseAPI(
            path=str(Path(__file__).parent / "tessdata"), lang="eng"
        ) as ocr:
            for i in range(min(len(doc), 3)):
                page = doc[i]
                try:
                    scale = 2000 / max(1, *page.get_size())
                    bitmap = page.render(scale=scale, grayscale=True)
                    try:
                        ocr.SetImage(bitmap.to_pil())
                        pages.append(ocr.GetUTF8Text())
                    finally:
                        bitmap.close()
                finally:
                    page.close()
        return "\n".join(pages) or text, True


def read_file(filename, data, allow_ocr=True):
    if not data or len(data) > LIMIT:
        raise ValueError("Choose a non-empty file up to 4 MB.")
    suffix = Path(filename).suffix.lower()
    if suffix == ".docx":
        return read_docx(data), False
    if suffix == ".txt":
        if b"\0" in data:
            raise ValueError("Use a UTF-8 text file.")
        return data.decode("utf-8-sig"), False
    if suffix != ".pdf" or not data.startswith(b"%PDF-"):
        raise ValueError("Please upload a PDF, DOCX or TXT resume.")
    return read_pdf(data, allow_ocr)


LABELS = {
    "name": r"(?:(?:candidate|full|applicant)[ ’\'s]*)?name",
    "phone": r"(?:mobile|phone|contact|cell|telephone|tel)(?: number| no\.?)?",
    "email": r"e-?mail(?: address| id)?",
    "location": r"(?:current |present |residential )?(?:location|city|address)|based in",
    "education": r"(?:highest |academic |educational )?(?:qualification[s]?|education|degree)",
    "experience": r"(?:total |overall |relevant )?(?:work |professional )?experience|years of experience",
    "company": r"(?:current |present |last )?(?:company|employer|organization)(?: name)?",
    "previous": r"(?:prior|previous|past) (?:companies|employers|company|employer)",
    "designation": r"(?:current |present )?(?:designation|job title|title|position|role)",
    "skills": r"(?:(?:technical|key|core|professional) )?(?:skills?|competencies|tech stack)",
    "currentCtc": r"(?:current|present|last drawn|annual) (?:ctc|salary|compensation|package)|ctc",
    "expectedCtc": r"(?:expected|desired) (?:ctc|salary|compensation|package)",
    "notice": r"notice(?: period)?|availability|available to join",
    "position": r"(?:job |position |role )?applied (?:for|position|role)|desired (?:job|role|position)|applying for",
    "linkedin": r"linkedin(?: profile| url)?",
}
ROLE = re.compile(
    r"\b(engineer|manager|developer|designer|architect|lead|executive|specialist|scientist|analyst|consultant|associate|coordinator|accountant|director|intern|recruiter|administrator|officer|assistant|writer|technician|marketer|representative|salesperson|teacher|nurse|strategist)\b",
    re.I,
)
DEGREE = re.compile(
    r"\b(?:B\.?\s?(?:Tech|Sc|Eng|E|A|Com|CA|BA|Des|Ed|S|FA)|M\.?\s?(?:Tech|Sc|Eng|S|A|Com|CA|BA|Des|Ed)|Ph\.?D|Bachelors?|Masters?|Diploma|Doctorate|MBBS)\b",
    re.I,
)
MONTH = r"(?:(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*[ ,.-]+|(?:0?[1-9]|1[0-2])[/.-])?"
PERIOD = re.compile(
    r"("
    + MONTH
    + r"(?:19|20)\d\d)\s*(?:[-–—]|to)\s*("
    + MONTH
    + r"(?:19|20)\d\d|present|current|now|ongoing)\b",
    re.I,
)
SKILLS = "Python|SQL|JavaScript|TypeScript|Java|C++|C#|Go|React|React.js|Node.js|Next.js|Vue|Angular|HTML|CSS|PostgreSQL|MySQL|MongoDB|Redis|Django|FastAPI|Spring Boot|Git|Figma|Sketch|Photoshop|Illustrator|InDesign|Canva|Prototyping|Wireframing|User research|Salesforce|HubSpot|Sales|Recruitment|CRM|Excel|Power BI|Tableau|SAP|SEO|Google Analytics|AWS|Azure|GCP|Docker|Kubernetes|Linux|Agile|Scrum|Machine learning|Data analysis|Project management|Communication".split(
    "|"
)


def date_month(value):
    year = re.search(r"(?:19|20)\d\d", value)
    if not year:
        return date.today().year * 12 + date.today().month
    first = value[: year.start()].strip(" ,.-/")
    month = (
        int(first)
        if first.isdigit()
        else (
            "jan feb mar apr may jun jul aug sep oct nov dec".split().index(
                first[:3].lower()
            )
            + 1
            if first
            else 1
        )
    )
    return int(year.group()) * 12 + month


def parse(text):
    text = text[:120000].replace("\u00a0", " ").replace("\u200b", "")
    lines = [
        re.sub(r"\s+", " ", s).strip(" \t•|·")[:1000]
        for s in text.splitlines()
        if s.strip()
    ][:1200]
    text = "\n".join(lines)
    found = {}

    def put(key, value):
        value = value.strip(" :,;·•|–-()\t")
        if value and key not in found:
            found[key] = value[:1000]

    heads = re.compile(
        r"^(?:"
        + "|".join(LABELS.values())
        + r"|application details|summary|profile|projects?|interests?|languages?|employment(?: history)?|certifications?|achievements?|objective|responsibilities|references)\s*[:\-]?$",
        re.I,
    )
    for key, pattern in LABELS.items():
        for i, line in enumerate(lines):
            match = re.search(
                r"(?:^|\|\s*)(?:" + pattern + r")\s*(?:[:=–-]\s*|$)([^|]*)", line, re.I
            )
            if match:
                val = re.split(
                    r"\s+(?:" + "|".join(LABELS.values()) + r")\s*:",
                    match[1],
                    maxsplit=1,
                    flags=re.I,
                )[0]
                if not val and key not in [
                    "experience",
                    "designation",
                    "company",
                    "previous",
                    "position",
                ]:
                    vals = []
                    for s in lines[i + 1 : i + (7 if key == "skills" else 2)]:
                        if (
                            heads.fullmatch(s)
                            or len(s) > 180
                            or PERIOD.search(s)
                            or ":" in s
                        ):
                            break
                        vals.append(s)
                    val = ", ".join(vals)
                if (
                    key == "education"
                    and val
                    and not DEGREE.search(val)
                    and not match[1]
                    and i + 2 < len(lines)
                    and DEGREE.search(lines[i + 2])
                ):
                    val = lines[i + 2] + ", " + val
                if val:
                    put(key, val)
                if key in found:
                    break
    email = re.search(r"[\w.%+-]+@[\w.-]+\.[a-zA-Z]{2,}", text)
    if email:
        found["email"] = email[0]
    contact = re.search(
        r"(?:https?://)?(?:www\.)?linkedin\.com/in/[\w%-]+/?", text, re.I
    )
    if contact:
        found["linkedin"] = contact[0]
    for line in lines:
        for phone in re.finditer(r"(?<!\d)\+?\(?\d[\d .()\-]{7,22}\d(?!\d)", line):
            if 9 <= len(re.sub(r"\D", "", phone[0])) <= 15:
                put("phone", phone[0])
                break
    for s in lines[:12]:
        name = re.split(r"\s*[|•·]\s*|\s+[-–—,]\s+", s)[0]
        name = re.sub(r"^(?:mr|mrs|ms|dr)\.?\s+", "", name, flags=re.I)
        if (
            2 <= len(name.split()) <= 5
            and len(name) <= 65
            and name[0].isalpha()
            and all(c.isalpha() or c in ".-'’ " for c in name)
            and not ROLE.search(name)
            and not heads.match(name)
            and not re.search(
                r"\b(resume|curriculum|vitae|personal|contact|details|experience|skills|summary|objective|information|profile|india|education|about|address|portfolio|work|engineering|technical|professional|software|certified|university)\b",
                name,
                re.I,
            )
        ):
            put("name", name.title() if name.isupper() else name)
            break
    for s in lines:
        if DEGREE.search(s) and len(s) < 170 and not re.match(r"^[A-Z]\. [A-Z]", s):
            put("education", s)
        exp = re.search(
            r"\b(\d{1,2}(?:\.\d+)?\+?\s*(?:years?|yrs?)\b(?: (?:and )?\d{1,2} months?)?)",
            s,
            re.I,
        )
        if exp and not re.search("old|age|notice|bond", s, re.I):
            put("experience", exp[1])
        if re.search(r"\bimmediate(?:ly| joiner)?\b", s, re.I):
            put("notice", "Immediate")
        if re.search(r"notice period", s, re.I):
            notice = re.search(r"\d+\s*(?:days?|months?|weeks?)", s, re.I)
            if notice:
                put("notice", notice[0])
    if not found.get("location"):
        for s in lines[:16]:
            city = re.search(
                r"\b(?:Mumbai|Bengaluru|Bangalore|(?:New )?Delhi|Noida|Pune|Hyderabad|Chennai|Gurugram|Gurgaon|Kolkata|Ahmedabad|Jaipur|Chandigarh|Lucknow|Kochi|Indore|Navi Mumbai|Surat|Nagpur|London|New York|Dubai|San Francisco|Austin|Toronto|Seattle|Boston|Chicago|Los Angeles|Singapore|Berlin|Sydney|Paris)\b(?:,\s*[A-Za-z ]{2,18})?",
                s,
                re.I,
            )
            if city:
                put("location", city[0])
            elif len(s) < 45 and re.fullmatch(
                r"[A-Z][A-Za-z .-]+, (?:[A-Z]{2}|[A-Z][a-z]+)(?: \d+)?", s
            ):
                put("location", s)
    if "skills" not in found:
        put(
            "skills",
            ", ".join(
                sk
                for sk in SKILLS
                if re.search(r"(?<![\w.])" + re.escape(sk) + r"(?![\w.])", text, re.I)
            ),
        )
    months, companies = set(), []
    in_jobs = False
    for i, s in enumerate(lines):
        if re.match(
            r"^(?:work |professional |employment |career )?(experience|history|employment)\b",
            s,
            re.I,
        ):
            in_jobs = True
        elif heads.fullmatch(s):
            in_jobs = False
        period = PERIOD.search(s)
        if (
            period
            and (in_jobs or any(ROLE.search(t) for t in lines[max(0, i - 2) : i + 1]))
            and not DEGREE.search(s)
        ):
            start, end = map(date_month, period.groups())
            if start >= 1960 * 12 and start < end <= date_month("now") + 12:
                months.update(range(start, end))
        if (
            len(s) > 150
            or not ROLE.search(s)
            or re.search(
                r"\b(with|years?|seeking|worked|looking|responsible|applying|applied)\b|[:@]",
                s,
                re.I,
            )
        ):
            continue
        parts = re.split(
            r"\s*(?:\||•|·|,|—|–)\s*|\s+(?:at|@|-)\s+", PERIOD.sub("", s), flags=re.I
        )
        for j, p in enumerate(parts):
            if len(p) > 85 or not ROLE.search(p):
                continue
            put("designation", p)
            other = parts[1 if j == 0 else 0].strip() if len(parts) > 1 else ""
            if not other and in_jobs and i + 1 < len(lines):
                other = PERIOD.sub("", lines[i + 1]).strip(" |-,")
            if (
                other
                and len(other) < 75
                and not heads.fullmatch(other)
                and not ROLE.search(other)
                and not re.search(r"[@:/]", other)
                and other != found.get("location")
                and other not in companies
            ):
                companies.append(other)
    if companies:
        put("company", companies[0])
        put("previous", ", ".join(c for c in companies if c != found["company"]))
    if months:
        years, extra = divmod(len(months), 12)
        put(
            "experience",
            " ".join(
                f"{n} {unit}{'s' if n != 1 else ''}"
                for n, unit in [(years, "year"), (extra, "month")]
                if n
            ),
        )
    return found