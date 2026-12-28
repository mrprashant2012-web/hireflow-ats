"""Read-only Gmail search and selective MIME part retrieval."""

import base64
import quopri
import re
from datetime import datetime, time, timedelta
from email import policy
from email.parser import BytesHeaderParser
from email.utils import parseaddr
from pathlib import PurePosixPath
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from fastapi import HTTPException
from imapclient.response_parser import parse_fetch_response, parse_response

from access import digest, require
from resume import LIMIT

PAGE_SIZE = 25
MAX_WIRE_SIZE = 6 * 1024 * 1024
STALE = "This email or mailbox has changed. Fetch emails again."
META = "(UID X-GM-MSGID INTERNALDATE BODYSTRUCTURE BODY.PEEK[HEADER.FIELDS (FROM SUBJECT)])"


def date_window(start, end, zone):
    require(start <= end, "The end date must be on or after the start date.", 400)
    require(1970 < start.year and end.year < 9999, "Choose valid Gmail dates.", 400)
    try:
        tz = ZoneInfo(zone)
    except (ZoneInfoNotFoundError, ValueError):
        raise HTTPException(
            400, "Unknown time zone. Check your device settings."
        ) from None
    # Calendar midnights can be 23 or 25 hours apart across daylight saving changes.
    return tuple(
        int(datetime.combine(day, time.min, tz).timestamp())
        for day in (start, end + timedelta(days=1))
    )


def select_folder(box, folder):
    # inbox() has already opened INBOX read-only. Use Google's special-use
    # flag to find All Mail even if the account uses translated folder names.
    if folder == "all":
        status, rows = box.list()
        fields = parse_response(rows) if status == "OK" else ()
        for flags, _, name in zip(fields[::3], fields[1::3], fields[2::3]):
            if b"\\all" in [flag.lower() for flag in flags] and isinstance(name, bytes):
                if any(c in name for c in (b"\r", b"\n", b"\0")):
                    continue
                quoted = (
                    b'"' + name.replace(b"\\", b"\\\\").replace(b'"', b'\\"') + b'"'
                )
                if box.select(quoted, readonly=True)[0] == "OK":
                    break
        else:
            raise HTTPException(
                400,
                "All Mail is unavailable. Show All Mail in Gmail IMAP settings or choose Inbox.",
            )
    return int(box.response("UIDVALIDITY")[1][0])


def clean(value, limit):
    return re.sub(
        r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]+", " ", str(value or "")
    ).strip()[:limit]


def filename(node):
    disposition = next(
        (
            v
            for v in node[7:]
            if isinstance(v, tuple)
            and v
            and isinstance(v[0], bytes)
            and v[0].upper() in (b"INLINE", b"ATTACHMENT")
        ),
        None,
    )
    if disposition and disposition[0].upper() == b"INLINE":
        return ""
    # MIME filenames can be UTF-8, encoded words or RFC 2231 continuations.
    for params, key in [
        (disposition[1] if disposition and len(disposition) > 1 else None, b"filename"),
        (node[2], b"name"),
    ]:
        if not isinstance(params, tuple):
            continue
        fields = []
        for k, v in zip(params[::2], params[1::2]):
            if not (
                isinstance(k, bytes)
                and isinstance(v, bytes)
                and re.fullmatch(key + rb"(?:\*\d*)?\*?", k.lower())
            ):
                continue
            value = (
                v.replace(b"\r", b"")
                .replace(b"\n", b"")
                .replace(b"\\", b"\\\\")
                .replace(b'"', b'\\"')
            )
            fields.append(k.lower().replace(key, b"filename", 1) + b'="' + value + b'"')
        if fields:
            header = (
                b"Content-Disposition: attachment; " + b"; ".join(fields) + b"\r\n\r\n"
            )
            name = (
                BytesHeaderParser(policy=policy.default)
                .parsebytes(header)
                .get_filename()
            )
            if name:
                name = clean(PurePosixPath(name.replace("\\", "/")).name, 256)
                if len(name) <= 255 and re.search(r"\.(pdf|docx|txt)$", name, re.I):
                    return name
    return ""


def walk(node, path=""):
    # Count containers too, to match earlier receipts based on email.Message.walk.
    yield node, path or "1"
    if node.is_multipart:
        for i, child in enumerate(node[0], 1):
            yield from walk(child, (path + "." if path else "") + str(i))


def describe(uid, entry, validity, folder):
    header = next(v for k, v in entry.items() if k.startswith(b"BODY[HEADER.FIELDS"))
    mail = BytesHeaderParser(policy=policy.default).parsebytes(header)
    sender, address = parseaddr(str(mail.get("From", "")))
    sender, address = clean(sender, 100), clean(address, 254)
    gid = int(entry[b"X-GM-MSGID"])
    files = []
    for ordinal, (part, path) in enumerate(walk(entry[b"BODYSTRUCTURE"])):
        if part.is_multipart or part[0].upper() == b"MESSAGE":
            continue
        name = filename(part)
        if not name:
            continue
        size = int(part[6])
        encoding = part[5].upper().decode("ascii")
        too_large = size > (
            MAX_WIRE_SIZE if encoding in ("BASE64", "QUOTED-PRINTABLE") else LIMIT
        )
        info = dict(
            uid=uid,
            gid=gid,
            validity=validity,
            folder=folder,
            path=path,
            name=name,
            encoding=encoding,
            sender=sender,
            address=address,
            identity=digest(digest(str(gid)) + "/" + str(ordinal)),
        )
        files.append(
            dict(
                name=name,
                pick=info,
                issue="Over 4 MB" if too_large else "Empty file" if not size else "",
            )
        )
    return dict(
        sender=sender,
        address=address,
        subject=clean(mail.get("Subject"), 400),
        received=int(entry[b"INTERNALDATE"].timestamp()),
        files=files,
    )


def search(box, folder, begin, until, before, staff=False):
    validity = select_folder(box, folder)
    query = f'"has:attachment {{filename:pdf filename:docx filename:txt}} -in:spam -in:trash -in:sent -in:drafts after:{begin - 1} before:{until}"'
    if staff:
        # Restrict the provider query too. Never rely on Gmail's fuzzy matching
        # for access control. Each returned file is checked separately below.
        query = (
            query[:-1]
            + ' {filename:cv filename:resume filename:biodata filename:curriculum subject:cv subject:resume subject:application subject:applying subject:applicant subject:referral}"'
        )
    limit = ("UID", f"1:{before - 1}") if before else ()
    status, parts = box.uid("search", None, *limit, "X-GM-RAW", query)
    if status != "OK":
        raise ValueError("Search unavailable")
    matches = sorted(
        (int(u) for u in (parts[0] or b"").split() if not before or int(u) < before),
        reverse=True,
    )
    if not matches:
        return [], None, 0
    page = matches[: 8 if staff else PAGE_SIZE]
    status, rows = box.uid("fetch", ",".join(map(str, page)), META)
    if status != "OK":
        raise ValueError("Metadata unavailable")
    data = parse_fetch_response(rows, normalise_times=False)
    messages, skipped = [], 0
    for uid in page:
        try:
            entry = data[uid]
            if not begin <= entry[b"INTERNALDATE"].timestamp() < until:
                continue
            msg = describe(uid, entry, validity, folder)
            if msg["files"]:
                messages.append(msg)
        except (
            KeyError,
            ValueError,
            TypeError,
            IndexError,
            StopIteration,
            AttributeError,
            RecursionError,
        ):
            skipped += 1
    return messages, page[-1] if len(matches) > len(page) else None, skipped


def download(box, pick):
    require(select_folder(box, pick["folder"]) == pick["validity"], STALE, 409)
    return read_part(box, pick)


def read_part(box, pick):
    """Read a part in the same folder selection that produced its metadata."""
    uid, path = pick["uid"], pick["path"]
    require(re.fullmatch(r"[1-9]\d*(?:\.[1-9]\d*)*", path), STALE, 409)
    # Fetch only this part. PEEK and read-only selection preserve unread status.
    status, rows = box.uid("fetch", str(uid), f"(UID X-GM-MSGID BODY.PEEK[{path}])")
    require(status == "OK", STALE, 409)
    entry = parse_fetch_response(rows, normalise_times=False).get(uid)
    require(entry and int(entry.get(b"X-GM-MSGID", -1)) == pick["gid"], STALE, 409)
    data = entry.get(f"BODY[{path}]".encode())
    require(isinstance(data, bytes) and len(data) <= MAX_WIRE_SIZE, STALE, 409)
    if pick["encoding"] == "BASE64":
        data = base64.b64decode(data)
    elif pick["encoding"] == "QUOTED-PRINTABLE":
        data = quopri.decodestring(data)
    return data