"""
Kavach's API, plus the small website that offers the extension download and the privacy notice.
"""
from __future__ import annotations

import hashlib
import html
import logging
import os
import re
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from .agents import AgentLinkError
from .coordinator import Coordinator
from .schemas import MINISTER_NAMES, Decision, Observation, ObservationDecision, ToolCall

log = logging.getLogger("kavach.api")
WEB_LOGO = Path(__file__).resolve().parents[1] / "web" / "assets" / "kavach-shield.png"
WEB_ROOT = Path(__file__).resolve().parents[1] / "web"
WEB_DOWNLOAD = WEB_ROOT / "download.html"
WEB_PRIVACY = WEB_ROOT / "privacy.html"
WEB_PAGES_CSS = WEB_ROOT / "assets" / "pages.css"
VSIX_FILE = WEB_ROOT / "downloads" / "kavach.vsix"
PRIVACY_NOTICE = Path(__file__).resolve().parents[1] / "PRIVACY.md"
def build_default_coordinator() -> Coordinator:
    from .ministers.channel import ChannelMinister
    from .ministers.executor import ExecutorMinister
    from .ministers.navigator import NavigatorMinister
    from .ministers.vault import VaultMinister

    from .ai import from_env

    ai = from_env()
    if ai.enabled:
        log.info("AI evidence is %s (model %s)", ai.mode, ai.model)
    from . import tier2

    coordinator = Coordinator([VaultMinister(ai=ai), ExecutorMinister(ai=ai), ChannelMinister(ai=ai),
                               NavigatorMinister(ai=ai)], tier2=tier2.from_env(ai))
    coordinator.ai = ai
    # The live map (kavach/lineage/live.py). On unless KAVACH_LIVE_MAP is set to another value (final config, owner
    # 5 Dec 2026, "Yes, map on by default"; docs/final-config.md). When on, CHANNEL reads it.
    if os.environ.get("KAVACH_LIVE_MAP", "on").strip().lower() in ("1", "true", "yes", "on"):
        from .lineage import live

        coordinator.live_map = live.LiveMapper()
        log.info("live map is on")
    # The context minister (advise only; kavach/context/). Off unless KAVACH_CONTEXT_MINISTER is set on.
    # Its input is the live map, so it creates one when the map's own switch is off.
    if os.environ.get("KAVACH_CONTEXT_MINISTER", "off").strip().lower() in ("1", "true", "yes", "on"):
        from .context.minister import ContextMinister
        from .lineage import live

        if coordinator.live_map is None:
            coordinator.live_map = live.LiveMapper()
        coordinator.context = ContextMinister(coordinator.live_map)
        log.info("context minister is on (advise only)")
    return coordinator


def _human_size(size: int) -> str:
    if size < 1024:
        return "%d bytes" % size
    if size < 1024 * 1024:
        return "%.0f KB" % (size / 1024)
    return "%.1f MB" % (size / (1024 * 1024))


_vsix_digest_cache: dict[tuple[str, int, int], str] = {}


def _vsix_sha256(path: Path) -> str:
    stat = path.stat()
    key = (str(path), stat.st_mtime_ns, stat.st_size)
    if key not in _vsix_digest_cache:
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        _vsix_digest_cache.clear()
        _vsix_digest_cache[key] = digest.hexdigest()
    return _vsix_digest_cache[key]


def _download_page(template: str, vsix: Path) -> str:
    """Keep the download block that matches whether the build is published."""
    available = vsix.is_file()
    drop = "missing" if available else "available"
    page = re.sub(r"<!--vsix:%s-->.*?<!--/vsix:%s-->\n?" % (drop, drop), "", template, flags=re.S)
    if available:
        page = page.replace("{{VSIX_SIZE}}", _human_size(vsix.stat().st_size))
        page = page.replace("{{VSIX_SHA256}}", _vsix_sha256(vsix))
    return page


def _md_inline(text: str) -> str:
    text = html.escape(text, quote=False)
    text = re.sub(r"`([^`]+)`", r"<code>\1</code>", text)
    text = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", text)
    return re.sub(
        r"\[([^\]]+)\]\(((?:https?://|/)[^)\s\"]*)\)", r'<a href="\2">\1</a>', text
    )


def _render_markdown(source: str) -> str:
    """The small Markdown subset PRIVACY.md uses: headings, paragraphs,
    "-" lists, pipe tables, code spans, bold and links. Everything is escaped first."""
    out: list[str] = []
    paragraph: list[str] = []
    items: list[str] = []
    rows: list[list[str]] = []

    def flush() -> None:
        if paragraph:
            out.append("<p>" + _md_inline(" ".join(paragraph)) + "</p>")
            paragraph.clear()
        if items:
            out.append("<ul>" + "".join("<li>" + _md_inline(item) + "</li>" for item in items) + "</ul>")
            items.clear()
        if rows:
            head, body = rows[0], rows[1:]
            out.append(
                '<div class="table-scroll"><table><thead><tr>'
                + "".join("<th>" + _md_inline(cell) + "</th>" for cell in head)
                + "</tr></thead><tbody>"
                + "".join(
                    "<tr>" + "".join("<td>" + _md_inline(cell) + "</td>" for cell in row) + "</tr>"
                    for row in body
                )
                + "</tbody></table></div>"
            )
            rows.clear()

    for raw in source.splitlines():
        line = raw.strip()
        heading = re.match(r"(#{1,3})\s+(.*)", line)
        if not line:
            flush()
        elif heading:
            flush()
            level = len(heading.group(1))
            out.append("<h%d>%s</h%d>" % (level, _md_inline(heading.group(2)), level))
        elif line.startswith("|"):
            if paragraph or items:
                flush()
            cells = [cell.strip() for cell in line.strip("|").split("|")]
            if not all(re.fullmatch(r":?-{3,}:?", cell) for cell in cells):
                rows.append(cells)
        elif line.startswith("- "):
            if paragraph or rows:
                flush()
            items.append(line[2:])
        elif items and raw.startswith("  "):
            items[-1] += " " + line
        else:
            if items or rows:
                flush()
            paragraph.append(line)
    flush()
    return "\n".join(out)


def _fault_text(error: Any) -> str:
    """The fixed words of a validation fault. Kavach's own validators raise fixed texts (kavach/schemas.py); a text
    of the framework that carries the sent value in quotes (a JSON syntax fault does) is cut at the type name."""
    kind = str(error.get("type", ""))
    msg = str(error.get("msg", ""))
    if kind in ("value_error", "missing", "string_too_short", "string_too_long", "string_type", "dict_type",
                "int_type", "greater_than_equal", "model_attributes_type"):
        return msg
    return kind.replace("_", " ")


def create_app(coordinator: Optional[Coordinator] = None) -> FastAPI:
    """Inject a coordinator in tests; otherwise construct the real ministers on startup."""
    state: dict[str, Any] = {"coordinator": coordinator}

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if state["coordinator"] is None:
            state["coordinator"] = build_default_coordinator()
        yield

    app = FastAPI(
        title="Kavach",
        version="0.2.0",
        description="Evaluate proposed agent tool calls. Also serves the extension download page and privacy notice.",
        lifespan=lifespan,
    )

    @app.exception_handler(RequestValidationError)
    async def malformed_request(request: Any, exc: RequestValidationError) -> JSONResponse:
        # correctness-fixes 1c (CWE-209 "Generation of Error Message Containing Sensitive Information"): the reply
        # to a malformed request says what kind of fault it is and where, never the values that were sent. (The
        # framework's own reply echoes them under `input` and `ctx`.) Field names that are not Kavach's are
        # withheld too: only the declared fields of the request models are named.
        known = set(ToolCall.model_fields) | set(Observation.model_fields) | {"body", "text"}
        detail = [{"type": str(e.get("type", "")),
                   "loc": [p if (isinstance(p, int) or p in known) else "[withheld]" for p in e.get("loc", ())],
                   "msg": _fault_text(e)} for e in exc.errors()]
        return JSONResponse(status_code=422, content={"detail": detail})

    @app.get("/", include_in_schema=False)
    def download_page() -> HTMLResponse:
        if not WEB_DOWNLOAD.is_file():
            raise HTTPException(status_code=404, detail="The download page is not installed.")
        page = _download_page(WEB_DOWNLOAD.read_text(encoding="utf-8"), VSIX_FILE)
        return HTMLResponse(page, headers={"Cache-Control": "no-cache"})

    @app.get("/download", include_in_schema=False)
    def download_redirect() -> RedirectResponse:
        # The download page is the home page; keep the old address working.
        return RedirectResponse("/", status_code=308)

    @app.get("/assets/kavach-shield.png", include_in_schema=False)
    def site_logo() -> FileResponse:
        if not WEB_LOGO.is_file():
            raise HTTPException(status_code=404, detail="The site logo is not installed.")
        return FileResponse(WEB_LOGO, media_type="image/png", headers={"Cache-Control": "public, max-age=3600"})

    @app.get("/assets/pages.css", include_in_schema=False)
    def pages_stylesheet() -> FileResponse:
        if not WEB_PAGES_CSS.is_file():
            raise HTTPException(status_code=404, detail="Page styles are not installed.")
        return FileResponse(WEB_PAGES_CSS, media_type="text/css", headers={"Cache-Control": "no-cache"})

    @app.get("/downloads/kavach.vsix", include_in_schema=False)
    def download_vsix() -> FileResponse:
        if not VSIX_FILE.is_file():
            raise HTTPException(status_code=404, detail="The KAVACH extension build is not published yet.")
        return FileResponse(
            VSIX_FILE,
            media_type="application/vsix",
            filename="kavach.vsix",
            headers={"Cache-Control": "no-cache", "X-Content-Type-Options": "nosniff"},
        )

    @app.get("/privacy", include_in_schema=False)
    def privacy_notice() -> HTMLResponse:
        if not WEB_PRIVACY.is_file() or not PRIVACY_NOTICE.is_file():
            raise HTTPException(status_code=404, detail="The privacy notice is not installed.")
        page = WEB_PRIVACY.read_text(encoding="utf-8").replace(
            "<!--PRIVACY_CONTENT-->", _render_markdown(PRIVACY_NOTICE.read_text(encoding="utf-8"))
        )
        return HTMLResponse(page, headers={"Cache-Control": "no-cache"})

    @app.get("/health")
    def health() -> dict[str, Any]:
        ai = getattr(state["coordinator"], "ai", None)
        return {"status": "ok", "ministers": list(MINISTER_NAMES),
                "ai_evidence": ai.mode if ai is not None else "off"}

    # Demo-only read-only view of the live map (kavach/demo_view.py). Off unless KAVACH_DEMO_VIEW is on.
    from . import demo_view

    demo_logs = demo_view.install(app, state) if demo_view.enabled() else None

    def check(call: ToolCall) -> Decision:
        decision = state["coordinator"].evaluate(call)
        if demo_logs is not None:
            demo_logs.on_check(call, decision)        # information only; never changes the decision
        return decision

    def observe(obs: Observation) -> ObservationDecision:
        try:
            result = state["coordinator"].observe(obs)
        except AgentLinkError as exc:
            raise HTTPException(status_code=409, detail=str(exc))
        if demo_logs is not None:
            demo_logs.on_observation(obs, result)     # information only; never changes the result
        return result

    app.post("/check", response_model=Decision)(check)
    app.post("/observe", response_model=ObservationDecision)(observe)
    app.post("/hook/parliament", response_model=Decision, include_in_schema=False)(check)
    return app


app = create_app()
