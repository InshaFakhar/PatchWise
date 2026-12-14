"""FastAPI web interface. Routes are thin: they call patchwise.services."""

from pathlib import Path
from urllib.parse import quote

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import RedirectResponse, Response
from fastapi.templating import Jinja2Templates

from patchwise import services
from patchwise.auth import csrf
from patchwise.auth import login as auth_login
from patchwise.auth import sessions
from patchwise.db.connection import init_db

TEMPLATES_DIR = Path(__file__).parent / "templates"
SESSION_COOKIE = "pw_session"
PUBLIC_PATHS = {"/login", "/health", "/welcome"}   # the ONLY pages that work without logging in (/welcome holds no data)
READ_ONLY_METHODS = {"GET", "HEAD", "OPTIONS"}
WRITE_EXEMPT_PATHS = {"/logout"}            # any logged-in user (even a viewer) may log out


class NotLoggedIn(Exception):
    """Raised by the login check; turned into a redirect to /login."""


def create_app(db_path=None, require_login=True):
    """Build the app. Tests pass a temporary db_path; normal use passes None.

    require_login=True (the default) protects EVERY route on the server except
    /login and /health. Only tests of page content may switch it off.
    """
    app = FastAPI(
        title="PatchWise",
        docs_url=None, redoc_url=None, openapi_url=None,   # no public API map
    )
    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
    init_db(db_path)

    async def check_login(request: Request):
        """Runs before EVERY route. This is the server-side gate; hiding buttons in
        the page would not protect anything, because anyone can send requests by hand."""
        token = request.cookies.get(SESSION_COOKIE)
        user = sessions.get_session_user(db_path, token) if token else None
        request.state.user = user
        request.state.csrf = csrf.make_token(token) if user else None   # base.html puts it in every form
        path = request.url.path
        if path in PUBLIC_PATHS:
            return
        if user is None:
            target = path + ("?" + request.url.query if request.url.query else "")
            raise NotLoggedIn("/login?next=" + quote(target if request.method == "GET" else "/", safe="/"))
        if (request.method not in READ_ONLY_METHODS and path not in WRITE_EXEMPT_PATHS
                and user["role"] != "analyst"):
            raise HTTPException(status_code=403, detail="Your role is read-only (viewer).")
        if request.method not in READ_ONLY_METHODS:
            # CSRF: a state-changing request must carry the token of THIS session.
            form = await request.form()
            submitted = form.get(csrf.FIELD_NAME) or request.headers.get(csrf.HEADER_NAME)
            if not csrf.is_valid(token, submitted):
                raise HTTPException(status_code=403, detail="Missing or invalid CSRF token. Reload the page and try again.")

    if require_login:
        app.router.dependencies.append(Depends(check_login))

        @app.exception_handler(NotLoggedIn)
        def not_logged_in(request: Request, exc: NotLoggedIn):
            return RedirectResponse(str(exc), status_code=303)

    def read_upload(file: UploadFile):
        # Read at most limit+1 bytes: a huge file is detected without loading it all.
        return file.file.read(services.MAX_UPLOAD_BYTES + 1)

    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.get("/welcome")
    def landing(request: Request):
        """Public home page: explains PatchWise. It shows no stored data, only fixed text."""
        return templates.TemplateResponse(request, "landing.html", {})

    @app.get("/login")
    def login_form(request: Request):
        return templates.TemplateResponse(
            request, "login.html",
            {"error": "", "next": auth_login.safe_redirect_target(request.query_params.get("next", "/"))})

    @app.post("/login")
    def login_submit(request: Request, username: str = Form(""), password: str = Form(""),
                     next: str = Form("/")):
        user = auth_login.authenticate(db_path, username, password)
        target = auth_login.safe_redirect_target(next)
        if user is None:
            # ONE generic message for unknown user, wrong password, deactivated or locked.
            return templates.TemplateResponse(
                request, "login.html",
                {"error": "Invalid username or password.", "next": target}, status_code=401)
        token = sessions.create_session(db_path, user["user_id"])
        response = RedirectResponse(target, status_code=303)
        response.set_cookie(SESSION_COOKIE, token, max_age=sessions.SESSION_SECONDS, path="/",
                            httponly=True, samesite="lax",
                            secure=(request.url.scheme == "https"))
        return response

    @app.post("/logout")
    def logout(request: Request):
        sessions.delete_session(db_path, request.cookies.get(SESSION_COOKIE))
        response = RedirectResponse("/login", status_code=303)
        response.delete_cookie(SESSION_COOKIE, path="/")
        return response

    @app.get("/")
    def index(request: Request):
        assets = services.list_assets(db_path)
        return templates.TemplateResponse(request, "index.html", {"assets": assets})

    @app.get("/dashboard")
    def dashboard(request: Request):
        return templates.TemplateResponse(
            request, "dashboard.html", {"d": services.dashboard_summary(db_path)})

    @app.get("/assets/{asset_id}")
    def asset_detail(request: Request, asset_id: str):
        asset = services.get_asset(asset_id, db_path)
        if asset is None:
            raise HTTPException(status_code=404, detail="Asset not found")
        return templates.TemplateResponse(
            request, "asset.html", {"asset": asset, "findings": services.asset_findings(asset_id, db_path)})

    @app.get("/findings")
    def findings(request: Request, status: str = "", kev: str = "", q: str = "", sort: str = "rank",
                 priority: str = "", severity: str = "", review: str = "", asset: str = "",
                 cve: str = "", page: str = "1"):
        view = services.findings_view(db_path, status=status, kev=kev, q=q, sort=sort, priority=priority,
                                      severity=severity, review=review, asset=asset, cve=cve, page=page)
        return templates.TemplateResponse(request, "findings.html", {"v": view})

    @app.get("/export/findings.csv")
    def export_findings_csv(status: str = "", kev: str = "", q: str = "", sort: str = "rank",
                            priority: str = "", severity: str = "", review: str = "", asset: str = "",
                            cve: str = ""):
        # Same filters as the Findings page, so "Export" gives exactly the list on screen.
        body = services.findings_csv(db_path, status=status, kev=kev, q=q, sort=sort, priority=priority,
                                     severity=severity, review=review, asset=asset, cve=cve).encode("utf-8-sig")
        return Response(
            body, media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="patchwise_findings.csv"'})

    @app.get("/reports")
    def reports_page(request: Request):
        return templates.TemplateResponse(request, "reports.html", {"r": services.reports_summary(db_path)})

    @app.get("/findings/{match_id}")
    def finding_detail(request: Request, match_id: int):
        detail = services.get_finding(match_id, db_path)
        if detail is None:
            raise HTTPException(status_code=404, detail="Finding not found")
        return templates.TemplateResponse(
            request, "finding.html",
            {"d": detail, "analyst": request.cookies.get("analyst", ""),
             "error": request.query_params.get("error", "")[:200]})

    @app.get("/ranking")
    def ranking(request: Request):
        return templates.TemplateResponse(
            request, "ranking.html",
            {
                "ranked": services.list_ranked_explained(db_path),
                "weights": services.weight_shares(),
                "sensitivity": services.sensitivity_report(db_path),
            },
        )

    @app.get("/queue")
    def queue_page(request: Request):
        queue = services.list_queue(db_path)
        error = request.query_params.get("error", "")[:200]
        return templates.TemplateResponse(
            request, "queue.html",
            {
                "queue": queue,
                "counts": services.queue_counts(queue),
                "analyst": request.cookies.get("analyst", ""),
                "error": error,
            },
        )

    @app.post("/review/decide")
    def review_decide(
        request: Request,
        component_id: str = Form(""),
        cve_id: str = Form(""),
        action: str = Form(""),
        reason: str = Form(""),
        analyst: str = Form(""),
        back: str = Form(""),
    ):
        # Who decided comes from the logged-in session, never from the form: a browser
        # cannot claim to be someone else. (Without login, as in page-content tests, the
        # typed name is used.)
        user = getattr(request.state, "user", None)
        user_id = None
        # A decision made on a Finding page returns to that page; anything else goes to the queue.
        home = back if back.startswith("/findings/") and auth_login.safe_redirect_target(back) == back else "/queue"
        if user:
            analyst, user_id = user["username"], user["user_id"]
        try:
            services.record_decision(component_id, cve_id, action, reason, analyst, db_path,
                                     user_id=user_id)
        except ValueError as exc:
            return RedirectResponse(home + "?error=" + quote(str(exc)[:200]), status_code=303)
        response = RedirectResponse(home, status_code=303)
        if not user:
            response.set_cookie("analyst", analyst.strip()[:80], httponly=True, samesite="lax")
        return response

    @app.get("/audit")
    def audit_page(request: Request):
        return templates.TemplateResponse(
            request, "audit.html", {"history": services.list_audit(db_path)})

    @app.get("/export/queue.csv")
    def export_csv():
        # utf-8 with a byte-order mark so Excel opens non-English text correctly
        body = services.export_queue_csv(db_path).encode("utf-8-sig")
        return Response(
            body, media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="patchwise_queue.csv"'})

    @app.get("/export/queue.md")
    def export_markdown():
        body = services.export_queue_markdown(db_path).encode("utf-8")
        return Response(
            body, media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="patchwise_queue.md"'})

    @app.post("/matching/run")
    def matching_run():
        services.run_matching(db_path)
        return RedirectResponse("/findings", status_code=303)

    @app.get("/upload")
    def upload_form(request: Request):
        assets = services.list_assets(db_path)
        return templates.TemplateResponse(
            request, "upload.html", {"assets": assets, "sources": services.data_sources(db_path)})

    @app.post("/upload/inventory")
    def upload_inventory(request: Request, file: UploadFile = File(...)):
        view = services.import_inventory_upload(read_upload(file), db_path)
        return templates.TemplateResponse(request, "report.html", {"view": view})

    @app.post("/upload/sbom")
    def upload_sbom(request: Request, asset_id: str = Form(""), file: UploadFile = File(...)):
        view = services.import_sbom_upload(read_upload(file), asset_id, db_path)
        return templates.TemplateResponse(request, "report.html", {"view": view})

    return app