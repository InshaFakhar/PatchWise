"""Shared test setup.

The ~35 older web tests check what the PAGES show, not who may open them. So for
them create_app() is wrapped to default to require_login=False. The real default
in app.py is True (secure), and tests/test_web_auth.py always passes
require_login=True explicitly and also checks the real default.
"""

import os

# Tests must not depend on the shell they run in. If PATCHWISE_DB is set in this
# PowerShell window (for the demo database), remove it BEFORE patchwise is imported,
# so DEFAULT_DB_PATH is the normal data/patchwise.db and no test can touch the demo database.
os.environ.pop("PATCHWISE_DB", None)

try:
    import patchwise.web.app as webapp
except ImportError:          # FastAPI not installed: only the web tests need it
    webapp = None

# The "not hasattr" guard matters: pytest may import this file twice, and the
# second time create_app is already the wrapper, which must not be wrapped again.
if webapp is not None and not hasattr(webapp.create_app, "__wrapped__"):
    _real_create_app = webapp.create_app

    def _create_app_for_page_tests(db_path=None, require_login=False):
        return _real_create_app(db_path, require_login=require_login)

    _create_app_for_page_tests.__wrapped__ = _real_create_app   # keep a link to the real one
    webapp.create_app = _create_app_for_page_tests