"""Reset the demonstration administrator account.

Course submission only. The application already creates this account at startup
(see app/demo_admin.py); this script is here for the case where it has to be
reset on its own, for example after a password was changed by hand.

    python seed_admin.py

Then start the app as usual:

    python run.py
"""

import sys

from app.demo_admin import (DEMO_ADMIN_EMAIL, DEMO_ADMIN_PASSWORD,  # noqa: F401
                            DEMO_ADMIN_USERNAME, demo_admin_enabled, seed_demo_admin)

if __name__ == '__main__':
    if not demo_admin_enabled():
        sys.exit('SECURESHOP_DEMO_ADMIN=0 is set; not creating the demo administrator.')
    username = seed_demo_admin()
    print('Done. Start the app with "python run.py" and sign in as %s.' % username)
