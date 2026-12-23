import os

# Existing tests sign in with a password only. Production asks for a second code
# unless this is set to 0 on the server.
os.environ.setdefault("HOLD_REQUIRE_MFA", "0")
