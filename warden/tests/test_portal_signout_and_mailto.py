"""Two portal fixes from the 2026-12-03 portal audit (run-1, both needs_validation).

1. Sign-out must drop the react-query cache: the sign-out navigation stays inside
   the app, so a cache that outlives the token would show the previous seller's
   profile, stores and customers to the next account on the same tab.
2. A buyer-typed email must never be pasted raw into a mailto: link: the gateway's
   email check allows "?", "&" and "=", so a raw address could add cc/bcc/to or a
   body to the seller's draft.
"""
import re
from pathlib import Path

SRC = Path(__file__).resolve().parents[2] / "portal" / "src"


def test_logout_clears_the_query_cache():
    auth = (SRC / "lib" / "auth.ts").read_text(encoding="utf-8")
    body = re.search(r"export async function logout\(\)(?:: Promise<boolean>)? \{(.*?)\n\}", auth, re.S).group(1)
    assert "setAccessToken(null)" in body
    assert "queryClient.clear()" in body


def test_no_mailto_link_is_built_from_a_raw_value():
    offenders = []
    for path in SRC.rglob("*.ts*"):
        if path.name == "mailto.ts":
            continue
        text = path.read_text(encoding="utf-8")
        for m in re.finditer(r"mailto:\$\{", text):
            offenders.append(f"{path.relative_to(SRC)}:{text[:m.start()].count(chr(10)) + 1}")
    assert offenders == [], "build mailto links with lib/mailto.ts mailtoHref(): " + ", ".join(offenders)


def test_the_helper_encodes_the_address():
    helper = (SRC / "lib" / "mailto.ts").read_text(encoding="utf-8")
    assert "encodeURIComponent(email)" in helper
