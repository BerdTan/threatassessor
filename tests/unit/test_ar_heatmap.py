"""The architecture-review heatmap: per component, per protection, seen from each entry point."""
from chatbot.modules.ar_heatmap import assess, render_html

DIAGRAM = """flowchart TB
    Internet((Internet))
    Partners((Partners))
    VPN((VPN Remote Access))
    WAF[WAF]
    Login[Auth Service]
    App[App Server]
    Admin[Admin Portal]
    DB[(Primary Database)]
    Internet --> WAF
    Partners --> WAF
    WAF --> Login
    Login --> App
    WAF --> App
    App --> DB
    VPN --> Admin
    Admin --> DB
"""


def _cells(result, label):
    return next(c["cells"] for c in result["components"] if c["label"] == label)


def test_a_route_round_the_control_is_a_bypass():
    r = assess(DIAGRAM, "t")
    assert _cells(r, "App Server")["identity check"] == "bypass"
    assert _cells(r, "Admin Portal")["identity check"] == "not drawn"
    assert r["entries"]["Partners"] == "vendor" and r["entries"]["VPN Remote Access"] == "remote"


def test_antipatterns_name_where():
    found = {a["title"]: a["where"] for a in assess(DIAGRAM)["antipatterns"]}
    assert found["Data reachable from outside with no identity check"] == ["Primary Database"]
    assert found["Administration reachable with no identity check"] == ["Admin Portal"]
    assert found["Third party enters by the public door"] == ["Partners at WAF"]
    assert "VPN Remote Access: Admin Portal to Primary Database" in found["Privileged path straight to data"]


def test_control_on_every_route_is_present_and_stated_absence_shows():
    r = assess("flowchart LR\n Users((Users)) --> A[Auth Service]\n A --> S[App Server]\n"
               " S --> L[Log Server - unauthenticated]\n")
    assert _cells(r, "App Server")["identity check"] == "present"
    assert any(a["title"] == "Diagram says a protection is absent" for a in r["antipatterns"])


def test_labels_are_escaped_and_secrets_not_repeated():
    r = assess('flowchart LR\n Users((Users)) --> D["<b>DB password=hunter2"]\n', "x")
    page = render_html([r])
    assert "<b>DB" not in page
    secret = next(a for a in r["antipatterns"] if a["title"] == "Secret written in the diagram")
    assert "hunter2" not in " ".join(secret["where"])


def test_no_entry_point_is_not_a_clean_result():
    r = assess("flowchart LR\n A[Web Server] <--> B[Gateway]\n B --> A\n", "loop")
    assert not r["assessed"]
    page = render_html([r])
    assert "Routes not assessed" in page and "None of the checked patterns found" not in page


def test_a_database_shape_is_data():
    r = assess("flowchart LR\n Internet((Internet)) --> S[(Ledger)]\n")
    assert r["components"][0]["type"] == "data"
