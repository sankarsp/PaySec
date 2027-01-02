"""The risk map: the same findings always land in the same box, and no finding is lost."""
from types import SimpleNamespace as N

from test_product import TestClient, app, login, wait_scan
from paysec import riskmap


def f(i, sev="high", area="SAST", rule="SG-py.sqli", file="app/pay.py"):
    return N(id=i, severity=sev, area=area, rule_id=rule, file=file)


def test_the_likelihood_rule():
    public, inside, unknown = (N(name=n, triage=t) for n, t in (("A", {"internet": True}), ("B", {"internet": False}), ("C", {})))
    L = riskmap.likelihood
    assert (L(f(1), public), L(f(1), inside), L(f(1), unknown)) == (4, 2, 3)
    assert L(f(1, area="Passwords"), public) == 5 and L(f(1, area="Third-party"), unknown) == 4
    assert L(f(1, file="tests/test_pay.py"), inside) == 1 and L(f(1, file="src/latest/contest.py"), unknown) == 3
    assert L(f(1, rule="WEB-001", file="https://x"), inside) == 4  # it was found on the live website


def test_every_open_finding_is_counted_once():
    a = N(name="A", triage={"internet": True})
    fs = [f(i, sev) for i, sev in enumerate(["critical"] * 7 + ["high", "medium", "low"])]
    m = riskmap.build([(x, a) for x in fs])
    boxes = {(r["name"], c): x for r in m["rows"] for c, x in zip(m["cols"], r["cells"])}
    top = boxes["Severe", "Likely"]
    assert top["n"] == 7 and top["ids"] == [0, 1, 2, 3] and top["more"] == 3 and top["band"] == "g5"
    assert sum(x["n"] for x in boxes.values()) == sum(k["n"] for k in m["key"]) == m["total"] == 10 and not m["note"]
    assert "not answered yet for Z" in riskmap.build([(fs[0], N(name="Z", triage={}))])["note"]


def test_the_map_is_in_both_reports():
    with TestClient(app) as c:
        login(c, "sree")
        s = wait_scan(c, c.post("/api/scans", json={"kind": "sample", "authorised_by": "SP Sankar", "authorisation_ref": "T-1", "confirm_authorised": True}).json()["id"])
        one = c.get(f"/api/scans/{s['id']}/report").text
        cto = c.get(f"/api/reports/cto?application_id={s['application_id']}").text
        for html in (one, cto):
            assert "Almost certain" in html and "How this is worked out" in html and html.count('scope="row"') == 5
        assert "<span>#" in one and "<span>#" not in cto.split('class="rm"')[1].split("</table>")[0]
