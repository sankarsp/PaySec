"""The offline list of weak packages, and the PHP, Ruby, Java and Django rules. Real holes are found; the safe way of writing the same code is not."""
import json
import shutil

import pytest

from paysec import engine
from paysec.scanners import sca


def scan(tmp_path, files, checks=None):
    for n, t in files.items():
        (tmp_path / n).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / n).write_text(t)
    return [f for p in engine.scan_path(str(tmp_path), checks)["projects"] for f in p.findings]


def test_versions_compare_correctly():
    v = sca._ver
    assert v("1.10.0") > v("1.9.9") and v("2.0.0-rc.1") < v("2.0.0") and v("2.0.0-rc.1") < v("2.0.0-rc.2") and v("v3.2.0+incompatible") == v("3.2")
    assert v("2.12.6.1") > v("2.12.6") and v("32.0.0-jre") == v("32.0.0") and v("5.3.18.RELEASE") == v("5.3.18")
    assert v("0.0.0-20220314234659-1baeb1ce4c0b") < v("0.0.0-20230101000000-aaaaaaaaaaaa") < v("0.1.0")


def test_the_list_is_large_and_credited():
    a = sca.advisories()
    assert a["count"] > 30000 and "CC-BY-4.0" in a["source"] and {"npm", "PyPI", "Maven", "Go", "RubyGems", "Packagist", "NuGet"} == set(a["packages"])


def test_every_kind_of_package_file(tmp_path):
    fs = scan(tmp_path, {
        "a/package-lock.json": json.dumps({"lockfileVersion": 1, "dependencies": {"x": {"version": "1.0.0", "dependencies": {"minimist": {"version": "1.2.0"}}}}}),
        "a/package.json": "{}", "b/yarn.lock": 'lodash@^4.17.0:\n  version "4.17.11"\n', "b/package.json": '{"dependencies":{"lodash":"^4.17.0"}}',
        "c/Gemfile.lock": "GEM\n  specs:\n    nokogiri (1.8.0)\n", "d/composer.lock": '{"packages":[{"name":"laravel/framework","version":"v5.5.0"}]}',
        "e/poetry.lock": '[[package]]\nname = "jinja2"\nversion = "2.9.6"\n', "f/go.mod": "module x\nrequire github.com/dgrijalva/jwt-go v3.2.0+incompatible\n",
        "g/app.csproj": '<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="12.0.1" /></ItemGroup></Project>',
        "h/pom.xml": "<project><dependencies><dependency><groupId>com.thoughtworks.xstream</groupId><artifactId>xstream</artifactId><version>1.4.5</version></dependency></dependencies></project>",
    }, ["third_party"])
    got = {f.extra["package"] for f in fs if f.area == "Third-party"}
    assert got >= {"minimist", "lodash", "nokogiri", "laravel/framework", "jinja2", "github.com/dgrijalva/jwt-go", "Newtonsoft.Json", "com.thoughtworks.xstream:xstream"}


def test_one_finding_per_package_with_one_upgrade(tmp_path):
    fs = [f for f in scan(tmp_path, {"requirements.txt": "Jinja2==2.9.6\nrequests==99.0.0\n"}, ["third_party"]) if f.area == "Third-party"]
    assert len({(f.extra["package"], f.extra["version"]) for f in fs}) == 1
    f = next(x for x in fs if x.extra.get("advisories"))
    assert len(f.extra["advisories"]) > 4 and sca._ver(f.extra["fixed"]) >= sca._ver("3.1.3") and "more)" in f.title


def test_a_range_without_a_lock_file_is_not_overstated(tmp_path):
    fs = {f.extra["package"]: f for f in scan(tmp_path, {"package.json": '{"dependencies":{"minimist":"^1.2.0","node-serialize":"0.0.4"}}'}, ["third_party"]) if f.extra.get("advisories")}
    assert fs["minimist"].severity == "low" and "lock file" in fs["minimist"].meaning  # ^1.2.0 installs a fixed version today
    assert fs["node-serialize"].severity == "critical"


HOLES = {
    "a.php": "<?php\n$id = $_GET['id'];\n$r = mysqli_query($c, \"SELECT * FROM u WHERE id = '$id'\");\n",
    "b.php": "<?php\n$t = $_POST['ip'];\nshell_exec('ping ' . $t);\n", "c.php": "<?php\necho 'Hello ' . $_GET['name'];\n",
    "a.rb": "def show\n  User.where(\"id = '#{params[:id]}'\")\nend\n", "b.rb": "def x\n  params[:class].classify.constantize\nend\n",
    "A.java": "class A { ResultSet f(Connection c, String name) throws Exception { Statement s = c.createStatement(); String q = \"SELECT * FROM u WHERE n='\" + name + \"'\"; return s.executeQuery(q); } }\n",
    "v.py": "from django.http import HttpResponse\ndef v(request):\n    return HttpResponse('Hi ' + request.GET.get('n'))\n",
    "n.js": "app.post('/l', (req, res) => { User.find({ username: req.body.username }, cb); });\n",
}
SAFE = {
    "a.php": "<?php\n$id = intval($_GET['id']);\n$r = mysqli_query($c, \"SELECT * FROM u WHERE id = $id\");\n$x = $request->query('state');\n$s = $pdo->prepare('SELECT * FROM u WHERE id = ?');\n",
    "b.php": "<?php\nshell_exec('ping ' . escapeshellarg($_POST['ip']));\n", "c.php": "<?php\necho htmlspecialchars($_GET['name'], ENT_QUOTES);\n",
    "a.rb": "def show\n  User.where(id: params[:id])\n  redirect_to user_path(params[:id])\nend\n",
    "A.java": "class A { ResultSet f(Connection c, String name) throws Exception { PreparedStatement s = c.prepareStatement(\"SELECT * FROM u WHERE n=?\"); s.setString(1, name); return s.executeQuery(); } }\n",
    "v.py": "from django.http import HttpResponse\nfrom django.utils.html import escape\ndef v(request):\n    return HttpResponse('Hi ' + escape(request.GET.get('n')))\n",
    "n.js": "app.post('/l', (req, res) => { User.find({ username: String(req.body.username) }, cb); });\n",
}


@pytest.mark.skipif(not shutil.which("semgrep"), reason="needs Semgrep")
def test_real_holes_are_found_and_safe_code_is_not(tmp_path):
    bad = {(f.rule_id, f.file) for f in scan(tmp_path / "bad", HOLES, ["code"])}
    for want in [("SG-php.sqli", "a.php"), ("SG-php.command-injection", "b.php"), ("SG-php.xss", "c.php"), ("SG-rb.sqli", "a.rb"), ("SG-rb.code-injection", "b.rb"),
                 ("SG-java.sql-from-argument", "A.java"), ("SG-py.xss", "v.py"), ("SG-js.nosql", "n.js")]:
        assert want in bad, want
    assert [(f.rule_id, f.file, f.line) for f in scan(tmp_path / "safe", SAFE, ["code"])] == []


def test_project_is_named_after_the_repository():
    from paysec.runner import folder_name as n
    assert n("https://github.com/appsecco/dvna") == "dvna" and n("https://github.com/a/pay.api.git/") == "pay.api" and n("my code (1).zip") == "my-code-1"
    assert n("..") == "src" and n("../../etc") == "etc" and "/" not in n("a\\b/../c")


def test_words_and_samples_are_not_passwords(tmp_path):
    fs = scan(tmp_path, {"config/locales/de.yml": "de:\n  field_password: Passwort vergessen\n", ".env.example": "DB_PASSWORD=database_user_password\n",
                         ".github/workflows/t.yml": "env:\n  POSTGRES_PASSWORD: postgres\n", "a.js": "box.innerHTML = '';\n", "settings.yml": "db_password: " + "Winter" + "2026!\n"}, ["code", "passwords"])
    sev = {f.file: f.severity for f in fs}
    assert "config/locales/de.yml" not in sev and "a.js" not in sev
    assert sev[".env.example"] == "low" and sev[".github/workflows/t.yml"] == "low" and sev["settings.yml"] == "high"


def test_outgoing_and_web_ports_are_not_open_admin_ports(tmp_path):
    def rule(kind, port):
        return f'resource "aws_security_group" "a" {{\n  {kind} {{\n    from_port = {port}\n    to_port = {port}\n    cidr_blocks = ["0.0.0.0/0"]\n  }}\n}}\n'
    fs = scan(tmp_path, {"out.tf": rule("egress", 443), "web.tf": rule("ingress", 443), "ssh.tf": rule("ingress", 22),
                         "sep.tf": 'resource "aws_security_group_rule" "x" {\n  type = "egress"\n  from_port = 22\n  cidr_blocks = ["0.0.0.0/0"]\n}\n'}, ["infra"])
    assert {f.file for f in fs if f.rule_id == "IAC-003"} == {"ssh.tf"}


def test_open_outgoing_traffic_is_medium(tmp_path):
    from paysec.scanners import external
    data = {"Results": [{"Target": "m.tf", "Type": "terraform", "Misconfigurations": [{"ID": i, "Severity": "CRITICAL", "Status": "FAIL", "Title": "t", "CauseMetadata": {"StartLine": 1}} for i in ("AWS-0104", "AWS-0107")]}]}
    assert [f.severity for f in external.parse_trivy(data, tmp_path, "p")] == ["medium", "critical"]


def test_hostile_package_file_is_harmless_and_still_checked(tmp_path):
    lines = "".join(f'<!ENTITY a{i} "{("&a" + str(i - 1) + ";") * 10}">' for i in range(1, 12))
    pom = ('<?xml version="1.0"?><!DOCTYPE p [<!ENTITY a0 "x">' + lines + "]><project><dependencies><dependency><groupId>com.thoughtworks.xstream</groupId>"
           "<artifactId>xstream</artifactId><version>1.4.5</version></dependency></dependencies></project>")
    assert any(f.extra.get("package") == "com.thoughtworks.xstream:xstream" for f in scan(tmp_path, {"pom.xml": pom}, ["third_party"]))
