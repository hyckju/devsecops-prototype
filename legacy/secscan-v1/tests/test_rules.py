import pytest

from secscan.scanner import scan_file

# (파일 확장자, 코드 한 줄, 기대 CWE) — 테스트 픽스처의 비밀값은 모두 가짜
POSITIVE = [
    ("py", 'cur.execute(f"SELECT * FROM t WHERE id={uid}")', "CWE-89"),
    ("py", 'cur.execute("SELECT * FROM t WHERE id=%s" % uid)', "CWE-89"),
    ("py", "q = \"SELECT * FROM t WHERE name LIKE '%\" + kw + \"%'\"", "CWE-89"),
    ("js", "db.query(`SELECT * FROM t WHERE id = ${req.query.id}`)", "CWE-89"),
    ("java", 'stmt.executeQuery("SELECT * FROM t WHERE id=" + id);', "CWE-89"),
    ("js", 'el.innerHTML = "<b>" + name;', "CWE-79"),
    ("js", "document.write(location.hash);", "CWE-79"),
    ("js", "<div dangerouslySetInnerHTML={{ __html: html }} />", "CWE-79"),
    ("py", 'return f"<p>{name}</p>"', "CWE-79"),
    ("py", "return render_template_string(tpl)", "CWE-79"),
    ("java", 'resp.getWriter().println(req.getParameter("q"));', "CWE-79"),
    ("py", 'open("/data/" + name)', "CWE-22"),
    ("py", "send_file(request.args['f'])", "CWE-22"),
    ("js", "fs.readFileSync('./files/' + req.params.name)", "CWE-22"),
    ("js", "res.sendFile(req.query.path)", "CWE-22"),
    ("java", 'new File("/data/" + name);', "CWE-22"),
    ("py", 'os.system("ping " + host)', "CWE-78"),
    ("py", 'subprocess.call(cmd, shell=True)', "CWE-78"),
    ("js", "exec(`ls ${dir}`)", "CWE-78"),
    ("js", "child_process.exec(cmd, cb)", "CWE-78"),
    ("java", "Runtime.getRuntime().exec(cmd);", "CWE-78"),
    ("java", 'new ProcessBuilder("sh", "-c", cmd);', "CWE-78"),
    ("py", 'DB_PASSWORD = "Sup3r-Secret-Value"', "CWE-798"),
    ("js", 'const config = { apiKey: "a1b2c3d4e5f6" };', "CWE-798"),
    ("java", 'private String password = "hunter2hunter2";', "CWE-798"),
    ("env", "JWT_SECRET=abcd1234efgh", "CWE-798"),
    ("yml", "aws_key: " + "AKIA" + "ABCDEFGHIJKLMNOP", "CWE-798"),
]

NEGATIVE = [
    ("py", 'cur.execute("SELECT * FROM t WHERE id = ?", (uid,))'),
    ("py", "subprocess.run(['ls', path], check=True)"),
    ("py", 'os.system("clear")'),
    ("py", "PASSWORD = os.environ['PASSWORD']"),
    ("py", 'password = "changeme_placeholder"'),
    ("py", "# cur.execute(f\"SELECT {x}\")  주석은 제외"),
    ("js", 'el.textContent = name;'),
    ("js", 'el.innerHTML = "";'),
    ("js", "const m = /a(b)/.exec(str);"),
    ("js", "execFile('ls', [dir])"),
    ("java", 'PreparedStatement ps = conn.prepareStatement("SELECT * FROM t WHERE id = ?");'),
    ("java", 'Runtime.getRuntime().exec("uptime");'),
    ("env", "PASSWORD=${DB_PASSWORD}"),
    ("py", 'cur.execute(f"SELECT {x}")  # secscan:ignore'),
]


def _scan_line(tmp_path, ext, line):
    name = ".env" if ext == "env" else f"sample.{ext}"
    (tmp_path / name).write_text(line + "\n", encoding="utf-8")
    return scan_file(tmp_path, name)


@pytest.mark.parametrize("ext,line,cwe", POSITIVE)
def test_detects(tmp_path, ext, line, cwe):
    found = {f.cwe for f in _scan_line(tmp_path, ext, line)}
    assert cwe in found, f"{cwe} 미탐지: {line}"


@pytest.mark.parametrize("ext,line", NEGATIVE)
def test_no_false_positive(tmp_path, ext, line):
    assert _scan_line(tmp_path, ext, line) == []


def test_secret_is_masked(tmp_path):
    [f] = _scan_line(tmp_path, "py", 'DB_PASSWORD = "Sup3r-Secret-Value"')
    assert "Sup3r-Secret-Value" not in f.snippet
    assert f.snippet.startswith('DB_PASSWORD = "Su*')


def test_one_finding_per_cwe_per_line(tmp_path):
    findings = _scan_line(tmp_path, "py", 'cur.execute(f"SELECT * FROM t WHERE id={uid}")')
    assert [f.cwe for f in findings] == ["CWE-89"]
