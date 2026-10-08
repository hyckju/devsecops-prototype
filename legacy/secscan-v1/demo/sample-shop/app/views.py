from flask import Flask, render_template, render_template_string, request

app = Flask(__name__)


@app.route("/hello")
def hello():
    name = request.args.get("name", "")
    # 취약: 사용자 입력을 이스케이프 없이 HTML로 반환 (CWE-79)
    return f"<h1>안녕하세요 {name}님</h1>"


@app.route("/preview")
def preview():
    tpl = request.args.get("tpl", "")
    return render_template_string(tpl)


@app.route("/safe")
def safe():
    return render_template("hello.html", name=request.args.get("name", ""))
