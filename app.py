import csv
import os
from io import StringIO
from urllib.parse import quote_plus

import psycopg2
import psycopg2.extras
from flask import Flask, Response, flash, redirect, render_template_string, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-this-secret-key")

DATABASE_URL = os.environ.get("DATABASE_URL")
ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL", "").strip().lower()
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")


def get_db():
    if not DATABASE_URL:
        raise RuntimeError("DATABASE_URL is not set")
    return psycopg2.connect(DATABASE_URL, cursor_factory=psycopg2.extras.RealDictCursor)


def query_all(sql, params=None):
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute(sql, params or [])
            return cur.fetchall()


def query_one(sql, params=None):
    rows = query_all(sql, params)
    return rows[0] if rows else None


def execute(sql, params=None):
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute(sql, params or [])
            conn.commit()


def ensure_admin_user():
    if not ADMIN_EMAIL or not ADMIN_PASSWORD:
        return
    existing = query_one("select id from users where lower(email)=lower(%s)", [ADMIN_EMAIL])
    if existing:
        execute("update users set role='admin', is_active=true where lower(email)=lower(%s)", [ADMIN_EMAIL])
        return
    execute(
        "insert into users (email, password_hash, role, is_active) values (%s, %s, 'admin', true)",
        [ADMIN_EMAIL, generate_password_hash(ADMIN_PASSWORD)],
    )


def current_user():
    email = session.get("email")
    if not email:
        return None
    return query_one("select email, role, is_active from users where lower(email)=lower(%s) and is_active=true", [email])


def login_required(func):
    def wrapper(*args, **kwargs):
        if not current_user():
            return redirect(url_for("login"))
        return func(*args, **kwargs)

    wrapper.__name__ = func.__name__
    return wrapper


def admin_required(func):
    def wrapper(*args, **kwargs):
        user = current_user()
        if not user:
            return redirect(url_for("login"))
        if user["role"] != "admin":
            flash("Only admin can access this page.", "error")
            return redirect(url_for("index"))
        return func(*args, **kwargs)

    wrapper.__name__ = func.__name__
    return wrapper


BASE_CSS = """
<style>
:root { --navy:#111827; --blue:#2563eb; --green:#16a34a; --red:#dc2626; --bg:#f5f6f8; --text:#1f2937; --muted:#6b7280; --border:#e5e7eb; }
* { box-sizing:border-box; }
body { margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Arial,"PingFang SC",sans-serif; background:var(--bg); color:var(--text); }
a { color:inherit; text-decoration:none; }
.header { background:var(--navy); color:white; padding:26px 38px; display:flex; justify-content:space-between; align-items:center; gap:20px; }
.header h1 { margin:0; font-size:34px; line-height:1.1; }
.header p { margin:8px 0 0; color:#d1d5db; }
.nav a { color:white; margin-left:18px; font-weight:700; opacity:.9; }
.container { padding:24px 38px 38px; }
.grid { display:grid; grid-template-columns:330px 1fr; gap:22px; }
.card { background:white; border-radius:16px; box-shadow:0 2px 12px rgba(0,0,0,.06); padding:20px; }
label { font-weight:800; display:block; margin:12px 0 7px; }
input, select, textarea { width:100%; padding:11px 12px; border:1px solid #d1d5db; border-radius:9px; font-size:15px; background:white; }
textarea { min-height:92px; resize:vertical; }
button, .btn { border:0; border-radius:10px; padding:11px 16px; font-size:15px; font-weight:800; cursor:pointer; display:inline-block; }
.primary { background:var(--blue); color:white; } .success { background:var(--green); color:white; } .danger { background:var(--red); color:white; } .gray { background:#e5e7eb; color:#111827; }
.tool-item { padding:14px; border:1px solid var(--border); border-radius:14px; margin-bottom:12px; background:#fafafa; cursor:pointer; display:block; }
.tool-item:hover, .tool-item.active { background:#dbeafe; border-color:#2563eb; }
.tag { display:inline-block; font-size:13px; background:#e5e7eb; padding:4px 10px; border-radius:999px; margin-bottom:8px; color:#374151; }
.tool-title { font-size:30px; font-weight:900; margin:8px 0 10px; }
.section { margin:18px 0; line-height:1.6; color:#4b5563; }
.section b { color:#374151; display:block; margin-bottom:5px; }
.actions { display:flex; gap:12px; flex-wrap:wrap; margin:20px 0; }
table { width:100%; border-collapse:collapse; font-size:14px; }
th,td { border-bottom:1px solid var(--border); padding:10px; text-align:left; vertical-align:top; }
th { background:#f9fafb; }
.flash { padding:12px 14px; border-radius:10px; margin-bottom:14px; font-weight:700; }
.flash.error { background:#fee2e2; color:#991b1b; } .flash.success { background:#dcfce7; color:#166534; }
.login-wrap { max-width:460px; margin:70px auto; }
.small { color:var(--muted); font-size:13px; }
.flex { display:flex; gap:12px; align-items:center; justify-content:space-between; flex-wrap:wrap; }
@media (max-width:900px) { .grid { grid-template-columns:1fr; } .header { display:block; } .nav { margin-top:14px; } }
</style>
"""


def page_template(title, body):
    return render_template_string(
        f"""
<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{{{{ title }}}}</title>{BASE_CSS}</head>
<body>{body}</body></html>
""",
        title=title,
    )


def log_usage(tool, action, status, note=""):
    user = current_user()
    execute(
        """insert into usage_logs (user_email, tool_id, tool_name, category, action, status, note)
           values (%s, %s, %s, %s, %s, %s, %s)""",
        [user["email"], tool.get("id"), tool.get("name"), tool.get("category"), action, status, note],
    )


@app.before_request
def setup_once():
    if not getattr(app, "_admin_checked", False):
        ensure_admin_user()
        app._admin_checked = True


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        user = query_one("select email, password_hash, role, is_active from users where lower(email)=lower(%s)", [email])
        if not user or not user["is_active"] or not check_password_hash(user["password_hash"], password):
            flash("邮箱未授权或密码不正确。", "error")
        else:
            session["email"] = user["email"]
            session["role"] = user["role"]
            return redirect(url_for("index"))

    body = """
<div class="login-wrap card">
  <h1>💅 NailVesta Quick App Navigator</h1>
  <p class="small">Only authorized NailVesta team members can log in.</p>
  {% with messages = get_flashed_messages(with_categories=true) %}{% for cat,msg in messages %}<div class="flash {{cat}}">{{msg}}</div>{% endfor %}{% endwith %}
  <form method="post">
    <label>Email</label><input name="email" type="email" required placeholder="name@nailvesta.com">
    <label>Password</label><input name="password" type="password" required placeholder="Password">
    <div style="margin-top:18px"><button class="primary" type="submit">Log in</button></div>
  </form>
</div>
"""
    return page_template("Login - NailVesta Quick App Navigator", body)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
@login_required
def index():
    tools = query_all("select * from tools where is_active=true order by sort_order asc, id asc")
    logs = query_all("select * from usage_logs order by id desc limit 80")
    selected_id = request.args.get("tool_id")
    selected = None
    if selected_id:
        selected = query_one("select * from tools where id=%s and is_active=true", [selected_id])
    if not selected and tools:
        selected = tools[0]

    categories = [r["category"] for r in query_all("select distinct category from tools where is_active=true order by category")]
    user = current_user()

    body = """
<div class="header">
  <div><h1>💅 NailVesta Quick App Navigator</h1><p>Quick access hub for all NailVesta Streamlit tools, with shared cloud usage history.</p></div>
  <div class="nav"><span>{{ user.email }} · {{ user.role }}</span>{% if user.role == 'admin' %}<a href="/admin/tools">Manage Tools</a><a href="/admin/users">Users</a>{% endif %}<a href="/export">Export CSV</a><a href="/logout">Logout</a></div>
</div>
<div class="container">
  {% with messages = get_flashed_messages(with_categories=true) %}{% for cat,msg in messages %}<div class="flash {{cat}}">{{msg}}</div>{% endfor %}{% endwith %}
  <div class="grid">
    <div class="card">
      <label>模块筛选</label><select id="category"><option value="">全部</option>{% for c in categories %}<option>{{ c }}</option>{% endfor %}</select>
      <label>搜索工具</label><input id="search" placeholder="例如 库存 / Shopify / 退货">
      <div id="toolList" style="margin-top:18px; max-height:700px; overflow:auto;">
        {% for t in tools %}
          <a class="tool-item {% if selected and selected.id == t.id %}active{% endif %}" href="/?tool_id={{t.id}}" data-category="{{t.category}}" data-text="{{(t.name ~ ' ' ~ t.category ~ ' ' ~ (t.purpose or '') ~ ' ' ~ (t.guide or ''))|lower}}">
            <span class="tag">{{ t.category }}</span><br><b>{{ t.name }}</b><div class="small" style="margin-top:5px">{{ t.purpose }}</div>
          </a>
        {% endfor %}
      </div>
    </div>
    <div class="card">
      {% if selected %}
      <div class="tool-title">{{ selected.name }}</div><span class="tag">{{ selected.category }}</span>
      <div class="section"><b>使用目的</b>{{ selected.purpose }}</div>
      <div class="section"><b>使用指南</b>{{ selected.guide }}</div>
      <div class="section"><b>需要上传</b>{{ selected.input_files }}</div>
      <div class="section"><b>输出结果</b>{{ selected.output }}</div>
      <div class="section"><b>注意事项</b>{{ selected.notes }}</div>
      <div class="actions"><a class="btn primary" href="/open/{{selected.id}}" target="_blank">打开工具</a></div>
      <form method="post" action="/record/{{selected.id}}">
        <label>本次操作备注</label><textarea name="note" placeholder="例如：上传了什么文件、处理哪个日期区间、生成了什么结果、是否有异常..."></textarea>
        <div class="actions"><button class="success" name="status" value="成功">记录为成功</button><button class="danger" name="status" value="异常">记录为异常</button></div>
      </form>
      {% else %}<div class="section">暂无工具。</div>{% endif %}
    </div>
  </div>
  <div class="card" style="margin-top:24px">
    <div class="flex"><h2>Shared Usage History</h2><a class="btn gray" href="/export">导出 CSV</a></div>
    <table><thead><tr><th>时间</th><th>操作人</th><th>工具</th><th>模块</th><th>动作</th><th>状态</th><th>备注</th></tr></thead><tbody>
    {% for r in logs %}<tr><td>{{ r.created_at }}</td><td>{{ r.user_email }}</td><td>{{ r.tool_name }}</td><td>{{ r.category }}</td><td>{{ r.action }}</td><td>{{ r.status }}</td><td>{{ r.note or '' }}</td></tr>{% endfor %}
    </tbody></table>
  </div>
</div>
<script>
const cat = document.getElementById('category'); const search = document.getElementById('search');
function filterTools(){ const c=cat.value; const q=search.value.toLowerCase(); document.querySelectorAll('.tool-item').forEach(el=>{ const okC=!c||el.dataset.category===c; const okQ=!q||el.dataset.text.includes(q); el.style.display=(okC&&okQ)?'block':'none'; }); }
cat.addEventListener('change', filterTools); search.addEventListener('input', filterTools);
</script>
"""
    return render_template_string("<!doctype html><html lang='zh-CN'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>NailVesta Quick App Navigator</title>" + BASE_CSS + "</head><body>" + body + "</body></html>", tools=tools, logs=logs, selected=selected, categories=categories, user=user)


@app.route("/open/<int:tool_id>")
@login_required
def open_tool(tool_id):
    tool = query_one("select * from tools where id=%s and is_active=true", [tool_id])
    if not tool:
        flash("Tool not found.", "error")
        return redirect(url_for("index"))
    log_usage(tool, "打开工具", "已打开", "")
    return redirect(tool["app_url"])


@app.route("/record/<int:tool_id>", methods=["POST"])
@login_required
def record(tool_id):
    tool = query_one("select * from tools where id=%s and is_active=true", [tool_id])
    if not tool:
        flash("Tool not found.", "error")
        return redirect(url_for("index"))
    status = request.form.get("status", "成功")
    note = request.form.get("note", "").strip()
    log_usage(tool, "手动记录", status, note)
    flash(f"已记录为：{status}", "success")
    return redirect(url_for("index", tool_id=tool_id))


@app.route("/export")
@login_required
def export_csv():
    rows = query_all("select created_at, user_email, tool_name, category, action, status, note from usage_logs order by id desc")
    output = StringIO()
    writer = csv.writer(output)
    writer.writerow(["时间", "操作人", "工具名称", "模块", "动作", "状态", "备注"])
    for r in rows:
        writer.writerow([r["created_at"], r["user_email"], r["tool_name"], r["category"], r["action"], r["status"], r["note"]])
    data = "\ufeff" + output.getvalue()
    return Response(data, mimetype="text/csv", headers={"Content-Disposition": "attachment; filename=nailvesta_usage_logs.csv"})


@app.route("/admin/tools", methods=["GET", "POST"])
@admin_required
def admin_tools():
    if request.method == "POST":
        form = request.form
        tool_id = form.get("id")
        params = [form.get(k, "").strip() for k in ["name", "category", "app_url", "purpose", "guide", "input_files", "output", "notes"]]
        sort_order = int(form.get("sort_order") or 0)
        if tool_id:
            execute(
                """update tools set name=%s, category=%s, app_url=%s, purpose=%s, guide=%s, input_files=%s, output=%s, notes=%s, sort_order=%s, updated_at=now() where id=%s""",
                params + [sort_order, tool_id],
            )
            flash("工具已更新。", "success")
        else:
            execute(
                """insert into tools (name, category, app_url, purpose, guide, input_files, output, notes, sort_order, is_active) values (%s,%s,%s,%s,%s,%s,%s,%s,%s,true)""",
                params + [sort_order],
            )
            flash("工具已新增。", "success")
        return redirect(url_for("admin_tools"))

    tools = query_all("select * from tools order by sort_order asc, id asc")
    edit_id = request.args.get("edit")
    edit = query_one("select * from tools where id=%s", [edit_id]) if edit_id else None
    body = """
<div class="header"><div><h1>Manage Tools</h1><p>NailVesta Quick App Navigator</p></div><div class="nav"><a href="/">Home</a><a href="/logout">Logout</a></div></div>
<div class="container">
{% with messages = get_flashed_messages(with_categories=true) %}{% for cat,msg in messages %}<div class="flash {{cat}}">{{msg}}</div>{% endfor %}{% endwith %}
<div class="grid">
<div class="card"><h2>{{ 'Edit Tool' if edit else 'Add Tool' }}</h2><form method="post">{% if edit %}<input type="hidden" name="id" value="{{edit.id}}">{% endif %}
<label>Name</label><input name="name" required value="{{edit.name if edit else ''}}"><label>Category</label><input name="category" required value="{{edit.category if edit else ''}}"><label>App URL</label><input name="app_url" required value="{{edit.app_url if edit else ''}}"><label>Sort Order</label><input name="sort_order" type="number" value="{{edit.sort_order if edit else 0}}"><label>Purpose</label><textarea name="purpose">{{edit.purpose if edit else ''}}</textarea><label>Guide</label><textarea name="guide">{{edit.guide if edit else ''}}</textarea><label>Input Files</label><textarea name="input_files">{{edit.input_files if edit else ''}}</textarea><label>Output</label><textarea name="output">{{edit.output if edit else ''}}</textarea><label>Notes</label><textarea name="notes">{{edit.notes if edit else ''}}</textarea><div class="actions"><button class="primary">Save</button><a class="btn gray" href="/admin/tools">Clear</a></div></form></div>
<div class="card"><h2>Tools</h2><table><tr><th>#</th><th>Name</th><th>Category</th><th>Action</th></tr>{% for t in tools %}<tr><td>{{t.sort_order}}</td><td>{{t.name}}</td><td>{{t.category}}</td><td><a class="btn gray" href="/admin/tools?edit={{t.id}}">Edit</a></td></tr>{% endfor %}</table></div>
</div></div>
"""
    return render_template_string("<!doctype html><html lang='zh-CN'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>Manage Tools</title>" + BASE_CSS + "</head><body>" + body + "</body></html>", tools=tools, edit=edit)


@app.route("/admin/users", methods=["GET", "POST"])
@admin_required
def admin_users():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        role = request.form.get("role", "staff")
        if not email or not password:
            flash("Email and password are required.", "error")
        else:
            existing = query_one("select id from users where lower(email)=lower(%s)", [email])
            if existing:
                execute("update users set password_hash=%s, role=%s, is_active=true where lower(email)=lower(%s)", [generate_password_hash(password), role, email])
                flash("用户已更新。", "success")
            else:
                execute("insert into users (email, password_hash, role, is_active) values (%s,%s,%s,true)", [email, generate_password_hash(password), role])
                flash("用户已新增。", "success")
        return redirect(url_for("admin_users"))
    users = query_all("select email, role, is_active, created_at from users order by id desc")
    body = """
<div class="header"><div><h1>Authorized Users</h1><p>Only users here can log in.</p></div><div class="nav"><a href="/">Home</a><a href="/logout">Logout</a></div></div>
<div class="container"><div class="grid"><div class="card"><h2>Add / Update User</h2>{% with messages = get_flashed_messages(with_categories=true) %}{% for cat,msg in messages %}<div class="flash {{cat}}">{{msg}}</div>{% endfor %}{% endwith %}<form method="post"><label>Email</label><input type="email" name="email" required><label>Password</label><input type="password" name="password" required><label>Role</label><select name="role"><option value="staff">staff</option><option value="admin">admin</option></select><div class="actions"><button class="primary">Save User</button></div></form></div><div class="card"><h2>Users</h2><table><tr><th>Email</th><th>Role</th><th>Active</th><th>Created</th></tr>{% for u in users %}<tr><td>{{u.email}}</td><td>{{u.role}}</td><td>{{u.is_active}}</td><td>{{u.created_at}}</td></tr>{% endfor %}</table></div></div></div>
"""
    return render_template_string("<!doctype html><html lang='zh-CN'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>Users</title>" + BASE_CSS + "</head><body>" + body + "</body></html>", users=users)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)
