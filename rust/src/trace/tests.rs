//! What the second look must get right. Each case is a small project; `!` lines are holes that must be
//! found and proven, everything else must stay quiet.
use crate::scan;

/// Runs a scan over files given as (name, text) and returns (file:line cwe sure) for what it reports.
fn found(files: &[(&str, &str)]) -> Vec<(String, usize, String, String)> {
    let dir = std::env::temp_dir().join(format!("hb-trace-{}-{:?}", std::process::id(), std::thread::current().id()));
    let _ = std::fs::remove_dir_all(&dir);
    for (n, t) in files { let p = dir.join(n); std::fs::create_dir_all(p.parent().unwrap()).unwrap(); std::fs::write(p, t).unwrap(); }
    let r = scan::scan(&dir.to_string_lossy());
    let _ = std::fs::remove_dir_all(&dir);
    r.findings.into_iter().filter(|f| f.line > 0 && f.counts() && !f.rule.starts_with("PRJ-") && !f.rule.starts_with("TH-")).map(|f| (f.file, f.line, f.cwe, f.sure)).collect()
}

/// Lines marked `HOLE <cwe>` must be reported as confirmed; no other line may be reported at all.
fn check(files: &[(&str, &str)]) {
    let got = found(files);
    for (n, t) in files {
        for (i, l) in t.lines().enumerate() {
            let here: Vec<_> = got.iter().filter(|g| g.0 == *n && g.1 == i + 1).collect();
            match l.split("HOLE ").nth(1) {
                Some(cwe) => assert!(here.iter().any(|g| g.2 == format!("CWE-{}", cwe.trim()) && g.3 == "confirmed"), "missed in {n}:{}: {l}\n{got:?}", i + 1),
                None => assert!(here.is_empty(), "false alarm in {n}:{}: {l}\n{here:?}", i + 1),
            }
        }
    }
}

#[test]
fn follows_a_value_through_three_files() {
    check(&[
        ("app.js", "const users = require('./routes/users');\nmodule.exports = (app) => app.get('/u', users.show);\n"),
        ("routes/users.js", "const { findUser } = require('../db/users');\nexports.show = async (req, res) => {\n  const u = await findUser(req.query.id);\n  res.json(u);\n};\n"),
        ("db/users.js", "const pool = require('./pool');\nasync function findUser(id) {\n  const sql = `SELECT * FROM users WHERE id = ${id}`; // HOLE 89\n  return pool.query(sql);\n}\nasync function safeUser(id) {\n  return pool.query('SELECT * FROM users WHERE id = $1', [id]);\n}\nmodule.exports = { findUser, safeUser };\n"),
    ]);
    check(&[
        ("web.py", "from flask import Flask, request\nfrom core.jobs import run_job\napp = Flask(__name__)\n\n@app.route('/run')\ndef go():\n    return run_job(request.args.get('name'))\n"),
        ("core/jobs.py", "import subprocess\n\ndef run_job(name):\n    subprocess.run('job ' + name, shell=True)  # HOLE 78\n    subprocess.run(['job', name])\n    return {'ok': True}\n"),
    ]);
}

#[test]
fn php_include_hands_its_variables_over() {
    check(&[
        ("fi/index.php", "<?php\nswitch ($_COOKIE['level']) { case 'low': $f = 'low.php'; break; default: $f = 'safe.php'; }\nrequire_once \"fi/source/{$f}\";\ninclude($file); // HOLE 98\n"),
        ("fi/source/low.php", "<?php\n$file = $_GET['page'];\n"),
        ("fi/source/safe.php", "<?php\n$file = $_GET['page'];\nif (!in_array($file, ['a.php', 'b.php'])) { die('no'); }\n"),
    ]);
}

#[test]
fn checks_and_cleaning_count() {
    check(&[("a.js", "\
const { exec } = require('child_process');
const allowed = ['name', 'age'];
app.get('/a', (req, res) => {
  if (!allowed.includes(req.query.sort)) return res.sendStatus(400);
  db.query(`SELECT * FROM t ORDER BY ${req.query.sort}`);
  const n = parseInt(req.query.n, 10);
  db.query(`SELECT * FROM t LIMIT ${n}`);
  if (/^[a-z0-9]+$/.test(req.query.host)) exec(`ping ${req.query.host}`);
  exec(`ping ${req.query.host}`); // HOLE 78
  res.send('<b>' + escapeHtml(req.query.q) + '</b>');
  res.send('<b>' + req.query.q + '</b>'); // HOLE 79
  const next = req.query.next;
  if (!next.startsWith('/') || next.startsWith('//')) return res.redirect('/');
  res.redirect(next);
});
"),
    ("b.py", "\
import os, sqlite3
from flask import request, send_file
TABLES = {'u': 'users', 'o': 'orders'}
def view(cur):
    t = TABLES[request.args['t']]
    cur.execute(f'SELECT * FROM {t}')
    path = os.path.join('/srv', request.args['f'])
    if not os.path.realpath(path).startswith('/srv/files'):
        return None
    name = request.args.get('name')
    cur.execute('SELECT * FROM users WHERE name = ?', (name,))
    cur.execute(\"SELECT * FROM users WHERE name = '%s'\" % name)  # HOLE 89
    return send_file(os.path.join('/srv', name))  # HOLE 22
")]);
}

#[test]
fn every_language() {
    check(&[("A.java", "\
import javax.servlet.http.*;
public class A extends HttpServlet {
  private final Dao dao = new Dao();
  protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
    dao.find(request.getParameter(\"id\"));
    dao.safe(request.getParameter(\"id\"));
    int n = Integer.parseInt(request.getParameter(\"n\"));
    response.getWriter().println(\"<p>\" + n + \"</p>\");
  }
}
"), ("Dao.java", "\
import java.sql.*;
public class Dao {
  Connection c;
  ResultSet find(String id) throws SQLException {
    String q = \"SELECT * FROM t WHERE id = '\" + id + \"'\"; // HOLE 89
    return c.createStatement().executeQuery(q);
  }
  ResultSet safe(String id) throws SQLException {
    PreparedStatement p = c.prepareStatement(\"SELECT * FROM t WHERE id = ?\");
    p.setString(1, id);
    return p.executeQuery();
  }
}
"), ("m.go", "\
package main
import (\"database/sql\"; \"fmt\"; \"net/http\"; \"os/exec\"; \"strconv\")
func h(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	id := r.URL.Query().Get(\"id\")
	q := fmt.Sprintf(\"SELECT * FROM t WHERE id = '%s'\", id) // HOLE 89
	db.Query(q)
	db.Query(\"SELECT * FROM t WHERE id = $1\", id)
	n, _ := strconv.Atoi(id)
	db.Query(fmt.Sprintf(\"SELECT * FROM t LIMIT %d\", n))
	exec.Command(\"ls\", id).Run()
	exec.Command(\"sh\", \"-c\", \"ls \"+id).Run() // HOLE 78
}
"), ("c.rb", "\
class UsersController < ApplicationController
  def show
    @a = User.where('id = ?', params[:id])
    @b = User.where(\"id = #{params[:id]}\") # HOLE 89
    system('ls', params[:d])
    system(\"ls #{params[:d]}\") # HOLE 78
  end
end
"), ("H.cs", "\
public class H : Controller {
  public IActionResult Get(string id, int n) {
    var ok = new SqlCommand(\"SELECT * FROM t WHERE id = @id\", conn);
    var num = new SqlCommand(\"SELECT * FROM t WHERE n = \" + n, conn);
    var bad = new SqlCommand(\"SELECT * FROM t WHERE id = '\" + id + \"'\", conn); // HOLE 89
    return Redirect(id); // HOLE 601
  }
}
"), ("p.php", "\
<?php
$id = intval($_GET['id']);
$q = \"SELECT a FROM users WHERE id = $id\";
mysqli_query($c, $q);
$t = escapeshellarg($_GET['h']);
system('ping ' . $t);
$n = $_POST['n'];
$r = \"SELECT a FROM users WHERE name = '$n'\"; // HOLE 89
mysqli_query($c, $r);
$e = mysqli_real_escape_string($c, $n);
mysqli_query($c, \"SELECT a FROM users WHERE name = '$e'\");
echo htmlspecialchars($_GET['q']);
/* system($_GET['x']); */
unserialize($_COOKIE['s']); // HOLE 502
")]);
}

/// A visitor's value kept on an object says nothing about the object's other fields.
#[test]
fn one_field_is_not_the_whole_object() {
    check(&[("h.php", "<?php
class H {
  protected $list = ['a/b' => One::class];
  protected $def = One::class;
  protected $kind; protected $res; protected $name;
  public function __invoke($request) { $this->kind = $request->getHeaderLine('Accept'); $this->name = $_GET['n']; return $this->respond(); }
  function which() { $r = isset($this->list[$this->kind]) ? $this->list[$this->kind] : $this->def; return $this->res->resolve($r); }
  function respond() { $r = $this->which(); $this->show(); return call_user_func($r, 1); }
  function show() {
    system('ls ' . $this->name); // HOLE 78
  }
}
")]);
}

#[test]
fn rules_out_and_says_why() {
    let dir = std::env::temp_dir().join(format!("hb-clear-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("a.js"), "const tip = 'set rejectUnauthorized: false to break it';\nconst sql = 'SELECT a FROM t WHERE n = ' + 5;\nel.innerHTML = DOMPurify.sanitize(x) + '!';\nel.innerHTML = other;\n").unwrap();
    let r = scan::scan(&dir.to_string_lossy());
    let _ = std::fs::remove_dir_all(&dir);
    let why = |l: usize| r.findings.iter().find(|f| f.line == l && f.cleared.is_some()).map(|f| f.cleared.clone().unwrap());
    assert!(why(1).unwrap().contains("text inside quotes"));
    assert!(why(3).unwrap().contains("cleaned"));
    // Unknown is not the same as safe.
    let f = r.findings.iter().find(|f| f.line == 4).unwrap();
    assert!(f.cleared.is_none() && f.sure == "likely" && f.why.contains("trace"));
    assert!(r.counts.high == 1);
}

/// Page code of the kind that makes scanners cry wolf: everything a person typed is escaped.
#[test]
fn escaped_pages_are_not_holes() {
    let helpers = "var pad=function(n){return String(n).padStart(2,'0')};\nvar fmt=function(m){return m<60?m+' min':Math.floor(m/60)+'h '+pad(m%60)+'m'};\nvar esc=function(s){return String(s).replace(/[&<>\"]/g,function(c){return{'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;'}[c]})};\n";
    let page = |body: &str| format!("(function(){{\n{helpers}{body}\n}})();\n");
    let rate = |body: &str| {
        let dir = std::env::temp_dir().join(format!("hb-esc-{}-{}", std::process::id(), body.len()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.js"), page(body)).unwrap();
        let r = scan::scan(&dir.to_string_lossy());
        let _ = std::fs::remove_dir_all(&dir);
        r.findings.into_iter().find(|f| f.line == 5).map(|f| (f.sure, f.cleared.is_some(), f.why)).unwrap()
    };
    // Helpers inside a wrapper function, a list turned into text, dates, numbers and a counter.
    for ok in [
        "function show(){ V.innerHTML='<b>'+esc(D.name)+'</b>'+fmt(D.minutes); } show();",
        "V.innerHTML='<ul>'+L.map(function(s,i){return '<li style=\"--i:'+i+'\">'+esc(s.a)+'</li>'}).join('')+'</ul>';",
        "V.innerHTML='<p>'+new Date(a.at).toLocaleTimeString('en-GB')+(a?'':' disabled')+'</p>';",
    ] { let (_, cleared, why) = rate(ok); assert!(cleared, "{ok}: {why}"); }
    // One part slips through: say which.
    let (sure, cleared, why) = rate("V.innerHTML='<b>'+esc(s.name)+'</b> '+s.start;");
    assert!(sure == "check" && !cleared && why.contains("`s.start`") && !why.contains("s.name"), "{sure} {why}");
    // Nothing is escaped here, so it stays an alarm, and a visitor's own text is still proven.
    let (sure, cleared, why) = rate("V.innerHTML='<b>'+user.bio+'</b>';");
    assert!(sure == "likely" && !cleared && why.contains("`user.bio`"), "{sure} {why}");
    assert_eq!(rate("V.innerHTML='<b>'+esc(D.name)+location.hash+'</b>';").0, "confirmed");
}

#[test]
fn survives_odd_code() {
    let deep = format!("x = {}1{};\n", "(".repeat(4000), ")".repeat(4000));
    let long = format!("var s = {};\n", vec!["'a'"; 6000].join(" + "));
    let nest = format!("{}{}", "if (a) {\n".repeat(900), "}\n".repeat(900));
    found(&[("a.js", &deep), ("b.js", &long), ("c.js", &nest), ("d.py", "def f(:\n  x = = 3\n'''"), ("e.php", "<?php $a = ; echo <<<X\n"), ("f.ts", "function a(b: string { return a(b) }\nfunction c() { return c() }"), ("g.java", "class {"), ("h.rb", "def x\n  x\nend\nx"), ("i.go", "package"), ("j.cs", "using")]);
}
